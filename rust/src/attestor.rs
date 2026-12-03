//! The Attestor (SPEC §7): fresh nonce, every check on every enclave, measurement policy, and a
//! short-lived cache with single flight. It never sends a prompt.
//!
//! Every attempt emits exactly one attestation receipt, including attempts that end in an error.
//! A cached flight runs as its own task, owned by the attestor: if every waiter goes away it
//! still finishes and cleans up.

use crate::crypto::fresh_nonce;
use crate::enclave::{Check, CheckName, EnclaveContext, Policy, RawReport, Role, VerifiedEnclave, short_hex, verify_enclave};
use crate::error::Error;
use crate::http::{Http, ReqwestHttp};
use crate::pins::{MeasurementPolicy, MemoryPins, PinStore, PinsSetting, judge, pin_lock};
use crate::providers::Provider;
use crate::verifiers::Verifiers;
use futures::FutureExt;
use futures::future::{BoxFuture, Shared};
use serde::Serialize;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// A passing attestation. Handed out as `Arc<Attestation>`: callers cannot change what later
/// requests trust.
#[derive(Debug, Clone, Serialize)]
pub struct Attestation {
    pub provider: String,
    pub model: String,
    pub nonce: String,
    pub verified_at: String,
    pub gateway: Option<VerifiedEnclave>,
    pub models: Vec<VerifiedEnclave>,
    /// Enclaves that passed. Only these are encrypted to or accepted as signers.
    pub trusted: Vec<VerifiedEnclave>,
    /// The human-readable report of every check.
    pub report: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Binding {
    None,
    Signer,
    Exact,
}

impl Binding {
    pub fn as_str(self) -> &'static str {
        match self {
            Binding::None => "none",
            Binding::Signer => "signer",
            Binding::Exact => "exact",
        }
    }
}

impl std::fmt::Display for Binding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Every attestation and reply check emits one (SPEC §10).
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum Receipt {
    Attestation {
        at: String,
        ok: bool,
        provider: String,
        model: String,
        nonce: String,
        failures: Vec<String>,
        report: String,
    },
    Reply {
        at: String,
        ok: bool,
        provider: String,
        model: String,
        response_id: Option<String>,
        binding: Binding,
        signer: Option<String>,
        request_hash: String,
        response_hash: String,
        detail: String,
    },
}

pub type ReceiptSink = Arc<dyn Fn(&Receipt) + Send + Sync>;

pub struct AttestorOptions {
    pub verifiers: Arc<dyn Verifiers>,
    pub policy: Policy,
    pub measurements: MeasurementPolicy,
    /// Transport for evidence. Default: reqwest.
    pub http: Arc<dyn Http>,
    pub on_receipt: Option<ReceiptSink>,
    /// Ask gateways for the TLS-observed check. Default: when the verifiers can observe TLS.
    pub observe_gateway_tls: Option<bool>,
    /// An attestation that has not finished by then ends as `evidence_unavailable` (retryable).
    /// Default 5 minutes.
    pub deadline: Duration,
}

impl AttestorOptions {
    pub fn new(verifiers: Arc<dyn Verifiers>) -> Self {
        Self {
            verifiers,
            policy: Policy::default(),
            measurements: MeasurementPolicy::default(),
            http: Arc::new(ReqwestHttp::new()),
            on_receipt: None,
            observe_gateway_tls: None,
            deadline: Duration::from_secs(300),
        }
    }
}

#[cfg(all(feature = "dcap", feature = "nras"))]
impl Default for AttestorOptions {
    fn default() -> Self {
        Self::new(Arc::new(crate::verifiers::DefaultVerifiers::new()))
    }
}

pub fn now_iso() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

/// The human report: one line per enclave, one per check.
pub fn format_attestation(
    provider: &str,
    model: &str,
    nonce: &str,
    gateway: Option<&VerifiedEnclave>,
    models: &[VerifiedEnclave],
    ok: bool,
) -> String {
    let mut lines = vec![format!("{provider} {model}: {}  (nonce {})", if ok { "VERIFIED" } else { "REJECTED" }, short_hex(nonce))];
    for e in gateway.into_iter().chain(models.iter()) {
        let compose = short_hex(&e.measurements.compose_hash);
        lines.push(format!("  {} {}  compose {compose}  {}", e.role, e.signing_address, if e.ok { "ok" } else { "REJECTED" }));
        for c in &e.checks {
            let status = if c.ok {
                "pass"
            } else if c.optional {
                "skip"
            } else {
                "FAIL"
            };
            lines.push(format!("    {status}  {:<15} {}", c.name.as_str(), c.detail));
        }
    }
    lines.join("\n")
}

type SharedResult = Shared<BoxFuture<'static, Result<Arc<Attestation>, Error>>>;

struct Flight {
    id: u64,
    generation: u64,
    result: SharedResult,
}

/// The cache and the flights in one lock, so a lookup and a flight registration are one step.
#[derive(Default)]
struct CacheState {
    entries: HashMap<String, (Instant, Arc<Attestation>)>,
    inflight: HashMap<String, Flight>,
    generation: u64,
    next_flight: u64,
}

struct Inner {
    verifiers: Arc<dyn Verifiers>,
    policy: Policy,
    measurements: MeasurementPolicy,
    pins: Option<Arc<dyn PinStore>>,
    http: Arc<dyn Http>,
    on_receipt: Option<ReceiptSink>,
    observe_tls: bool,
    deadline: Duration,
    state: Mutex<CacheState>,
}

/// Verifies providers. Cheap to clone (shared state).
#[derive(Clone)]
pub struct Attestor {
    inner: Arc<Inner>,
}

fn cache_key(provider: &dyn Provider, model: &str) -> String {
    format!("{}:{}:{model}", provider.id(), provider.base_url())
}

fn rejected(provider: &str, model: &str, failures: Vec<String>, report: String) -> Error {
    Error::AttestationRejected { provider: provider.into(), model: model.into(), failures, report }
}

impl Attestor {
    /// Build an attestor. A policy that makes a trust anchor optional, or an allowlist rule with
    /// no fields, is refused with `unsupported_request`.
    pub fn new(options: AttestorOptions) -> Result<Self, Error> {
        options.policy.validate()?;
        options.measurements.validate()?;
        let pins: Option<Arc<dyn PinStore>> = match &options.measurements.pins {
            PinsSetting::Memory => Some(Arc::new(MemoryPins::new())),
            PinsSetting::Off => None,
            PinsSetting::Store(s) => Some(s.clone()),
        };
        let observe_tls = options.observe_gateway_tls.unwrap_or_else(|| options.verifiers.can_observe_tls());
        Ok(Self {
            inner: Arc::new(Inner {
                verifiers: options.verifiers,
                policy: options.policy,
                measurements: options.measurements,
                pins,
                http: options.http,
                on_receipt: options.on_receipt,
                observe_tls,
                deadline: options.deadline,
                state: Mutex::new(CacheState::default()),
            }),
        })
    }

    pub fn policy(&self) -> &Policy {
        &self.inner.policy
    }

    pub fn http(&self) -> Arc<dyn Http> {
        self.inner.http.clone()
    }

    /// Hand a receipt to the sink. A sink's panic is not a verdict.
    pub fn receipt(&self, receipt: Receipt) {
        if let Some(sink) = &self.inner.on_receipt {
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| sink(&receipt)));
        }
    }

    /// Verify now, with a fresh nonce. Succeeds only when the gateway (if any) and at least one
    /// model enclave pass. Emits exactly one attestation receipt, whatever the outcome.
    pub async fn attest(&self, provider: Arc<dyn Provider>, model: &str) -> Result<Arc<Attestation>, Error> {
        let nonce = fresh_nonce();
        let deadline = self.inner.deadline;
        let result = match tokio::time::timeout(deadline, self.attest_once(provider.as_ref(), model, &nonce)).await {
            Ok(r) => r,
            Err(_) => Err(Error::EvidenceUnavailable {
                message: format!("{}: the attestation did not finish within {} s", provider.id(), deadline.as_secs_f64()),
                retryable: true,
            }),
        };
        let (ok, failures, report) = match &result {
            Ok(a) => (true, vec![], a.report.clone()),
            Err(e @ (Error::AttestationRejected { .. } | Error::MeasurementsChanged { .. })) => {
                (false, e.failures().to_vec(), e.report().unwrap_or_default().to_string())
            }
            Err(e) => (false, vec![format!("{}: {e}", e.code())], String::new()),
        };
        self.receipt(Receipt::Attestation {
            at: now_iso(),
            ok,
            provider: provider.id().into(),
            model: model.into(),
            nonce,
            failures,
            report,
        });
        result
    }

    async fn attest_once(&self, provider: &dyn Provider, model: &str, nonce: &str) -> Result<Arc<Attestation>, Error> {
        let inner = &self.inner;
        let evidence = provider.fetch_evidence(model, nonce, inner.http.as_ref()).await?;
        let verify = |role: Role, raw: &RawReport| {
            let tls_host = if role == Role::Gateway && inner.observe_tls { provider.gateway_tls_host().map(str::to_string) } else { None };
            let ctx = EnclaveContext { role, nonce: nonce.to_string(), tls_host };
            let raw = raw.clone();
            async move { verify_enclave(&raw, &ctx, inner.verifiers.as_ref(), &inner.policy).await }
        };
        let gateway_fut = async {
            match &evidence.gateway {
                Some(g) => verify(Role::Gateway, g).await.map(Some),
                None => Ok(None),
            }
        };
        let models_fut = futures::future::try_join_all(evidence.models.iter().map(|r| verify(Role::Model, r)));
        let (mut gateway, mut models) = futures::try_join!(gateway_fut, models_fut)?;

        // Judging and writing pins is one step (SPEC §6): hold the pin lock until the verdict is in.
        let _pins = pin_lock().await;
        // Measurements are judged for enclaves that passed every other check.
        let mut passing: Vec<(Role, crate::enclave::Measurements)> = Vec::new();
        let mut slots: Vec<&mut VerifiedEnclave> = Vec::new();
        for e in gateway.iter_mut().chain(models.iter_mut()) {
            if e.ok {
                passing.push((e.role, e.measurements.clone()));
                slots.push(e);
            }
        }
        let (verdicts, pending) = judge(&inner.measurements, inner.pins.as_deref(), provider.id(), model, &passing)
            .await
            .map_err(|e| rejected(provider.id(), model, vec![format!("pin store: {e}")], String::new()))?;
        for (e, v) in slots.into_iter().zip(verdicts) {
            e.checks.push(Check { name: CheckName::Measurements, ok: v.ok, optional: false, detail: v.detail });
            e.ok = v.ok;
        }

        let trusted: Vec<VerifiedEnclave> = gateway.iter().chain(models.iter()).filter(|e| e.ok).cloned().collect();
        // A gateway that is present must pass; models need at least one passing replica.
        let ok = gateway.as_ref().is_none_or(|g| g.ok) && models.iter().any(|e| e.ok);
        let report = format_attestation(provider.id(), model, nonce, gateway.as_ref(), &models, ok);
        if !ok {
            let failed: Vec<(CheckName, String)> = gateway
                .iter()
                .chain(models.iter())
                .flat_map(|e| {
                    e.checks
                        .iter()
                        .filter(|c| !c.ok && !c.optional)
                        .map(move |c| (c.name, format!("{} {}: {}: {}", e.role, e.signing_address, c.name, c.detail)))
                })
                .collect();
            // measurements_changed is decided from the check names, never from text.
            let changed = !failed.is_empty() && !models.is_empty() && failed.iter().all(|(name, _)| *name == CheckName::Measurements);
            let mut failures: Vec<String> = failed.into_iter().map(|(_, line)| line).collect();
            if models.is_empty() {
                failures.push("the provider returned no model enclave evidence".into());
            }
            let (provider, model) = (provider.id().to_string(), model.to_string());
            return Err(if changed {
                Error::MeasurementsChanged { provider, model, failures, report }
            } else {
                Error::AttestationRejected { provider, model, failures, report }
            });
        }
        // Pins are written only for an accepted attestation.
        if let Some(store) = inner.pins.as_deref() {
            pending.commit(store).await.map_err(|e| rejected(provider.id(), model, vec![format!("pin store: {e}")], String::new()))?;
        }
        Ok(Arc::new(Attestation {
            provider: provider.id().into(),
            model: model.into(),
            nonce: nonce.to_string(),
            verified_at: now_iso(),
            gateway,
            models,
            trusted,
            report,
        }))
    }

    /// As `attest`, reusing a passing result younger than `ttl` (`Duration::ZERO`: never reuse a
    /// finished one). Concurrent callers share one in-flight attestation. Rejections are never
    /// cached. The flight runs as its own task: cancelling every waiter does not stop it.
    pub async fn attest_cached(&self, provider: Arc<dyn Provider>, model: &str, ttl: Duration) -> Result<Arc<Attestation>, Error> {
        let key = cache_key(provider.as_ref(), model);
        let result = {
            let mut state = self.inner.state.lock().unwrap();
            if let Some((at, value)) = state.entries.get(&key)
                && at.elapsed() < ttl
            {
                return Ok(value.clone());
            }
            let generation = state.generation;
            match state.inflight.get(&key) {
                Some(f) if f.generation == generation => f.result.clone(),
                _ => {
                    state.next_flight += 1;
                    let id = state.next_flight;
                    let this = self.clone();
                    let (k, m) = (key.clone(), model.to_string());
                    let task = tokio::spawn(async move {
                        let result = this.attest(provider, &m).await;
                        let mut state = this.inner.state.lock().unwrap();
                        // A flight started before an invalidate answers its waiters but is not cached.
                        if let Ok(value) = &result
                            && state.generation == generation
                        {
                            state.entries.insert(k.clone(), (Instant::now(), value.clone()));
                        }
                        if state.inflight.get(&k).is_some_and(|f| f.id == id) {
                            state.inflight.remove(&k);
                        }
                        result
                    });
                    let result: SharedResult = async move {
                        task.await.unwrap_or_else(|e| Err(Error::VerifierUnavailable(format!("the attestation task failed: {e}"))))
                    }
                    .boxed()
                    .shared();
                    state.inflight.insert(key.clone(), Flight { id, generation, result: result.clone() });
                    result
                }
            }
        };
        result.await
    }

    /// Forget cached results (all, or one provider/model). Flights already running answer their
    /// own waiters but are not cached; later callers start afresh.
    pub fn invalidate(&self, provider: Option<&dyn Provider>, model: Option<&str>) {
        let mut state = self.inner.state.lock().unwrap();
        state.generation += 1;
        let cache = &mut state.entries;
        match (provider, model) {
            (Some(p), Some(m)) => {
                cache.remove(&cache_key(p, m));
            }
            (Some(p), None) => {
                let prefix = format!("{}:{}:", p.id(), p.base_url());
                cache.retain(|k, _| !k.starts_with(&prefix));
            }
            _ => cache.clear(),
        }
    }
}
