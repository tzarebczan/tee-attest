//! The Attestor (SPEC §7): fresh nonce, every check on every enclave, measurement policy, and a
//! short-lived cache with single flight. It never sends a prompt.

use crate::crypto::fresh_nonce;
use crate::enclave::{Check, CheckName, EnclaveContext, Policy, RawReport, Role, VerifiedEnclave, verify_enclave};
use crate::error::Error;
use crate::http::{Http, ReqwestHttp};
use crate::pins::{MeasurementPolicy, MemoryPins, PinStore, PinsSetting, judge_measurements};
use crate::providers::Provider;
use crate::verifiers::Verifiers;
use futures::FutureExt;
use futures::future::{BoxFuture, Shared};
use serde::Serialize;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// A passing attestation.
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
    let mut lines =
        vec![format!("{provider} {model}: {}  (nonce {}…)", if ok { "VERIFIED" } else { "REJECTED" }, &nonce[..nonce.len().min(16)])];
    for e in gateway.into_iter().chain(models.iter()) {
        let compose = &e.measurements.compose_hash[..e.measurements.compose_hash.len().min(16)];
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

type Flight = Shared<BoxFuture<'static, Result<Arc<Attestation>, Error>>>;

struct Inner {
    verifiers: Arc<dyn Verifiers>,
    policy: Policy,
    measurements: MeasurementPolicy,
    pins: Option<Arc<dyn PinStore>>,
    http: Arc<dyn Http>,
    on_receipt: Option<ReceiptSink>,
    observe_tls: bool,
    cache: Mutex<HashMap<String, (Instant, Arc<Attestation>)>>,
    inflight: Mutex<HashMap<String, Flight>>,
}

/// Verifies providers. Cheap to clone (shared state).
#[derive(Clone)]
pub struct Attestor {
    inner: Arc<Inner>,
}

fn cache_key(provider: &dyn Provider, model: &str) -> String {
    format!("{}:{}:{model}", provider.id(), provider.base_url())
}

impl Attestor {
    pub fn new(options: AttestorOptions) -> Self {
        let pins: Option<Arc<dyn PinStore>> = match &options.measurements.pins {
            PinsSetting::Memory => Some(Arc::new(MemoryPins::new())),
            PinsSetting::Off => None,
            PinsSetting::Store(s) => Some(s.clone()),
        };
        let observe_tls = options.observe_gateway_tls.unwrap_or_else(|| options.verifiers.can_observe_tls());
        Self {
            inner: Arc::new(Inner {
                verifiers: options.verifiers,
                policy: options.policy,
                measurements: options.measurements,
                pins,
                http: options.http,
                on_receipt: options.on_receipt,
                observe_tls,
                cache: Mutex::new(HashMap::new()),
                inflight: Mutex::new(HashMap::new()),
            }),
        }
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
    /// model enclave pass.
    pub async fn attest(&self, provider: Arc<dyn Provider>, model: &str) -> Result<Arc<Attestation>, Error> {
        let inner = &self.inner;
        let nonce = fresh_nonce();
        let evidence = provider.fetch_evidence(model, &nonce, inner.http.as_ref()).await?;
        let verify = |role: Role, raw: &RawReport| {
            let tls_host = if role == Role::Gateway && inner.observe_tls { provider.gateway_tls_host().map(str::to_string) } else { None };
            let ctx = EnclaveContext { role, nonce: nonce.clone(), tls_host };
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

        // Measurements are judged for enclaves that passed every other check.
        let mut passing: Vec<(Role, crate::enclave::Measurements)> = Vec::new();
        let mut slots: Vec<&mut VerifiedEnclave> = Vec::new();
        for e in gateway.iter_mut().chain(models.iter_mut()) {
            if e.ok {
                passing.push((e.role, e.measurements.clone()));
                slots.push(e);
            }
        }
        let verdicts =
            judge_measurements(&inner.measurements, inner.pins.as_deref(), provider.id(), model, &passing).await.map_err(|e| {
                Error::AttestationRejected {
                    provider: provider.id().into(),
                    model: model.into(),
                    failures: vec![format!("pin store: {e}")],
                    report: String::new(),
                }
            })?;
        for (e, v) in slots.into_iter().zip(verdicts) {
            e.checks.push(Check { name: CheckName::Measurements, ok: v.ok, optional: false, detail: v.detail });
            e.ok = v.ok;
        }

        let trusted: Vec<VerifiedEnclave> = gateway.iter().chain(models.iter()).filter(|e| e.ok).cloned().collect();
        // A gateway that is present must pass; models need at least one passing replica.
        let ok = gateway.as_ref().is_none_or(|g| g.ok) && models.iter().any(|e| e.ok);
        let report = format_attestation(provider.id(), model, &nonce, gateway.as_ref(), &models, ok);
        let at = now_iso();
        if !ok {
            let mut failures: Vec<String> = gateway
                .iter()
                .chain(models.iter())
                .flat_map(|e| {
                    e.checks
                        .iter()
                        .filter(|c| !c.ok && !c.optional)
                        .map(move |c| format!("{} {}: {}: {}", e.role, e.signing_address, c.name, c.detail))
                })
                .collect();
            if models.is_empty() {
                failures.push("the provider returned no model enclave evidence".into());
            }
            let changed = !failures.is_empty() && failures.iter().all(|f| f.contains(": measurements: "));
            self.receipt(Receipt::Attestation {
                at,
                ok,
                provider: provider.id().into(),
                model: model.into(),
                nonce: nonce.clone(),
                failures: failures.clone(),
                report: report.clone(),
            });
            let (provider, model) = (provider.id().to_string(), model.to_string());
            return Err(if changed {
                Error::MeasurementsChanged { provider, model, failures, report }
            } else {
                Error::AttestationRejected { provider, model, failures, report }
            });
        }
        self.receipt(Receipt::Attestation {
            at: at.clone(),
            ok,
            provider: provider.id().into(),
            model: model.into(),
            nonce: nonce.clone(),
            failures: vec![],
            report: report.clone(),
        });
        Ok(Arc::new(Attestation {
            provider: provider.id().into(),
            model: model.into(),
            nonce,
            verified_at: at,
            gateway,
            models,
            trusted,
            report,
        }))
    }

    /// As `attest`, reusing a passing result younger than `ttl`. Concurrent callers share one
    /// check. Rejections are never cached.
    pub async fn attest_cached(&self, provider: Arc<dyn Provider>, model: &str, ttl: Duration) -> Result<Arc<Attestation>, Error> {
        let key = cache_key(provider.as_ref(), model);
        if let Some((at, value)) = self.inner.cache.lock().unwrap().get(&key) {
            if at.elapsed() < ttl {
                return Ok(value.clone());
            }
        }
        let flight = {
            let mut inflight = self.inner.inflight.lock().unwrap();
            match inflight.get(&key) {
                Some(f) => f.clone(),
                None => {
                    let this = self.clone();
                    let (k, m) = (key.clone(), model.to_string());
                    let fut: BoxFuture<'static, Result<Arc<Attestation>, Error>> = async move {
                        let result = this.attest(provider, &m).await;
                        if let Ok(value) = &result {
                            this.inner.cache.lock().unwrap().insert(k.clone(), (Instant::now(), value.clone()));
                        }
                        this.inner.inflight.lock().unwrap().remove(&k);
                        result
                    }
                    .boxed();
                    let shared = fut.shared();
                    inflight.insert(key.clone(), shared.clone());
                    shared
                }
            }
        };
        flight.await
    }

    /// Forget cached results (all, or one provider/model).
    pub fn invalidate(&self, provider: Option<&dyn Provider>, model: Option<&str>) {
        let mut cache = self.inner.cache.lock().unwrap();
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
