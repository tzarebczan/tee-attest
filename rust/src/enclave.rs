//! Every check on one enclave's evidence (SPEC §5). A provider's own "verified: true" is
//! never read. Check names are stable across languages:
//!
//!   quote, tcb, no-debug, nonce, signer-binding, key-binding, tls-observed, rtmr3, compose, gpu, measurements
//!
//! A policy may mark a check optional; every other check must pass.

use crate::crypto::{eth_address, normalise_public_key, strip0x};
use crate::dstack::{compose_hash_of, decode_event_log, event_value, replay_rtmr3};
use crate::error::Error;
use crate::verifiers::{QuoteError, Verifiers};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

/// One dstack enclave's evidence (SPEC §3). Unknown fields are kept in `extra` and never trusted.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RawReport {
    pub signing_address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing_algo: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing_public_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_nonce: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    pub intel_quote: String,
    /// JSON text (or, leniently, a JSON object) or null.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nvidia_payload: Option<Value>,
    /// Array, or JSON text of one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_log: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_cert_fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub info: Option<Value>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl RawReport {
    /// The NVIDIA payload as text, if any.
    pub fn nvidia_payload_text(&self) -> Option<String> {
        match &self.nvidia_payload {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) if s.is_empty() => None,
            Some(Value::String(s)) => Some(s.clone()),
            Some(other) => Some(other.to_string()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Model,
    Gateway,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Model => "model",
            Role::Gateway => "gateway",
        }
    }
}

impl std::fmt::Display for Role {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The stable check names (SPEC §5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CheckName {
    #[serde(rename = "quote")]
    Quote,
    #[serde(rename = "tcb")]
    Tcb,
    #[serde(rename = "no-debug")]
    NoDebug,
    #[serde(rename = "nonce")]
    Nonce,
    #[serde(rename = "signer-binding")]
    SignerBinding,
    #[serde(rename = "key-binding")]
    KeyBinding,
    #[serde(rename = "tls-observed")]
    TlsObserved,
    #[serde(rename = "rtmr3")]
    Rtmr3,
    #[serde(rename = "compose")]
    Compose,
    #[serde(rename = "gpu")]
    Gpu,
    #[serde(rename = "measurements")]
    Measurements,
}

impl CheckName {
    pub fn as_str(self) -> &'static str {
        match self {
            CheckName::Quote => "quote",
            CheckName::Tcb => "tcb",
            CheckName::NoDebug => "no-debug",
            CheckName::Nonce => "nonce",
            CheckName::SignerBinding => "signer-binding",
            CheckName::KeyBinding => "key-binding",
            CheckName::TlsObserved => "tls-observed",
            CheckName::Rtmr3 => "rtmr3",
            CheckName::Compose => "compose",
            CheckName::Gpu => "gpu",
            CheckName::Measurements => "measurements",
        }
    }
}

impl std::fmt::Display for CheckName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Check {
    pub name: CheckName,
    pub ok: bool,
    /// A failed check the policy marked optional: reported, not fatal.
    #[serde(default)]
    pub optional: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Measurements {
    pub mr_td: String,
    pub compose_hash: String,
    pub os_image_hash: String,
    pub app_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifiedEnclave {
    pub role: Role,
    /// `0x` + 40 lowercase hex.
    pub signing_address: String,
    /// Uncompressed secp256k1 key (`04‖x‖y` hex): the encryption target. None when the enclave publishes none.
    pub signing_public_key: Option<String>,
    /// Gateway only: SHA-256 of the TLS SPKI the client observed and found bound in the quote.
    pub tls_spki_sha256: Option<String>,
    pub tcb_status: String,
    pub advisory_ids: Vec<String>,
    pub measurements: Measurements,
    pub checks: Vec<Check>,
    pub ok: bool,
}

impl VerifiedEnclave {
    pub fn check(&self, name: CheckName) -> Option<&Check> {
        self.checks.iter().find(|c| c.name == name)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    /// Intel TCB statuses accepted. Default `["UpToDate"]`.
    pub allowed_tcb_statuses: Vec<String>,
    /// Require NVIDIA GPU evidence on model enclaves. Default true.
    pub require_gpu: bool,
    /// Checks that may fail without rejecting the enclave (reported either way). Default none.
    pub optional_checks: Vec<CheckName>,
}

impl Default for Policy {
    fn default() -> Self {
        Self { allowed_tcb_statuses: vec!["UpToDate".into()], require_gpu: true, optional_checks: vec![] }
    }
}

#[derive(Debug, Clone)]
pub struct EnclaveContext {
    pub role: Role,
    pub nonce: String,
    /// Gateway with TLS binding: the host whose TLS key the quote binds (asks for `tls-observed`).
    pub tls_host: Option<String>,
}

fn maybe_json(value: Option<&Value>) -> Result<Option<Value>, String> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => serde_json::from_str(s).map(Some).map_err(|e| format!("tcb_info is not JSON: {e}")),
        Some(v) => Ok(Some(v.clone())),
    }
}

fn short(s: &str, n: usize) -> &str {
    &s[..s.len().min(n)]
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Run every check. Never errors for a bad enclave (it returns the failed checks);
/// errors only with `verifier_unavailable`.
pub async fn verify_enclave(
    raw: &RawReport,
    context: &EnclaveContext,
    verifiers: &dyn Verifiers,
    policy: &Policy,
) -> Result<VerifiedEnclave, Error> {
    let mut checks: Vec<Check> = Vec::new();
    let mut add = |name: CheckName, ok: bool, detail: String| {
        checks.push(Check { name, ok, optional: !ok && policy.optional_checks.contains(&name), detail });
    };
    let role = context.role;
    let nonce = context.nonce.as_str();
    let address = strip0x(&raw.signing_address);
    let public_key = normalise_public_key(raw.signing_public_key.as_deref().or(raw.signing_key.as_deref()));
    let mut out = VerifiedEnclave {
        role,
        signing_address: format!("0x{address}"),
        signing_public_key: public_key.clone(),
        tls_spki_sha256: None,
        tcb_status: "unverified".into(),
        advisory_ids: vec![],
        measurements: Measurements::default(),
        checks: vec![],
        ok: false,
    };

    let facts = match verifiers.tdx_quote(&raw.intel_quote).await {
        Ok(facts) => facts,
        Err(QuoteError::Unavailable(message)) => return Err(Error::VerifierUnavailable(message)),
        Err(QuoteError::Bad(message)) => {
            add(CheckName::Quote, false, format!("Intel's check of the quote failed: {message}"));
            out.ok = checks.iter().all(|c| c.ok || c.optional);
            out.checks = checks;
            return Ok(out);
        }
    };
    let report_data = hex::encode(&facts.report_data);
    let mr_config_id = hex::encode(&facts.mr_config_id);
    add(CheckName::Quote, true, "Intel DCAP signature chain verified".into());
    let advisories = if facts.advisory_ids.is_empty() { String::new() } else { format!(", advisories {}", facts.advisory_ids.join(",")) };
    add(CheckName::Tcb, policy.allowed_tcb_statuses.contains(&facts.tcb_status), format!("TCB status {}{advisories}", facts.tcb_status));
    add(CheckName::NoDebug, !facts.debug_enabled, if facts.debug_enabled { "a DEBUG enclave" } else { "debug bit clear" }.into());

    let echoed = raw.request_nonce.as_deref().or(raw.nonce.as_deref()).unwrap_or("").to_ascii_lowercase();
    let rd_nonce = report_data.get(64..128).unwrap_or("");
    add(CheckName::Nonce, echoed == nonce && rd_nonce == nonce, "our nonce is in the quote's report data".into());

    // report_data[0..32]: the signing address, zero padded; or, for a TLS-bound gateway,
    // sha256(address ‖ sha256(TLS SPKI)).
    let rd_first = report_data.get(0..64).unwrap_or("");
    let claimed_fp = raw.tls_cert_fingerprint.as_deref().map(strip0x);
    let bound_to_fp = |fp: &str| {
        if address.len() != 40 || !is_hex64(fp) {
            return false;
        }
        let (Ok(a), Ok(f)) = (hex::decode(&address), hex::decode(fp)) else { return false };
        let mut h = Sha256::new();
        h.update(a);
        h.update(f);
        rd_first == hex::encode(h.finalize())
    };
    if role == Role::Gateway && (context.tls_host.is_some() || claimed_fp.is_some()) {
        let mut observed: Option<String> = None;
        if let Some(host) = &context.tls_host {
            if verifiers.can_observe_tls() {
                observed = Some(verifiers.tls_spki(host).await?);
            }
        }
        let fp = observed.clone().or(claimed_fp.clone()).unwrap_or_default();
        add(CheckName::SignerBinding, bound_to_fp(&fp), format!("signing address and TLS key {}… bound in report data", short(&fp, 16)));
        // Only asked for when the caller will pin TLS to this key; an E2EE wire does not need it.
        if let Some(host) = &context.tls_host {
            if let Some(o) = &observed {
                out.tls_spki_sha256 = Some(o.clone());
            }
            add(
                CheckName::TlsObserved,
                observed.is_some(),
                if observed.is_some() {
                    format!("the key {host} presented to us is the bound one")
                } else {
                    "the TLS key could not be observed here".into()
                },
            );
        }
    } else {
        let padded = format!("{address:0<64}");
        add(
            CheckName::SignerBinding,
            address.len() == 40 && rd_first == padded,
            format!("signing address 0x{address} bound in report data"),
        );
    }
    if role == Role::Model {
        let key_bound = public_key
            .as_deref()
            .and_then(|k| hex::decode(k).ok())
            .and_then(|k| eth_address(&k).ok())
            .map(|a| strip0x(&a) == address)
            .unwrap_or(false);
        add(
            CheckName::KeyBinding,
            key_bound,
            if public_key.is_some() {
                "the encryption key is the key behind the bound address"
            } else {
                "the enclave published no encryption key"
            }
            .into(),
        );
    }

    let info = raw.info.as_ref();
    let info_str = |k: &str| info.and_then(|i| i.get(k)).and_then(Value::as_str).map(strip0x);
    let mut compose_hash = info_str("compose_hash").unwrap_or_else(|| mr_config_id.get(2..66).unwrap_or("").to_string());
    let mut os_image_hash = info_str("os_image_hash").unwrap_or_default();
    let mut app_id = info_str("app_id").unwrap_or_default();
    type Replayed = (bool, bool, Option<String>, Option<String>, Option<String>);
    let replay = (|| -> Result<Replayed, String> {
        let tcb_info = maybe_json(info.and_then(|i| i.get("tcb_info")))?;
        let log = raw.event_log.as_ref().filter(|v| !v.is_null()).or_else(|| tcb_info.as_ref().and_then(|t| t.get("event_log")));
        let events = decode_event_log(log)?;
        let rtmr_ok = replay_rtmr3(&events)? == hex::encode(&facts.rt_mr3);
        let logged = event_value(&events, "compose-hash").map(str::to_string);
        let os = event_value(&events, "os-image-hash").map(str::to_string);
        let app = event_value(&events, "app-id").map(str::to_string);
        let computed =
            tcb_info.as_ref().and_then(|t| t.get("app_compose")).and_then(Value::as_str).filter(|s| !s.is_empty()).map(compose_hash_of);
        let compose_ok = match &computed {
            Some(c) => Some(c) == logged.as_ref() && mr_config_id == format!("01{c:0<94}"),
            None => false,
        };
        Ok((rtmr_ok, compose_ok, computed, os, app))
    })();
    match replay {
        Ok((rtmr_ok, compose_ok, computed, os, app)) => {
            add(CheckName::Rtmr3, rtmr_ok, "event log replays to the quote's RTMR3".into());
            // Values taken from a replayed log are measured; the report's own fields are only claims.
            if let Some(os) = os {
                os_image_hash = os;
            }
            if let Some(app) = app {
                app_id = app;
            }
            let shown = computed.as_deref().map(|c| short(c, 16).to_string()).unwrap_or_else(|| "missing".into());
            if let Some(c) = computed {
                compose_hash = c;
            }
            add(CheckName::Compose, compose_ok, format!("app compose hash {shown} bound in MRCONFIGID and RTMR3"));
        }
        Err(message) => {
            add(CheckName::Rtmr3, false, format!("event log check failed: {message}"));
            add(CheckName::Compose, false, "no replayable event log, so the compose hash is unbound".into());
        }
    }

    let payload = raw.nvidia_payload_text();
    if role == Role::Model && (policy.require_gpu || payload.is_some()) {
        match payload {
            None => add(CheckName::Gpu, false, "no GPU evidence in the report".into()),
            Some(p) => {
                let verdict = verifiers.gpu_evidence(&p, nonce).await?;
                add(CheckName::Gpu, verdict.pass, verdict.detail);
            }
        }
    }

    out.tcb_status = facts.tcb_status.clone();
    out.advisory_ids = facts.advisory_ids.clone();
    out.measurements = Measurements { mr_td: hex::encode(&facts.mr_td), compose_hash, os_image_hash, app_id };
    out.ok = checks.iter().all(|c| c.ok || c.optional);
    out.checks = checks;
    Ok(out)
}
