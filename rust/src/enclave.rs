//! Every check on one enclave's evidence (SPEC §5). A provider's own "verified: true" is
//! never read. Check names are stable across languages:
//!
//!   quote, tcb, no-debug, nonce, signer-binding, key-binding, tls-observed, rtmr3, compose, gpu, measurements
//!
//! A policy may mark `tcb`, `rtmr3`, `compose` or `gpu` optional; the others are trust anchors
//! and a policy naming one is refused (`unsupported_request`).

use crate::crypto::{eth_address, normalise_public_key, strip0x};
use crate::dstack::{compose_hash_of, decode_event_log, event_value, replay_rtmr3};
use crate::error::Error;
use crate::verifiers::{QuoteError, Verifiers};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

/// One dstack enclave's evidence (SPEC §3). Unknown fields are kept in `extra` and never trusted.
///
/// Deserializing never fails for a JSON object: a field of the wrong type is left out and the
/// problem recorded in `malformed`, so one bad replica fails its own checks (`evidence_malformed`)
/// while its siblings are still judged.
#[derive(Debug, Clone, Default, Serialize)]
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
    /// JSON text or null (an object is malformed).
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
    /// Why this report's shape is wrong, when it is (set while reading it).
    #[serde(skip)]
    pub malformed: Option<String>,
}

const KNOWN: [&str; 11] = [
    "signing_address",
    "signing_algo",
    "signing_public_key",
    "signing_key",
    "request_nonce",
    "nonce",
    "intel_quote",
    "nvidia_payload",
    "event_log",
    "tls_cert_fingerprint",
    "info",
];

impl RawReport {
    /// Read a report out of provider JSON. Never fails; see the type's note.
    pub fn from_value(value: &Value) -> RawReport {
        let Some(obj) = value.as_object() else {
            return RawReport { malformed: Some("the report is not an object".into()), ..Default::default() };
        };
        let mut problems: Vec<String> = Vec::new();
        let mut string = |k: &str| -> Option<String> {
            match obj.get(k) {
                None | Some(Value::Null) => None,
                Some(Value::String(s)) => Some(s.clone()),
                Some(_) => {
                    problems.push(format!("{k} is not a string"));
                    None
                }
            }
        };
        let signing_address = string("signing_address").unwrap_or_default();
        let signing_algo = string("signing_algo");
        let signing_public_key = string("signing_public_key");
        let signing_key = string("signing_key");
        let request_nonce = string("request_nonce");
        let nonce = string("nonce");
        let intel_quote = string("intel_quote").unwrap_or_default();
        let tls_cert_fingerprint = string("tls_cert_fingerprint");
        let extra = obj.iter().filter(|(k, _)| !KNOWN.contains(&k.as_str())).map(|(k, v)| (k.clone(), v.clone())).collect();
        RawReport {
            signing_address,
            signing_algo,
            signing_public_key,
            signing_key,
            request_nonce,
            nonce,
            intel_quote,
            nvidia_payload: obj.get("nvidia_payload").cloned(),
            event_log: obj.get("event_log").cloned(),
            tls_cert_fingerprint,
            info: obj.get("info").cloned(),
            extra,
            malformed: problems.into_iter().next(),
        }
    }

    /// The NVIDIA payload as text, if any.
    pub fn nvidia_payload_text(&self) -> Option<String> {
        match &self.nvidia_payload {
            Some(Value::String(s)) if !s.is_empty() => Some(s.clone()),
            _ => None,
        }
    }

    /// Why this report cannot be judged at all (SPEC §3 shape rules), or None.
    pub fn shape_problem(&self) -> Option<String> {
        if let Some(m) = &self.malformed {
            return Some(m.clone());
        }
        let address = self.signing_address.strip_prefix("0x").or_else(|| self.signing_address.strip_prefix("0X"));
        let address = address.unwrap_or(&self.signing_address);
        if address.len() != 40 || !address.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Some("signing_address is missing or not an address".into());
        }
        if self.intel_quote.is_empty() {
            return Some("intel_quote is missing".into());
        }
        if !matches!(self.nvidia_payload, None | Some(Value::Null) | Some(Value::String(_))) {
            return Some("nvidia_payload is not JSON text".into());
        }
        // The primary name wins over its alias, even when empty.
        if self.request_nonce.as_deref().or(self.nonce.as_deref()).is_none_or(str::is_empty) {
            return Some("the report does not echo a nonce".into());
        }
        None
    }
}

impl<'de> Deserialize<'de> for RawReport {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(RawReport::from_value(&Value::deserialize(deserializer)?))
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

/// The only checks a policy may mark optional (SPEC §5). The others are the trust anchors.
pub const OPTIONAL_ALLOWED: [CheckName; 4] = [CheckName::Tcb, CheckName::Rtmr3, CheckName::Compose, CheckName::Gpu];

impl Policy {
    /// Refuse a policy that would let a trust anchor fail (`unsupported_request`).
    pub fn validate(&self) -> Result<(), Error> {
        if let Some(name) = self.optional_checks.iter().find(|n| !OPTIONAL_ALLOWED.contains(n)) {
            return Err(Error::UnsupportedRequest(format!(
                "the {name} check cannot be optional (only tcb, rtmr3, compose and gpu may be)"
            )));
        }
        if self.allowed_tcb_statuses.is_empty() {
            return Err(Error::UnsupportedRequest("allowed_tcb_statuses must list at least one status".into()));
        }
        Ok(())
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

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// A hex value shortened for a detail line; anything that is not hex is never echoed.
pub fn short_hex(s: &str) -> String {
    if s.is_empty() {
        "(none)".into()
    } else if s.bytes().all(|b| b.is_ascii_hexdigit()) {
        format!("{}…", &s[..s.len().min(16)])
    } else {
        "(not hex)".into()
    }
}

fn failed_shape(raw: &RawReport, role: Role, why: String) -> VerifiedEnclave {
    let address = strip0x(&raw.signing_address);
    let shown = if address.len() == 40 && address.bytes().all(|b| b.is_ascii_hexdigit()) { format!("0x{address}") } else { "0x?".into() };
    VerifiedEnclave {
        role,
        signing_address: shown,
        signing_public_key: None,
        tls_spki_sha256: None,
        tcb_status: "unverified".into(),
        advisory_ids: vec![],
        measurements: Measurements::default(),
        checks: vec![Check { name: CheckName::Quote, ok: false, optional: false, detail: format!("evidence_malformed: {why}") }],
        ok: false,
    }
}

/// Run every check. Never errors for a bad enclave (it returns the failed checks, a malformed
/// report as a failed `quote` check marked `evidence_malformed`); errors with
/// `verifier_unavailable`, or `unsupported_request` for a policy that makes a trust anchor optional.
pub async fn verify_enclave(
    raw: &RawReport,
    context: &EnclaveContext,
    verifiers: &dyn Verifiers,
    policy: &Policy,
) -> Result<VerifiedEnclave, Error> {
    policy.validate()?;
    let role = context.role;
    if let Some(why) = raw.shape_problem() {
        return Ok(failed_shape(raw, role, why));
    }
    let mut checks: Vec<Check> = Vec::new();
    let mut add = |name: CheckName, ok: bool, detail: String| {
        checks.push(Check { name, ok, optional: !ok && policy.optional_checks.contains(&name), detail });
    };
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
            // The hardware trust anchor failed: this is the only check, and it is never optional.
            out.checks = vec![Check {
                name: CheckName::Quote,
                ok: false,
                optional: false,
                detail: format!("Intel's check of the quote failed: {message}"),
            }];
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
        if !is_hex64(fp) {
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
        if let Some(host) = &context.tls_host
            && verifiers.can_observe_tls()
        {
            observed = Some(verifiers.tls_spki(host).await?.to_ascii_lowercase());
        }
        let fp = observed.clone().or(claimed_fp.clone()).unwrap_or_default();
        let bound = bound_to_fp(&fp);
        let source = if observed.is_some() { "observed" } else { "claimed" };
        add(CheckName::SignerBinding, bound, format!("signing address and {source} TLS key {} bound in report data", short_hex(&fp)));
        // Only asked for when the caller will pin TLS to this key; an E2EE wire does not need it.
        if let Some(host) = &context.tls_host {
            // Observed is not enough: the key we saw must be the one the quote commits to. Only then is it a pin.
            let good = observed.is_some() && bound;
            if good {
                out.tls_spki_sha256 = observed.clone();
            }
            let detail = match &observed {
                None => "the TLS key could not be observed here".to_string(),
                Some(_) if good => format!("the key {host} presented to us is the bound one"),
                Some(o) => format!("{host} presented {}, which the quote does not bind", short_hex(o)),
            };
            add(CheckName::TlsObserved, good, detail);
        }
    } else {
        let padded = format!("{address:0<64}");
        add(CheckName::SignerBinding, rd_first == padded, format!("signing address 0x{address} bound in report data"));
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

    // Only measured values fill measurements (SPEC §5): the report's info.* fields are claims,
    // shown in details, never used for policy or pins.
    let info = raw.info.as_ref();
    let claim = |k: &str| info.and_then(|i| i.get(k)).and_then(Value::as_str).map(strip0x);
    let (mut compose_hash, mut os_image_hash, mut app_id) = (String::new(), String::new(), String::new());
    type Replayed = (bool, bool, Option<String>, Option<String>, Option<String>);
    let replay = (|| -> Result<Replayed, String> {
        let tcb_info = maybe_json(info.and_then(|i| i.get("tcb_info")))?;
        let log = raw.event_log.as_ref().filter(|v| !v.is_null()).or_else(|| tcb_info.as_ref().and_then(|t| t.get("event_log")));
        let events = decode_event_log(log)?;
        let rtmr_ok = replay_rtmr3(&events)? == hex::encode(&facts.rt_mr3);
        let logged = event_value(&events, "compose-hash").map(str::to_string);
        let computed = tcb_info.as_ref().and_then(|t| t.get("app_compose")).and_then(Value::as_str).map(compose_hash_of);
        let compose_ok = match &computed {
            Some(c) => Some(c) == logged.as_ref() && mr_config_id == format!("01{c:0<94}"),
            None => false,
        };
        let (os, app) = if rtmr_ok {
            (event_value(&events, "os-image-hash").map(str::to_string), event_value(&events, "app-id").map(str::to_string))
        } else {
            (None, None)
        };
        Ok((rtmr_ok, compose_ok, computed, os, app))
    })();
    match replay {
        Ok((rtmr_ok, compose_ok, computed, os, app)) => {
            add(CheckName::Rtmr3, rtmr_ok, "event log replays to the quote's RTMR3".into());
            os_image_hash = os.unwrap_or_default();
            app_id = app.unwrap_or_default();
            let shown = computed.as_deref().map(short_hex).unwrap_or_else(|| "missing".into());
            let claimed = match claim("compose_hash") {
                Some(c) if !compose_ok => format!("; the report claims {}", short_hex(&c)),
                _ => String::new(),
            };
            if rtmr_ok && compose_ok {
                compose_hash = computed.unwrap_or_default();
            }
            add(CheckName::Compose, compose_ok, format!("app compose hash {shown} bound in MRCONFIGID and RTMR3{claimed}"));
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
