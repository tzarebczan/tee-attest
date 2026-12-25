//! Reading one dstack enclave report (SPEC §3) into a bundle. Shared by the NEAR AI and
//! Venice adapters, whose enclaves use the same report and the same report-data rule.

use super::{Bundle, DstackWorkload};
use crate::bindings::{Binding, DstackSigner};
use crate::error::VerifyError;
use crate::hardware::HardwareEvidence;
use crate::model::Request;
use serde::Deserialize;
use serde_json::Value;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    /// `model` or `gateway`.
    role: String,
    /// The provider's report for one enclave, as received.
    report: Value,
}

fn strip0x(value: &str) -> String {
    value.strip_prefix("0x").or_else(|| value.strip_prefix("0X")).unwrap_or(value).to_ascii_lowercase()
}

fn is_hex(value: &str, len: usize) -> bool {
    value.len() == len && value.bytes().all(|b| b.is_ascii_hexdigit())
}

/// A field that must be a string when present. The primary name wins over its alias, even
/// when empty (SPEC §3).
fn text<'a>(provider: &str, report: &'a Value, names: &[&str]) -> Result<Option<&'a str>, VerifyError> {
    for name in names {
        match report.get(*name) {
            None | Some(Value::Null) => continue,
            Some(Value::String(s)) => return Ok(Some(s)),
            Some(_) => return Err(VerifyError::malformed(format!("{provider}: {name} is not a string"))),
        }
    }
    Ok(None)
}

/// An object, or JSON text of one. Anything unreadable is treated as absent, so the checks
/// that need it fail.
fn object_or_text(value: Option<&Value>) -> Option<Value> {
    match value? {
        Value::String(s) => serde_json::from_str::<Value>(s).ok().filter(Value::is_object),
        v if v.is_object() => Some(v.clone()),
        _ => None,
    }
}

pub fn bundle(provider: &str, request: &Request, roles: &[&str]) -> Result<Bundle, VerifyError> {
    let envelope: Envelope = serde_json::from_value(request.evidence.clone())
        .map_err(|e| VerifyError::malformed(format!("{provider}: evidence must be {{\"role\", \"report\"}}: {e}")))?;
    if !roles.contains(&envelope.role.as_str()) {
        return Err(VerifyError::unsupported(format!("{provider}: role {:?} is not one of {}", envelope.role, roles.join(", "))));
    }
    let gateway = envelope.role == "gateway";
    let report = &envelope.report;
    if !report.is_object() {
        return Err(VerifyError::malformed(format!("{provider}: the enclave report is not an object")));
    }
    let malformed = |what: &str| VerifyError::malformed(format!("{provider}: {what}"));

    let address = strip0x(text(provider, report, &["signing_address"])?.unwrap_or_default());
    if !is_hex(&address, 40) {
        return Err(malformed("signing_address is missing or not an address"));
    }
    let quote = text(provider, report, &["intel_quote"])?.unwrap_or_default();
    if quote.is_empty() {
        return Err(malformed("intel_quote is missing"));
    }
    let quote = hex::decode(strip0x(quote)).map_err(|_| malformed("intel_quote is not hex"))?;
    let echoed_nonce = text(provider, report, &["request_nonce", "nonce"])?.unwrap_or_default().to_ascii_lowercase();
    if echoed_nonce.is_empty() {
        return Err(malformed("the report does not echo a nonce"));
    }
    let gpu_present = match report.get("nvidia_payload") {
        None | Some(Value::Null) => false,
        Some(Value::String(s)) => !s.is_empty(),
        Some(_) => return Err(malformed("nvidia_payload is not JSON text")),
    };
    let public_key = text(provider, report, &["signing_public_key", "signing_key"])?.map(strip0x).and_then(|key| {
        if is_hex(&key, 128) {
            Some(format!("04{key}"))
        } else if is_hex(&key, 130) && key.starts_with("04") {
            Some(key)
        } else {
            None
        }
    });
    let claimed_tls_fingerprint = text(provider, report, &["tls_cert_fingerprint"])?.map(strip0x);

    let info = report.get("info");
    let tcb_info = object_or_text(info.and_then(|i| i.get("tcb_info")));
    let event_log =
        report.get("event_log").filter(|v| !v.is_null()).cloned().or_else(|| tcb_info.as_ref().and_then(|t| t.get("event_log")).cloned());
    let app_compose = tcb_info.as_ref().and_then(|t| t.get("app_compose")).and_then(Value::as_str).map(str::to_string);
    let claimed_compose_hash = info.and_then(|i| i.get("compose_hash")).and_then(Value::as_str).map(strip0x);

    Ok(Bundle {
        hardware: HardwareEvidence { kind: "tdx".into(), body: quote, ..Default::default() },
        binding: Binding::DstackSigner(DstackSigner { address, public_key, gateway, echoed_nonce, claimed_tls_fingerprint }),
        dstack: Some(DstackWorkload { event_log, app_compose, claimed_compose_hash }),
        gpu: (!gateway && (request.policy.require_gpu || gpu_present)).then_some(gpu_present),
        workload_digest: None,
        tpm: None,
    })
}

pub const EVIDENCE: &str = "{ role: \"model\" | \"gateway\", report: one enclave's report as the provider returned it (SPEC §3) }";

pub fn gaps() -> Vec<String> {
    vec![
        "The gpu check needs NVIDIA's service, which this offline engine cannot reach: it fails here unless the policy lists gpu in optional_checks. The language packages' Attestor judges it (SPEC §4).".into(),
        "One enclave per request. The whole attestation (gateway plus every model enclave, pins, reply signatures) is the Attestor's (SPEC §7, §9).".into(),
        "GPU evidence is not bound to the TD (SPEC §13).".into(),
    ]
}
