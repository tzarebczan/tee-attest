//! Layer 3: provider adapters (UNIVERSAL §9).
//!
//! An adapter is one file. It says what the provider's evidence looks like and which
//! report-data rule the provider uses, and turns a request into a [`Bundle`]. It verifies
//! nothing: every check runs in the engine, the same for all providers, so an adapter
//! cannot make a check weaker.
//!
//! To add a provider: write `providers/<id>.rs` with a unit struct implementing
//! [`ProviderAdapter`], and add it to [`BUILTIN`]. A host can also register one as data
//! ([`ProviderDescriptor`]) or, in Rust, pass its own adapter to
//! [`crate::engine::verify_with_adapter`].

pub mod aws_nitro;
pub mod browser_tee;
pub mod custom;
pub mod dstack_report;
pub mod gcp_cvm;
pub mod near;
pub mod phala_dstack;
pub mod sandbox;
pub mod tank;
pub mod venice;

use crate::bindings::Binding;
use crate::error::VerifyError;
use crate::hardware::HardwareEvidence;
use crate::model::{BindingSpec, Request};
use crate::trust::Host;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// A dstack workload: the runtime event log and the app compose text the quote should bind.
#[derive(Debug, Clone, Default)]
pub struct DstackWorkload {
    pub event_log: Option<Value>,
    pub app_compose: Option<String>,
    /// The provider's own claim of the compose hash: shown when the check fails, never trusted.
    pub claimed_compose_hash: Option<String>,
}

/// A request in the engine's terms.
#[derive(Debug, Clone)]
pub struct Bundle {
    pub hardware: HardwareEvidence,
    pub binding: Binding,
    /// When set, `rtmr3` and `compose` run.
    pub dstack: Option<DstackWorkload>,
    /// dstack model enclaves: `Some(evidence present)` when the `gpu` check applies. This
    /// engine cannot reach NVIDIA's service, so the check fails here unless the policy makes
    /// it optional; a host with network access judges it (SPEC §4).
    pub gpu: Option<bool>,
    /// The workload digest the guest says it runs, as `evidence.workload_digest`. A claim: it
    /// counts only when the binding commits to it and it is the pinned one.
    pub workload_digest: Option<String>,
    /// Optional TPM 2.0 quote + TCG2 event log bound to the hardware report via qualifying_data.
    pub tpm: Option<crate::hardware::tpm2::Tpm2Evidence>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProviderInfo {
    pub id: String,
    pub title: String,
    /// `supported`: verified against real evidence. `preview`: built from the provider's
    /// published formats, not yet run against its live evidence.
    pub status: &'static str,
    pub hardware: Vec<String>,
    /// The evidence object the adapter reads.
    pub evidence: String,
    /// The report-data rules offered, the default first.
    pub bindings: Vec<String>,
    /// Known gaps: what a passing verdict does not cover for this provider.
    pub gaps: Vec<String>,
    pub builtin: bool,
}

pub trait ProviderAdapter: Sync {
    fn info(&self) -> ProviderInfo;
    /// Read the request's evidence into canonical form and pick the binding. No verification.
    fn bundle(&self, request: &Request) -> Result<Bundle, VerifyError>;
}

pub static BUILTIN: [&dyn ProviderAdapter; 9] = [
    &near::Near,
    &venice::Venice,
    &phala_dstack::PhalaDstack,
    &gcp_cvm::GcpCvm,
    &aws_nitro::AwsNitro,
    &tank::Tank,
    &sandbox::Sandbox,
    &browser_tee::BrowserTee,
    &custom::Custom,
];

/// A provider registered by the host as data: canonical evidence and one fixed rule.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderDescriptor {
    /// Lowercase letters, digits and `-`; not a built-in id.
    pub id: String,
    #[serde(default)]
    pub title: String,
    /// Some of `tdx`, `sev-snp`, `nitro`.
    pub hardware: Vec<String>,
    /// The provider's report-data rule: a name, or a rule given as data.
    pub binding: BindingSpec,
    /// A dstack workload: `rtmr3` and `compose` always run (TDX only).
    #[serde(default)]
    pub dstack: bool,
    #[serde(default)]
    pub gaps: Vec<String>,
}

pub const HARDWARE_KINDS: [&str; 3] = ["tdx", "sev-snp", "nitro"];

fn valid_id(id: &str) -> bool {
    (2..=40).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') && !id.starts_with('-')
}

/// Refuse host registrations that shadow a built-in provider or cannot work.
pub fn validate_host(host: &Host) -> Result<(), VerifyError> {
    let mut seen: Vec<&str> = Vec::new();
    for descriptor in &host.providers {
        let id = descriptor.id.as_str();
        if !valid_id(id) {
            return Err(VerifyError::unsupported(format!("provider id {id:?} must be 2 to 40 of a-z, 0-9 and '-'")));
        }
        if BUILTIN.iter().any(|a| a.info().id == id) || seen.contains(&id) {
            return Err(VerifyError::unsupported(format!("provider {id:?} is already registered")));
        }
        seen.push(id);
        if descriptor.hardware.is_empty() || descriptor.hardware.iter().any(|h| !HARDWARE_KINDS.contains(&h.as_str())) {
            return Err(VerifyError::unsupported(format!("provider {id:?}: hardware must name some of {}", HARDWARE_KINDS.join(", "))));
        }
        if descriptor.dstack && descriptor.hardware.iter().any(|h| h != "tdx") {
            return Err(VerifyError::unsupported(format!("provider {id:?}: a dstack workload needs TDX only")));
        }
        let binding = Binding::resolve(Some(&descriptor.binding), &custom::OFFERED, id)?;
        for hardware in &descriptor.hardware {
            binding.validate_hardware(hardware)?;
        }
    }
    Ok(())
}

/// The adapter for a provider id: a built-in one, or one the host registered.
pub fn find<'a>(id: &str, host: &'a Host) -> Result<Box<dyn ProviderAdapter + 'a>, VerifyError> {
    validate_host(host)?;
    if let Some(adapter) = BUILTIN.iter().copied().find(|a| a.info().id == id) {
        return Ok(Box::new(Static(adapter)));
    }
    if let Some(descriptor) = host.providers.iter().find(|d| d.id == id) {
        return Ok(Box::new(custom::Described(descriptor)));
    }
    let known: Vec<String> = list(host)?.into_iter().map(|p| p.id).collect();
    Err(VerifyError::unsupported(format!("unknown provider {id:?}; known: {}", known.join(", "))))
}

struct Static(&'static dyn ProviderAdapter);

impl ProviderAdapter for Static {
    fn info(&self) -> ProviderInfo {
        self.0.info()
    }
    fn bundle(&self, request: &Request) -> Result<Bundle, VerifyError> {
        self.0.bundle(request)
    }
}

/// Every provider: the built-in ones, then the host's.
pub fn list(host: &Host) -> Result<Vec<ProviderInfo>, VerifyError> {
    validate_host(host)?;
    let mut out: Vec<ProviderInfo> = BUILTIN.iter().map(|a| a.info()).collect();
    out.extend(host.providers.iter().map(|d| custom::Described(d).info()));
    Ok(out)
}

fn default_one_or_many() -> Vec<String> {
    vec![]
}

fn one_or_many<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Vec<String>, D::Error> {
    use serde::de::Error;
    match Value::deserialize(deserializer)? {
        Value::String(s) => Ok(vec![s]),
        Value::Array(items) => {
            items.into_iter().map(|v| v.as_str().map(str::to_string).ok_or_else(|| D::Error::custom("certs must be strings"))).collect()
        }
        _ => Err(D::Error::custom("certs must be a string or a list of strings")),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TdxPart {
    quote: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SnpPart {
    report: String,
    /// PEM text or binary certificates that came with the report.
    #[serde(default = "default_one_or_many", deserialize_with = "one_or_many")]
    certs: Vec<String>,
    /// The GHCB certificate table (`auxblob`) that came with the report.
    #[serde(default)]
    cert_table: Option<String>,
    /// The processor product, for reports that do not say (before version 3).
    #[serde(default)]
    product: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NitroPart {
    document: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CanonicalEvidence {
    #[serde(default)]
    tdx: Option<TdxPart>,
    #[serde(default)]
    snp: Option<SnpPart>,
    #[serde(default)]
    nitro: Option<NitroPart>,
    #[serde(default)]
    event_log: Option<Value>,
    #[serde(default)]
    app_compose: Option<String>,
    #[serde(default)]
    workload_digest: Option<String>,
    #[serde(default)]
    tpm: Option<crate::hardware::tpm2::Tpm2Evidence>,
}

/// Canonical evidence, read.
pub struct Canonical {
    pub hardware: HardwareEvidence,
    pub dstack: Option<DstackWorkload>,
    pub workload_digest: Option<String>,
    pub tpm: Option<crate::hardware::tpm2::Tpm2Evidence>,
}

impl Canonical {
    pub fn bundle(self, binding: Binding) -> Bundle {
        Bundle {
            hardware: self.hardware,
            binding,
            dstack: self.dstack,
            gpu: None,
            workload_digest: self.workload_digest,
            tpm: self.tpm,
        }
    }
}

/// The digest a guest says it runs. One that is not a digest is malformed evidence.
pub(crate) fn claimed_digest(claim: Option<String>, provider: &str) -> Result<Option<String>, VerifyError> {
    match claim {
        Some(digest) if !crate::workload::is_digest(&digest) => {
            Err(VerifyError::malformed(format!("{provider}: workload_digest is not 64 lowercase hex characters")))
        }
        other => Ok(other),
    }
}

const MAX_EVIDENCE: usize = 64 * 1024;

/// Read the canonical evidence object (UNIVERSAL §3.2): exactly one of `tdx`, `snp`, `nitro`,
/// for TDX optionally a dstack `event_log` and `app_compose`, and optionally the
/// `workload_digest` the guest says it runs.
pub fn canonical(evidence: &Value, allowed: &[String], provider: &str) -> Result<Canonical, VerifyError> {
    let parsed: CanonicalEvidence = serde_json::from_value(evidence.clone())
        .map_err(|e| VerifyError::malformed(format!("{provider}: the evidence object is not in the canonical shape: {e}")))?;
    let workload = (parsed.event_log.is_some() || parsed.app_compose.is_some()).then(|| DstackWorkload {
        event_log: parsed.event_log.clone(),
        app_compose: parsed.app_compose.clone(),
        claimed_compose_hash: None,
    });
    let hardware = match (parsed.tdx, parsed.snp, parsed.nitro) {
        (Some(tdx), None, None) => HardwareEvidence {
            kind: "tdx".into(),
            body: crate::encoding::binary("tdx.quote", &tdx.quote, MAX_EVIDENCE)?,
            ..Default::default()
        },
        (None, Some(snp), None) => {
            let mut certs = Vec::new();
            for (i, text) in snp.certs.iter().enumerate() {
                certs.extend(crate::encoding::certificates(&format!("snp.certs[{i}]"), text)?);
            }
            if let Some(table) = &snp.cert_table {
                let table = crate::encoding::binary("snp.cert_table", table, MAX_EVIDENCE)?;
                let entries =
                    crate::hardware::snp::cert_table(&table).map_err(|e| VerifyError::malformed(format!("snp.cert_table: {e}")))?;
                // A table may carry entries that are not certificates. The chain is verified
                // whatever its source, so those are left out.
                certs.extend(entries.into_iter().filter(|der| crate::x509::Cert::from_der(der).is_ok()));
            }
            HardwareEvidence {
                kind: "sev-snp".into(),
                body: crate::encoding::binary("snp.report", &snp.report, MAX_EVIDENCE)?,
                certs,
                product_hint: snp.product,
                ..Default::default()
            }
        }
        (None, None, Some(nitro)) => HardwareEvidence {
            kind: "nitro".into(),
            body: crate::encoding::binary("nitro.document", &nitro.document, MAX_EVIDENCE)?,
            ..Default::default()
        },
        _ => return Err(VerifyError::malformed(format!("{provider}: the evidence object must have exactly one of tdx, snp, nitro"))),
    };
    if !allowed.contains(&hardware.kind) {
        return Err(VerifyError::unsupported(format!("{provider} does not attest with {}; it uses {}", hardware.kind, allowed.join(", "))));
    }
    if workload.is_some() && hardware.kind != "tdx" {
        return Err(VerifyError::unsupported("event_log and app_compose describe a dstack workload, which needs a TDX quote"));
    }
    Ok(Canonical { hardware, dstack: workload, workload_digest: claimed_digest(parsed.workload_digest, provider)?, tpm: parsed.tpm })
}

pub(crate) fn kinds(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| s.to_string()).collect()
}
