//! The request and the verdict (UNIVERSAL §3, §8). Both are JSON, the same in every surface.
//!
//! A request is written by the party that relies on the verdict. It carries evidence, what
//! that party expects the evidence to commit to, and its policy. It cannot carry the time or
//! a trust root: those are the host's ([`crate::trust::Host`]). Unknown fields are refused,
//! so a misspelt option is an error and never a silently weaker check.

use crate::error::VerifyError;
use crate::workload::{WorkloadManifest, compute_workload_digest};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

/// The stable check names (SPEC §5, UNIVERSAL §6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CheckName {
    #[serde(rename = "quote")]
    Quote,
    #[serde(rename = "tcb")]
    Tcb,
    #[serde(rename = "no-debug")]
    NoDebug,
    #[serde(rename = "guest-policy")]
    GuestPolicy,
    #[serde(rename = "nonce")]
    Nonce,
    #[serde(rename = "report-data")]
    ReportData,
    #[serde(rename = "channel-binding")]
    ChannelBinding,
    #[serde(rename = "signer-binding")]
    SignerBinding,
    #[serde(rename = "key-binding")]
    KeyBinding,
    #[serde(rename = "tls-observed")]
    TlsObserved,
    #[serde(rename = "workload")]
    Workload,
    #[serde(rename = "freshness")]
    Freshness,
    #[serde(rename = "rtmr3")]
    Rtmr3,
    #[serde(rename = "compose")]
    Compose,
    #[serde(rename = "gpu")]
    Gpu,
    #[serde(rename = "tpm")]
    Tpm,
    #[serde(rename = "measurements")]
    Measurements,
}

impl CheckName {
    pub fn as_str(self) -> &'static str {
        match self {
            CheckName::Quote => "quote",
            CheckName::Tcb => "tcb",
            CheckName::NoDebug => "no-debug",
            CheckName::GuestPolicy => "guest-policy",
            CheckName::Nonce => "nonce",
            CheckName::ReportData => "report-data",
            CheckName::ChannelBinding => "channel-binding",
            CheckName::SignerBinding => "signer-binding",
            CheckName::KeyBinding => "key-binding",
            CheckName::TlsObserved => "tls-observed",
            CheckName::Workload => "workload",
            CheckName::Freshness => "freshness",
            CheckName::Rtmr3 => "rtmr3",
            CheckName::Compose => "compose",
            CheckName::Gpu => "gpu",
            CheckName::Tpm => "tpm",
            CheckName::Measurements => "measurements",
        }
    }
}

impl std::fmt::Display for CheckName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The only checks a policy may mark optional (SPEC §5). The others are the trust anchors.
pub const OPTIONAL_ALLOWED: [CheckName; 4] = [CheckName::Tcb, CheckName::Rtmr3, CheckName::Compose, CheckName::Gpu];

/// The checks that tie evidence to the caller. At least one must run and all that run must pass.
pub const BINDING_CHECKS: [CheckName; 5] =
    [CheckName::Nonce, CheckName::ReportData, CheckName::ChannelBinding, CheckName::SignerBinding, CheckName::KeyBinding];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Check {
    pub name: CheckName,
    pub ok: bool,
    /// A failed check the policy marked optional: reported, not fatal.
    #[serde(default)]
    pub optional: bool,
    pub detail: String,
}

/// What the caller expects the evidence to commit to (UNIVERSAL §5). All hex.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Expect {
    /// The caller's fresh nonce.
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "present")]
    pub nonce: Option<String>,
    /// The exact report data expected (TDX, SEV-SNP): up to 64 bytes, zero padded on the right.
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "present")]
    pub report_data: Option<String>,
    /// The exact `user_data` expected (Nitro).
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "present")]
    pub user_data: Option<String>,
    /// The public key the caller will encrypt to or talk to.
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "present")]
    pub public_key: Option<String>,
    /// The TLS exporter value the caller computed on its own end of the connection (32 bytes).
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "present")]
    pub tls_exporter: Option<String>,
    /// dstack gateways: SHA-256 of the TLS SubjectPublicKeyInfo the caller observed.
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "present")]
    pub tls_spki_sha256: Option<String>,
    /// The workload that must run: 64 lowercase hex characters (UNIVERSAL §8.3).
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "present")]
    pub workload_digest: Option<String>,
}

/// A report-data rule given as data (UNIVERSAL §5.3).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HashRule {
    /// `sha256`, `sha384`, `sha512`, or `none` (the parts themselves).
    pub hash: String,
    pub parts: Vec<Part>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum Part {
    Utf8 {
        utf8: String,
    },
    Hex {
        hex: String,
    },
    /// A value of `expect`: `nonce`, `tls_exporter`, `public_key` or `workload_digest`. `bytes` fixes its length.
    /// A rule may leave the length of at most one of `nonce` and `public_key` open: with two
    /// open lengths, moving bytes from the end of one to the start of the other gives the same
    /// hash input, and so one report for two different pairs of values.
    Expect {
        expect: String,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "present")]
        bytes: Option<usize>,
    },
}

/// For a field that may be left out but, when written, must hold a value: `null` is refused.
/// Serde reads `null` as "not there" for an `Option`, which would silently drop a limit or an
/// expectation that a caller wrote (for example a `NaN` that became `null` on its way to JSON).
pub(crate) fn present<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(deserializer: D) -> Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

/// Which report-data rule to apply: a named one, or one given as data.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(untagged)]
pub enum BindingSpec {
    Named(String),
    Rule(HashRule),
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SnpTcb {
    #[serde(default)]
    pub bootloader: u8,
    #[serde(default)]
    pub tee: u8,
    #[serde(default)]
    pub snp: u8,
    #[serde(default)]
    pub microcode: u8,
    /// Turin and later only.
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "present")]
    pub fmc: Option<u8>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SnpPolicy {
    /// The lowest reported TCB accepted, per component. Without it `tcb` passes and says so.
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "present")]
    pub min_tcb: Option<SnpTcb>,
    /// Accept a guest whose policy lets a migration agent move it. Default false.
    #[serde(default)]
    pub allow_migration_agent: bool,
    /// Require the guest policy's SINGLE_SOCKET bit. Default false.
    #[serde(default)]
    pub require_single_socket: bool,
    #[serde(default)]
    pub min_guest_svn: u32,
    /// The highest VMPL the report may have been requested from. Default: any.
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "present")]
    pub max_vmpl: Option<u32>,
    /// `Milan`, `Genoa`, `Turin`. Default: any pinned product.
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "present")]
    pub allowed_products: Option<Vec<String>>,
    /// `vcek`, `vlek`. Default: both.
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "present")]
    pub allowed_signers: Option<Vec<String>>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TdxPolicy {
    /// The lowest TCB evaluation number of Intel's collateral accepted. Collateral is signed
    /// and dated but whoever supplies it chooses which still-valid copy: without a floor, a
    /// copy from before Intel's latest advisories gives the status of that day.
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "present")]
    pub min_tcb_evaluation_data_number: Option<u32>,
    /// Allow an explicitly pinned all-zero `rtmr2` when pinning a Unified Kernel Image (UKI)
    /// guest for `workload/v1`. On a UKI boot (e.g. GCP C3 `dm-verity` + UKI), `rtmr1` measures
    /// the entire PE binary (kernel + initrd + embedded cmdline) and `rtmr2` stays zero; a
    /// non-zero `rtmr2` from a two-stage boot is still rejected. `mr_td`, `rtmr0` and `rtmr1`
    /// must remain pinned and non-zero, and `rtmr2` must still be explicitly present.
    #[serde(default)]
    pub allow_zero_rtmr2_uki: bool,
}

/// Which software is accepted (UNIVERSAL §7). There is no default: a request without it fails
/// `measurements`, because a verdict that says nothing about the software must be asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MeasurementPolicy {
    /// A measurement must match one rule (every field of the rule equal).
    Allow(Vec<BTreeMap<String, String>>),
    /// Any software on genuine hardware. The verdict then does not judge what runs.
    Any,
}

impl<'de> Deserialize<'de> for MeasurementPolicy {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error;
        match Value::deserialize(deserializer)? {
            Value::String(s) if s == "any" => Ok(MeasurementPolicy::Any),
            Value::Object(map) => {
                if map.len() != 1 || !map.contains_key("allow") {
                    return Err(D::Error::custom("measurements must be \"any\" or {\"allow\": [...]}"));
                }
                serde_json::from_value(map["allow"].clone()).map(MeasurementPolicy::Allow).map_err(D::Error::custom)
            }
            _ => Err(D::Error::custom("measurements must be \"any\" or {\"allow\": [...]}")),
        }
    }
}

impl Serialize for MeasurementPolicy {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            MeasurementPolicy::Any => serializer.serialize_str("any"),
            MeasurementPolicy::Allow(rules) => {
                let mut map = Map::new();
                map.insert("allow".into(), serde_json::to_value(rules).map_err(serde::ser::Error::custom)?);
                map.serialize(serializer)
            }
        }
    }
}

fn default_tcb_statuses() -> Vec<String> {
    vec!["UpToDate".into()]
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    /// Intel TCB statuses accepted. Default `["UpToDate"]`.
    #[serde(default = "default_tcb_statuses")]
    pub allowed_tcb_statuses: Vec<String>,
    /// Checks that may fail without rejecting the evidence. Only `tcb`, `rtmr3`, `compose`, `gpu`.
    #[serde(default)]
    pub optional_checks: Vec<CheckName>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "present")]
    pub measurements: Option<MeasurementPolicy>,
    /// dstack model enclaves: require NVIDIA GPU evidence. Default true.
    #[serde(default = "default_true")]
    pub require_gpu: bool,
    /// Nitro: the document's timestamp may be at most this old. Adds the `freshness` check.
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "present")]
    pub max_age_seconds: Option<u64>,
    #[serde(default)]
    pub snp: SnpPolicy,
    #[serde(default)]
    pub tdx: TdxPolicy,
    /// Optional TPM 2.0 measured-boot policy (GCP N2D SEV-SNP vTPM and bare-metal TPM 2.0 / SVSM).
    #[serde(default)]
    pub tpm: crate::hardware::tpm2::TpmPolicy,
    /// The layers the workload must be made of. Its digest is what `expect.workload_digest`
    /// pins, or the pin itself when that is left out (UNIVERSAL §8.3).
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "present")]
    pub workload_manifest: Option<WorkloadManifest>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            allowed_tcb_statuses: default_tcb_statuses(),
            optional_checks: vec![],
            measurements: None,
            require_gpu: true,
            max_age_seconds: None,
            snp: SnpPolicy::default(),
            tdx: TdxPolicy::default(),
            tpm: crate::hardware::tpm2::TpmPolicy::default(),
            workload_manifest: None,
        }
    }
}

/// Every name a measurement rule may use, over all hardware kinds.
pub fn measurement_names() -> Vec<String> {
    let mut names: Vec<String> = [
        "mr_td",
        "mr_config_id",
        "mr_owner",
        "mr_owner_config",
        "mr_seam",
        "rtmr0",
        "rtmr1",
        "rtmr2",
        "rtmr3",
        "compose_hash",
        "os_image_hash",
        "app_id",
        "measurement",
        "host_data",
        "id_key_digest",
        "author_key_digest",
        "family_id",
        "image_id",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    names.extend((0..32).map(|i| format!("pcr{i}")));
    names
}

/// Measurement names whose value somebody other than the hardware chose, with the names that
/// must stand beside them in a rule (`all` of them, or `any` one) for the value to say anything.
///
/// TDX: `compose_hash`, `os_image_hash` and `app_id` are written into RTMR3 by the guest's own
/// kernel, and `mr_config_id`, `mr_owner` and `mr_owner_config` are set by the host. A host that
/// boots the genuine firmware with its own kernel can reproduce all six. They identify a
/// workload only inside a guest whose firmware (`mr_td`), configuration (`rtmr0`), kernel
/// (`rtmr1`) and initrd and command line (`rtmr2`) are pinned in the same rule.
///
/// SEV-SNP: `host_data` is set by the host and `family_id` and `image_id` by whoever signed the
/// ID block. They need the launch `measurement`, or the key that signed the ID block.
struct Dependent {
    names: &'static [&'static str],
    all: &'static [&'static str],
    any: &'static [&'static str],
    why: &'static str,
}

const DEPENDENT_MEASUREMENTS: [Dependent; 2] = [
    Dependent {
        names: &["compose_hash", "os_image_hash", "app_id", "mr_config_id", "mr_owner", "mr_owner_config"],
        all: &["mr_td", "rtmr0", "rtmr1", "rtmr2"],
        any: &[],
        why: "it is written by the guest's kernel or set by the host, so it identifies a workload only in a guest whose firmware, kernel and initrd are pinned in the same rule: add mr_td, rtmr0, rtmr1 and rtmr2",
    },
    Dependent {
        names: &["host_data", "family_id", "image_id"],
        all: &[],
        any: &["measurement", "id_key_digest", "author_key_digest"],
        why: "it is set by the host or by whoever signed the ID block, so it identifies a workload only beside the launch measurement or the signing key: add measurement, id_key_digest or author_key_digest to the same rule",
    },
];

/// What a rule must pin before a workload digest means anything, per hardware kind.
struct GuestPin {
    hardware: &'static str,
    all: &'static [&'static str],
    any: &'static [&'static str],
}

/// `all` of the names, or `any` one. The guest itself writes the digest into its report data, so
/// a guest whose boot chain nobody pinned can write any digest it likes.
const GUEST_PINS: [GuestPin; 3] = [
    GuestPin { hardware: "tdx", all: &["mr_td", "rtmr0", "rtmr1", "rtmr2"], any: &[] },
    GuestPin { hardware: "sev-snp", all: &[], any: &["measurement", "id_key_digest", "author_key_digest"] },
    GuestPin { hardware: "nitro", all: &[], any: &["pcr0", "pcr8"] },
];

impl GuestPin {
    fn pins(&self, rule: &BTreeMap<String, String>, allow_zero_rtmr2_uki: bool) -> bool {
        // All zero is what the hardware reports for something that is not there (no ID block, no
        // signing certificate, nothing measured): it is shared by every guest without one.
        // Exception (explicit opt-in only): on a UKI TDX boot, `rtmr1` measures the entire PE
        // binary (kernel + initrd + embedded cmdline) and `rtmr2` is genuinely all zero.
        let identifies = |name: &&str| {
            rule.get(*name).is_some_and(|value| {
                let hex = value.strip_prefix("0x").unwrap_or(value);
                if allow_zero_rtmr2_uki && self.hardware == "tdx" && *name == "rtmr2" {
                    // Must still be explicitly present so a non-zero rtmr2 from a two-stage boot fails.
                    hex.len() == 96 && hex.bytes().all(|b| b.is_ascii_hexdigit())
                } else {
                    hex.bytes().any(|b| b != b'0')
                }
            })
        };
        self.all.iter().all(identifies) && (self.any.is_empty() || self.any.iter().any(identifies))
    }
}

impl Policy {
    /// Refuse a measurement policy under which a workload digest would be the guest's word only.
    /// With no policy at all the `measurements` check fails, so nothing needs refusing.
    ///
    /// Every rule must pin a guest, and at least one a guest of this `hardware`. A rule for other
    /// hardware may stand beside it (one policy for several clouds): it names a measurement this
    /// hardware does not have, so it never matches here.
    pub fn require_pinned_guest(&self, hardware: &str) -> Result<(), VerifyError> {
        let uki = self.tdx.allow_zero_rtmr2_uki;
        let pinned = match &self.measurements {
            None => true,
            Some(MeasurementPolicy::Any) => false,
            Some(MeasurementPolicy::Allow(rules)) => {
                rules.iter().all(|rule| GUEST_PINS.iter().any(|pin| pin.pins(rule, uki)))
                    && rules.iter().any(|rule| GUEST_PINS.iter().any(|pin| pin.hardware == hardware && pin.pins(rule, uki)))
            }
        };
        if pinned {
            return Ok(());
        }
        Err(VerifyError::unsupported(
            "a workload digest is written by the guest, so it identifies a workload only in a guest that is pinned: every measurements.allow rule must name mr_td, rtmr0, rtmr1 and rtmr2 (TDX; all-zero rtmr2 requires policy.tdx.allow_zero_rtmr2_uki: true and an explicit rtmr2 pin), measurement, id_key_digest or author_key_digest (SEV-SNP), or pcr0 or pcr8 (Nitro), with values that are not all zero (all zero means absent), and at least one rule must do so for the hardware of this evidence",
        ))
    }

    /// Refuse a policy that would let a trust anchor fail, or that cannot mean anything.
    pub fn validate(&self) -> Result<(), VerifyError> {
        self.validated_workload_digest().map(drop)
    }

    /// `validate`, and the digest of `workload_manifest` when there is one: a manifest is
    /// validated and hashed once per request.
    pub(crate) fn validated_workload_digest(&self) -> Result<Option<String>, VerifyError> {
        if let Some(name) = self.optional_checks.iter().find(|n| !OPTIONAL_ALLOWED.contains(n)) {
            return Err(VerifyError::unsupported(format!("the {name} check cannot be optional (only tcb, rtmr3, compose and gpu may be)")));
        }
        if self.allowed_tcb_statuses.is_empty() {
            return Err(VerifyError::unsupported("allowed_tcb_statuses must list at least one status"));
        }
        if let Some(MeasurementPolicy::Allow(rules)) = &self.measurements {
            if rules.is_empty() {
                return Err(VerifyError::unsupported("measurements.allow must list at least one rule"));
            }
            let known = measurement_names();
            for rule in rules {
                if rule.is_empty() {
                    return Err(VerifyError::unsupported("a measurement rule with no fields would match anything"));
                }
                for (name, value) in rule {
                    if !known.contains(name) {
                        return Err(VerifyError::unsupported(format!("{name} is not a measurement")));
                    }
                    let hex = value.strip_prefix("0x").unwrap_or(value);
                    if hex.is_empty() || hex.len() % 2 != 0 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                        return Err(VerifyError::unsupported(format!("the {name} rule value is not hex")));
                    }
                }
                for dependent in &DEPENDENT_MEASUREMENTS {
                    let Some(name) = dependent.names.iter().find(|name| rule.contains_key(**name)) else { continue };
                    let pinned = dependent.all.iter().all(|other| rule.contains_key(*other))
                        && (dependent.any.is_empty() || dependent.any.iter().any(|other| rule.contains_key(*other)));
                    if !pinned {
                        return Err(VerifyError::unsupported(format!("a measurement rule names {name} alone: {}", dependent.why)));
                    }
                }
            }
        }
        let workload_digest = self.workload_manifest.as_ref().map(compute_workload_digest).transpose()?;
        for (list, allowed) in
            [(&self.snp.allowed_products, &["Milan", "Genoa", "Turin"][..]), (&self.snp.allowed_signers, &["vcek", "vlek"][..])]
        {
            if let Some(list) = list
                && (list.is_empty() || list.iter().any(|v| !allowed.contains(&v.as_str())))
            {
                return Err(VerifyError::unsupported(format!("the list must name some of {}", allowed.join(", "))));
            }
        }
        Ok(workload_digest)
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    /// A provider id from the registry (UNIVERSAL §9).
    pub provider: String,
    /// The provider's evidence, in the shape its adapter reads.
    pub evidence: Value,
    #[serde(default)]
    pub expect: Expect,
    #[serde(default)]
    pub policy: Policy,
    /// The report-data rule, where the adapter offers a choice.
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "present")]
    pub binding: Option<BindingSpec>,
    /// Vendor collateral a host fetched for this evidence (UNIVERSAL §4.4). Every piece is
    /// signed by the vendor and checked against the pinned roots, so its source is not trusted.
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "present")]
    pub collateral: Option<Collateral>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Collateral {
    /// Intel's collateral for a TDX quote: the object `dcap-qvl` reads (`QuoteCollateralV3`).
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "present")]
    pub tdx: Option<Value>,
    /// AMD certificates for an SEV-SNP report (VCEK, ASK, ARK): PEM text or binary, any order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub snp_certs: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct EngineInfo {
    pub name: &'static str,
    pub version: &'static str,
}

pub const ENGINE: EngineInfo = EngineInfo { name: "tee-attest-core", version: env!("CARGO_PKG_VERSION") };

#[derive(Debug, Clone, Serialize)]
pub struct Verdict {
    /// True only when every check passed or was marked optional by the policy.
    pub ok: bool,
    /// `ok`; `attestation_rejected`; `measurements_changed` when the only failed checks are
    /// `measurements` (SPEC §6); `workload_digest_missing` or `workload_digest_mismatch` when it
    /// is `workload` (UNIVERSAL §8.3); or the code of `error`.
    pub result: &'static str,
    pub provider: String,
    /// `tdx`, `sev-snp`, `nitro`; absent when the evidence could not be read that far.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hardware: Option<String>,
    /// The report-data rule that was applied.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub binding: Option<&'static str>,
    /// `production`, or `custom` for host root overrides or a verified custom TPM anchor.
    pub trust_anchors: &'static str,
    pub checks: Vec<Check>,
    /// What the hardware reported. Meaningful only when `quote` passed.
    pub facts: Map<String, Value>,
    /// The measured values the policy judged.
    pub measurements: BTreeMap<String, String>,
    /// The workload digest the evidence is bound to and the caller pinned. Only in a verdict
    /// that is ok.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workload_digest: Option<String>,
    /// Set when the request could not be judged at all; `checks` is then empty.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<VerifyError>,
    pub engine: EngineInfo,
}

impl Verdict {
    pub fn check(&self, name: CheckName) -> Option<&Check> {
        self.checks.iter().find(|c| c.name == name)
    }

    /// A hardware error after preparation retains the selected binding and trust roots.
    pub(crate) fn with_error(mut self, error: VerifyError) -> Self {
        self.result = error.code.as_str();
        self.error = Some(error);
        self
    }

    pub fn failed(provider: &str, error: VerifyError) -> Verdict {
        Verdict {
            ok: false,
            result: error.code.as_str(),
            provider: provider.to_string(),
            hardware: None,
            binding: None,
            trust_anchors: "production",
            checks: vec![],
            facts: Map::new(),
            measurements: BTreeMap::new(),
            workload_digest: None,
            error: Some(error),
            engine: ENGINE,
        }
    }
}
