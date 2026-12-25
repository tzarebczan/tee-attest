//! Layer 2: what ties evidence to the caller and to a workload (UNIVERSAL §5).
//!
//! Hardware evidence proves which software runs somewhere. A binding proves it is the
//! software at the other end of this exchange: the evidence commits to the caller's nonce,
//! to the key the caller will use, or to the TLS connection the caller is on. A verdict
//! needs at least one binding check, and every one that runs must pass.

pub mod dstack;
pub mod exporter;

use crate::error::VerifyError;
use crate::hardware::{Details, HardwareFacts};
use crate::model::{BindingSpec, CheckName, Expect, HashRule, Part};
use sha2::{Digest, Sha256, Sha384, Sha512};
use sha3::Keccak256;

/// A check outcome before the policy decides whether a failure is fatal.
pub type Outcome = (CheckName, bool, String);

/// The caller's expectations, decoded and size-checked.
#[derive(Debug, Clone, Default)]
pub struct Expected {
    pub nonce: Option<Vec<u8>>,
    pub report_data: Option<Vec<u8>>,
    pub user_data: Option<Vec<u8>>,
    pub public_key: Option<Vec<u8>>,
    pub tls_exporter: Option<Vec<u8>>,
    pub tls_spki_sha256: Option<Vec<u8>>,
    pub workload_digest: Option<Vec<u8>>,
}

impl Expected {
    pub fn parse(expect: &Expect) -> Result<Self, VerifyError> {
        let field = |name: &str, value: &Option<String>, min: usize, max: usize| -> Result<Option<Vec<u8>>, VerifyError> {
            value.as_deref().map(|v| crate::encoding::hex_bounded(&format!("expect.{name}"), v, min, max)).transpose()
        };
        if expect.workload_digest.as_deref().is_some_and(|digest| !crate::workload::is_digest(digest)) {
            return Err(VerifyError::unsupported("expect.workload_digest must be 64 lowercase hex characters"));
        }
        Ok(Self {
            nonce: field("nonce", &expect.nonce, 16, 512)?,
            report_data: field("report_data", &expect.report_data, 1, 64)?,
            user_data: field("user_data", &expect.user_data, 1, 512)?,
            public_key: field("public_key", &expect.public_key, 1, 1024)?,
            tls_exporter: field("tls_exporter", &expect.tls_exporter, 32, 32)?,
            tls_spki_sha256: field("tls_spki_sha256", &expect.tls_spki_sha256, 32, 32)?,
            workload_digest: field("workload_digest", &expect.workload_digest, 32, 32)?,
        })
    }

    fn present(&self) -> Vec<&'static str> {
        [
            ("nonce", self.nonce.is_some()),
            ("report_data", self.report_data.is_some()),
            ("user_data", self.user_data.is_some()),
            ("public_key", self.public_key.is_some()),
            ("tls_exporter", self.tls_exporter.is_some()),
            ("tls_spki_sha256", self.tls_spki_sha256.is_some()),
            ("workload_digest", self.workload_digest.is_some()),
        ]
        .into_iter()
        .filter_map(|(name, set)| set.then_some(name))
        .collect()
    }
}

/// The dstack rule of SPEC §5.4 to §5.7, as NEAR AI and Venice enclaves use it.
#[derive(Debug, Clone)]
pub struct DstackSigner {
    /// 40 lowercase hex characters.
    pub address: String,
    /// `04‖x‖y` hex, when the enclave publishes an encryption key.
    pub public_key: Option<String>,
    pub gateway: bool,
    /// The nonce the report says it was asked with.
    pub echoed_nonce: String,
    /// The gateway's claimed TLS key fingerprint.
    pub claimed_tls_fingerprint: Option<String>,
}

#[derive(Debug, Clone)]
pub enum Binding {
    /// TDX, SEV-SNP: the report data is exactly `expect.report_data`, zero padded.
    Raw,
    /// Nitro: `nonce`, `public_key` and `user_data` are the document's own fields.
    Fields,
    /// The report data (Nitro: `user_data`) is a hash over fixed parts and expected values.
    Hashed(HashRule),
    DstackSigner(DstackSigner),
}

/// `channel/v1`: `SHA-512("tee-attest/channel/v1" ‖ 0x00 ‖ tls_exporter ‖ nonce)`.
pub fn channel_v1() -> HashRule {
    HashRule {
        hash: "sha512".into(),
        parts: vec![
            Part::Utf8 { utf8: exporter::CHANNEL_V1_DOMAIN.into() },
            Part::Hex { hex: "00".into() },
            Part::Expect { expect: "tls_exporter".into(), bytes: None },
            Part::Expect { expect: "nonce".into(), bytes: None },
        ],
    }
}

pub const WORKLOAD_V1_DOMAIN: &str = "browser-tee/workload/v1";

/// `workload/v1`: `SHA-512("browser-tee/workload/v1" ‖ 0x00 ‖ tls_exporter ‖ nonce ‖ public_key ‖
/// workload_digest)`, as browser-tee guests compute it. The key is 32 bytes (X25519 or Ed25519).
pub fn workload_v1() -> HashRule {
    let expect = |name: &str, bytes: Option<usize>| Part::Expect { expect: name.into(), bytes };
    HashRule {
        hash: "sha512".into(),
        parts: vec![
            Part::Utf8 { utf8: WORKLOAD_V1_DOMAIN.into() },
            Part::Hex { hex: "00".into() },
            expect("tls_exporter", None),
            expect("nonce", None),
            expect("public_key", Some(32)),
            expect("workload_digest", None),
        ],
    }
}

const HASHES: [&str; 4] = ["sha256", "sha384", "sha512", "none"];
const RULE_VALUES: [&str; 4] = ["nonce", "tls_exporter", "public_key", "workload_digest"];

/// Refuse a rule that binds nothing, or that this engine cannot compute.
pub fn validate_rule(rule: &HashRule) -> Result<(), VerifyError> {
    if !HASHES.contains(&rule.hash.as_str()) {
        return Err(VerifyError::unsupported(format!("binding hash {:?} is not one of {}", rule.hash, HASHES.join(", "))));
    }
    if rule.parts.is_empty() || rule.parts.len() > 8 {
        return Err(VerifyError::unsupported("a binding rule has 1 to 8 parts"));
    }
    let mut bound = 0;
    let mut open_lengths = 0;
    for part in &rule.parts {
        match part {
            Part::Utf8 { utf8 } if utf8.len() <= 128 => {}
            Part::Hex { hex } if hex.len() <= 256 && hex.len() % 2 == 0 && hex.bytes().all(|b| b.is_ascii_hexdigit()) => {}
            Part::Expect { expect, bytes } if RULE_VALUES.contains(&expect.as_str()) => {
                // A workload digest says what runs, not who asked: it does not count as bound.
                if expect != "workload_digest" {
                    bound += 1;
                }
                match bytes {
                    Some(n) if *n == 0 || *n > 1024 => {
                        return Err(VerifyError::unsupported("a binding rule part's bytes must be 1 to 1024"));
                    }
                    Some(n) if expect == "workload_digest" && *n != 32 => {
                        return Err(VerifyError::unsupported("a workload digest is 32 bytes"));
                    }
                    // The exporter (§6) and the workload digest (§8.3) are always 32 bytes.
                    None if expect != "tls_exporter" && expect != "workload_digest" => open_lengths += 1,
                    _ => {}
                }
            }
            Part::Expect { expect, .. } => {
                return Err(VerifyError::unsupported(format!(
                    "a binding rule can use nonce, tls_exporter, public_key or workload_digest, not {expect:?}"
                )));
            }
            _ => return Err(VerifyError::unsupported("a binding rule part is too long or not hex")),
        }
    }
    if bound == 0 {
        return Err(VerifyError::unsupported("a binding rule must use at least one expected value, or it binds nothing"));
    }
    if open_lengths > 1 {
        return Err(VerifyError::unsupported(
            "a binding rule may leave the length of only one nonce or public_key part open: give \"bytes\" on the others, or two different pairs of values hash to the same report data",
        ));
    }
    Ok(())
}

/// The value of `expect` a rule part names.
fn rule_value<'a>(expected: &'a Expected, name: &str) -> &'a Option<Vec<u8>> {
    match name {
        "nonce" => &expected.nonce,
        "tls_exporter" => &expected.tls_exporter,
        "workload_digest" => &expected.workload_digest,
        _ => &expected.public_key,
    }
}

impl Binding {
    /// Resolve a request's choice against what an adapter offers. `offered[0]` is the default.
    pub fn resolve(spec: Option<&BindingSpec>, offered: &[&str], provider: &str) -> Result<Binding, VerifyError> {
        let name = match spec {
            None => offered[0],
            Some(BindingSpec::Named(name)) => name.as_str(),
            Some(BindingSpec::Rule(rule)) => {
                if !offered.contains(&"rule") {
                    return Err(VerifyError::unsupported(format!("{provider} does not take a binding rule given as data")));
                }
                validate_rule(rule)?;
                return Ok(Binding::Hashed(rule.clone()));
            }
        };
        if !offered.contains(&name) || name == "rule" {
            return Err(VerifyError::unsupported(format!("{provider} offers the bindings {}, not {name:?}", offered.join(", "))));
        }
        match name {
            "raw" => Ok(Binding::Raw),
            "fields" => Ok(Binding::Fields),
            "channel/v1" => Ok(Binding::Hashed(channel_v1())),
            "workload/v1" => Ok(Binding::Hashed(workload_v1())),
            _ => Err(VerifyError::unsupported(format!("unknown binding {name:?}"))),
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            Binding::Raw => "raw",
            Binding::Fields => "fields",
            Binding::Hashed(rule) if *rule == channel_v1() => "channel/v1",
            Binding::Hashed(rule) if *rule == workload_v1() => "workload/v1",
            Binding::Hashed(_) => "rule",
            Binding::DstackSigner(_) => "dstack-signer",
        }
    }

    /// The expectations this rule reads. Any other one in the request is an error: a value the
    /// caller believes is checked must be checked.
    fn reads(&self) -> Vec<&str> {
        match self {
            Binding::Raw => vec!["report_data"],
            Binding::Fields => vec!["nonce", "public_key", "user_data"],
            Binding::Hashed(rule) => rule
                .parts
                .iter()
                .filter_map(|p| match p {
                    Part::Expect { expect, .. } => Some(expect.as_str()),
                    _ => None,
                })
                .collect(),
            Binding::DstackSigner(signer) if signer.gateway => vec!["nonce", "tls_spki_sha256"],
            Binding::DstackSigner(_) => vec!["nonce"],
        }
    }

    /// Whether the evidence commits to a workload digest under this rule: adds the `workload` check.
    pub fn commits_to_workload(&self) -> bool {
        self.reads().contains(&"workload_digest")
    }

    pub(crate) fn validate_hardware(&self, hardware: &str) -> Result<(), VerifyError> {
        let nitro = hardware == "nitro";
        match self {
            Binding::Raw if nitro => return Err(VerifyError::unsupported("Nitro documents use the fields binding, not raw")),
            Binding::Fields if !nitro => return Err(VerifyError::unsupported("the fields binding is for Nitro documents")),
            Binding::DstackSigner(_) if hardware != "tdx" => {
                return Err(VerifyError::unsupported("the dstack signer binding needs a TDX quote"));
            }
            _ => {}
        }
        Ok(())
    }

    /// Refuse a rule the hardware cannot carry, and expectations the rule would not check.
    pub fn validate(&self, expected: &Expected, hardware: &str) -> Result<(), VerifyError> {
        self.validate_hardware(hardware)?;
        let reads = self.reads();
        if let Some(unused) = expected.present().into_iter().find(|name| !reads.contains(name)) {
            return Err(VerifyError::unsupported(format!(
                "expect.{unused} is not checked by the {} binding of this request; remove it or choose a binding that reads it",
                self.name()
            )));
        }
        if let Binding::Hashed(rule) = self {
            for part in &rule.parts {
                if let Part::Expect { expect, bytes: Some(fixed) } = part
                    && let Some(value) = rule_value(expected, expect)
                    && value.len() != *fixed
                {
                    return Err(VerifyError::unsupported(format!(
                        "expect.{expect} is {} bytes and the binding fixes it at {fixed}",
                        value.len()
                    )));
                }
            }
        }
        Ok(())
    }

    /// Run the binding checks against verified facts.
    pub fn evaluate(&self, expected: &Expected, facts: &HardwareFacts) -> Vec<Outcome> {
        match (self, &facts.details) {
            (Binding::Fields, Details::Nitro { nonce, public_key, user_data, .. }) => fields(expected, nonce, public_key, user_data),
            (Binding::Hashed(rule), Details::Nitro { user_data, .. }) => {
                hashed(rule, expected, user_data.as_deref().unwrap_or_default(), false)
            }
            (Binding::Hashed(rule), _) => hashed(rule, expected, &facts.report_data, true),
            (Binding::Raw, _) => raw(expected, &facts.report_data),
            (Binding::DstackSigner(signer), _) => dstack_signer(signer, expected, &facts.report_data),
            (Binding::Fields, _) => vec![(CheckName::Nonce, false, "the fields binding is for Nitro documents".into())],
        }
    }
}

fn raw(expected: &Expected, report_data: &[u8]) -> Vec<Outcome> {
    let Some(wanted) = &expected.report_data else {
        return vec![(
            CheckName::ReportData,
            false,
            "expect.report_data was not given: the evidence is bound to nothing the caller expects and could be a replay".into(),
        )];
    };
    if wanted.iter().all(|b| *b == 0) {
        return vec![(
            CheckName::ReportData,
            false,
            "expect.report_data is all zero, which is what an unbound report carries: it binds nothing".into(),
        )];
    }
    let mut padded = wanted.clone();
    padded.resize(report_data.len().max(wanted.len()), 0);
    let ok = padded == report_data;
    vec![(CheckName::ReportData, ok, format!("the report data {} the expected value", if ok { "is" } else { "is not" }))]
}

fn fields(expected: &Expected, nonce: &Option<Vec<u8>>, public_key: &Option<Vec<u8>>, user_data: &Option<Vec<u8>>) -> Vec<Outcome> {
    let mut out = Vec::new();
    if let Some(wanted) = &expected.nonce {
        out.push((CheckName::Nonce, nonce.as_ref() == Some(wanted), "the document carries our nonce".into()));
    }
    if let Some(wanted) = &expected.public_key {
        out.push((CheckName::KeyBinding, public_key.as_ref() == Some(wanted), "the document carries the expected public key".into()));
    }
    if let Some(wanted) = &expected.user_data {
        out.push((CheckName::ReportData, user_data.as_ref() == Some(wanted), "the document's user data is the expected value".into()));
    }
    if out.is_empty() {
        out.push((CheckName::Nonce, false, "none of expect.nonce, expect.public_key and expect.user_data was given: the document is bound to nothing the caller expects and could be a replay".into()));
    }
    out
}

fn hashed(rule: &HashRule, expected: &Expected, target: &[u8], pad: bool) -> Vec<Outcome> {
    let mut names: Vec<CheckName> = Vec::new();
    let mut missing: Vec<&str> = Vec::new();
    let mut wrong_length = false;
    let mut input = Vec::new();
    for part in &rule.parts {
        match part {
            Part::Utf8 { utf8 } => input.extend_from_slice(utf8.as_bytes()),
            Part::Hex { hex } => input.extend(hex::decode(hex).unwrap_or_default()),
            Part::Expect { expect, bytes } => {
                let name = match expect.as_str() {
                    "nonce" => Some(CheckName::Nonce),
                    "tls_exporter" => Some(CheckName::ChannelBinding),
                    // Judged by the engine's own `workload` check, which knows what was pinned.
                    "workload_digest" => None,
                    _ => Some(CheckName::KeyBinding),
                };
                if let Some(name) = name
                    && !names.contains(&name)
                {
                    names.push(name);
                }
                match rule_value(expected, expect) {
                    Some(v) if bytes.is_none_or(|fixed| fixed == v.len()) => input.extend_from_slice(v),
                    Some(_) => wrong_length = true,
                    None => missing.push(expect),
                }
            }
        }
    }
    let describe = |ok: bool| {
        let parts: Vec<String> = rule
            .parts
            .iter()
            .map(|p| match p {
                Part::Utf8 { utf8 } => format!("{utf8:?}"),
                Part::Hex { hex } => format!("0x{hex}"),
                Part::Expect { expect, .. } => expect.clone(),
            })
            .collect();
        format!("the report data {} {}({})", if ok { "is" } else { "is not" }, rule.hash, parts.join(" ‖ "))
    };
    if !missing.is_empty() {
        let detail = format!("expect.{} was not given, and the binding needs it", missing.join(" and expect."));
        return names.into_iter().map(|name| (name, false, detail.clone())).collect();
    }
    let mut value = match rule.hash.as_str() {
        "sha256" => Sha256::digest(&input).to_vec(),
        "sha384" => Sha384::digest(&input).to_vec(),
        "sha512" => Sha512::digest(&input).to_vec(),
        _ => input,
    };
    if wrong_length {
        let detail = "an expected value does not have the length the binding fixes".to_string();
        return names.into_iter().map(|name| (name, false, detail.clone())).collect();
    }
    if value.iter().all(|b| *b == 0) {
        // Only `hash: "none"` over zero bytes gets here. An unbound report carries exactly this.
        let detail = "the expected report data is all zero, which is what an unbound report carries: it binds nothing".to_string();
        return names.into_iter().map(|name| (name, false, detail.clone())).collect();
    }
    if pad && value.len() <= target.len() {
        value.resize(target.len(), 0);
    }
    let ok = !target.is_empty() && value == target;
    names.into_iter().map(|name| (name, ok, describe(ok))).collect()
}

fn dstack_signer(signer: &DstackSigner, expected: &Expected, report_data: &[u8]) -> Vec<Outcome> {
    let mut out = Vec::new();
    let report_data = hex::encode(report_data);
    let (first, second) = (report_data.get(0..64).unwrap_or(""), report_data.get(64..128).unwrap_or(""));
    match &expected.nonce {
        Some(nonce) if nonce.len() == 32 => {
            let nonce = hex::encode(nonce);
            out.push((CheckName::Nonce, signer.echoed_nonce == nonce && second == nonce, "our nonce is in the quote's report data".into()));
        }
        Some(_) => out.push((CheckName::Nonce, false, "a dstack nonce is 32 bytes".into())),
        None => out.push((CheckName::Nonce, false, "expect.nonce was not given: the quote could be a replay".into())),
    }

    let address = &signer.address;
    let bound_to = |fingerprint: &str| -> bool {
        let (Ok(a), Ok(f)) = (hex::decode(address), hex::decode(fingerprint)) else { return false };
        if f.len() != 32 {
            return false;
        }
        let mut h = Sha256::new();
        h.update(a);
        h.update(f);
        first == hex::encode(h.finalize())
    };
    let observed = expected.tls_spki_sha256.as_ref().map(hex::encode);
    if signer.gateway && (observed.is_some() || signer.claimed_tls_fingerprint.is_some()) {
        let fingerprint = observed.clone().or(signer.claimed_tls_fingerprint.clone()).unwrap_or_default();
        let bound = bound_to(&fingerprint);
        let source = if observed.is_some() { "observed" } else { "claimed" };
        out.push((
            CheckName::SignerBinding,
            bound,
            format!("signing address and {source} TLS key {} bound in report data", crate::encoding::short_hex(&fingerprint)),
        ));
        if let Some(seen) = &observed {
            let detail = if bound {
                "the TLS key the caller observed is the bound one".to_string()
            } else {
                format!("the caller observed {}, which the quote does not bind", crate::encoding::short_hex(seen))
            };
            out.push((CheckName::TlsObserved, bound, detail));
        }
    } else {
        out.push((
            CheckName::SignerBinding,
            first == format!("{address:0<64}"),
            format!("signing address 0x{address} bound in report data"),
        ));
    }
    if !signer.gateway {
        let key_bound = signer
            .public_key
            .as_deref()
            .and_then(|k| hex::decode(k).ok())
            .filter(|k| k.len() == 65 && k[0] == 4)
            .map(|k| hex::encode(&Keccak256::digest(&k[1..])[12..]) == *address)
            .unwrap_or(false);
        let detail = if signer.public_key.is_some() {
            "the encryption key is the key behind the bound address"
        } else {
            "the enclave published no encryption key"
        };
        out.push((CheckName::KeyBinding, key_bound, detail.into()));
    }
    out
}
