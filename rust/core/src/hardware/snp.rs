//! AMD SEV-SNP attestation reports (SEV-SNP ABI, ATTESTATION_REPORT versions 2 to 5).
//!
//! `quote` passes when all of this holds:
//!   - the 1184-byte report is well formed and signed with ECDSA P-384/SHA-384 over its first
//!     0x2A0 bytes by the leaf key (VCEK, or VLEK when the report says so);
//!   - leaf ← ASK (or ASVK) ← ARK, each signature RSASSA-PSS/SHA-384, every certificate inside
//!     its validity at the host's time, the two issuers CAs;
//!   - the ARK's key is a pinned AMD root (by SubjectPublicKeyInfo hash);
//!   - the leaf certificate is for this report: its TCB extensions equal the report's
//!     reported TCB and, for a VCEK, its hardware id equals the report's chip id.
//!
//! Not checked: AMD's CRL for the intermediate (PROVIDERS.md).

use super::{Details, HardwareError, HardwareEvidence, HardwareFacts, HardwareVerifier, Inspection, hex_value};
use crate::model::SnpTcb;
use crate::trust::Host;
use crate::x509::{Cert, PublicKey, der_small_integer, der_text, verify_p384_raw};
use der::{Decode, asn1::Ia5StringRef, oid::ObjectIdentifier};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;

pub const REPORT_LEN: usize = 0x4A0;
const SIGNED_LEN: usize = 0x2A0;
pub const KDS_URL: &str = "https://kdsintf.amd.com";

const POLICY_SMT: u64 = 1 << 16;
const POLICY_RESERVED_ONE: u64 = 1 << 17;
pub const POLICY_MIGRATE_MA: u64 = 1 << 18;
pub const POLICY_DEBUG: u64 = 1 << 19;
pub const POLICY_SINGLE_SOCKET: u64 = 1 << 20;

const OID_PRODUCT_NAME: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.3704.1.2");
const OID_BL_SPL: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.3704.1.3.1");
const OID_TEE_SPL: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.3704.1.3.2");
const OID_SNP_SPL: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.3704.1.3.3");
const OID_UCODE_SPL: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.3704.1.3.8");
const OID_FMC_SPL: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.3704.1.3.9");
const OID_HWID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.3704.1.4");
const OID_CSP_ID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.3704.1.5");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Signer {
    Vcek,
    Vlek,
}

impl Signer {
    fn as_str(self) -> &'static str {
        match self {
            Signer::Vcek => "vcek",
            Signer::Vlek => "vlek",
        }
    }
}

struct Report<'a>(&'a [u8]);

impl<'a> Report<'a> {
    fn parse(bytes: &'a [u8]) -> Result<Self, String> {
        if bytes.len() != REPORT_LEN {
            return Err(format!("an SEV-SNP report is {REPORT_LEN} bytes, got {}", bytes.len()));
        }
        let report = Report(bytes);
        if !(2..=5).contains(&report.version()) {
            return Err(format!("report version {} is not one this verifier knows (2 to 5)", report.version()));
        }
        Ok(report)
    }
    fn u32(&self, at: usize) -> u32 {
        u32::from_le_bytes(self.0[at..at + 4].try_into().unwrap())
    }
    fn u64(&self, at: usize) -> u64 {
        u64::from_le_bytes(self.0[at..at + 8].try_into().unwrap())
    }
    fn version(&self) -> u32 {
        self.u32(0x000)
    }
    fn guest_svn(&self) -> u32 {
        self.u32(0x004)
    }
    fn policy(&self) -> u64 {
        self.u64(0x008)
    }
    fn vmpl(&self) -> u32 {
        self.u32(0x030)
    }
    fn signature_algo(&self) -> u32 {
        self.u32(0x034)
    }
    fn flags(&self) -> u32 {
        self.u32(0x048)
    }
    fn report_data(&self) -> &'a [u8] {
        &self.0[0x050..0x090]
    }
    fn chip_id(&self) -> &'a [u8] {
        &self.0[0x1A0..0x1E0]
    }
    fn reported_tcb(&self) -> [u8; 8] {
        self.0[0x180..0x188].try_into().unwrap()
    }
    /// `(family, model)` from CPUID, reported from version 3 on.
    fn cpuid(&self) -> Option<(u8, u8)> {
        (self.version() >= 3).then(|| (self.0[0x188], self.0[0x189]))
    }
    fn signer(&self) -> Result<Signer, String> {
        match (self.flags() >> 2) & 0x7 {
            0 => Ok(Signer::Vcek),
            1 => Ok(Signer::Vlek),
            7 => Err("the report is not signed (SIGNING_KEY is none)".into()),
            other => Err(format!("unknown SIGNING_KEY {other}")),
        }
    }
    /// The signature's r and s, turned from 72-byte little-endian to 48-byte big-endian.
    fn signature(&self) -> Result<[u8; 96], String> {
        let mut out = [0u8; 96];
        for (i, at) in [SIGNED_LEN, SIGNED_LEN + 72].into_iter().enumerate() {
            let le = &self.0[at..at + 72];
            if le[48..].iter().any(|b| *b != 0) {
                return Err("a signature component is larger than the P-384 field".into());
            }
            for (j, byte) in le[..48].iter().rev().enumerate() {
                out[i * 48 + j] = *byte;
            }
        }
        Ok(out)
    }
}

fn product_of_cpuid(family: u8, model: u8) -> Option<&'static str> {
    match (family, model) {
        (0x19, 0x00..=0x0F) => Some("Milan"),
        (0x19, 0x10..=0x1F | 0xA0..=0xAF) => Some("Genoa"),
        (0x1A, 0x00..=0x11) => Some("Turin"),
        _ => None,
    }
}

/// Turin moved the components inside the 8-byte TCB version and added FMC.
fn decode_tcb(bytes: [u8; 8], product: &str) -> SnpTcb {
    if product == "Turin" {
        SnpTcb { fmc: Some(bytes[0]), bootloader: bytes[1], tee: bytes[2], snp: bytes[3], microcode: bytes[7] }
    } else {
        SnpTcb { fmc: None, bootloader: bytes[0], tee: bytes[1], snp: bytes[6], microcode: bytes[7] }
    }
}

fn tcb_json(tcb: &SnpTcb) -> Value {
    serde_json::to_value(tcb).unwrap_or(Value::Null)
}

/// AMD KDS addresses for this report's leaf certificate and chain (fixed AMD host; the
/// parameters are numbers and hex read from the report).
fn kds_needs(report: &Report, signer: Signer, hint: Option<&str>, want_leaf: bool, want_chain: bool) -> Vec<Value> {
    let known = report.cpuid().and_then(|(f, m)| product_of_cpuid(f, m)).or(hint.filter(|h| ["Milan", "Genoa", "Turin"].contains(h)));
    let candidates: Vec<&str> = known.map(|p| vec![p]).unwrap_or_else(|| vec!["Milan", "Genoa", "Turin"]);
    let mut needs = Vec::new();
    for product in candidates {
        if want_leaf && signer == Signer::Vcek {
            let tcb = decode_tcb(report.reported_tcb(), product);
            let (hwid, fmc) = if product == "Turin" {
                (hex::encode(&report.chip_id()[..8]), format!("fmcSPL={}&", tcb.fmc.unwrap_or(0)))
            } else {
                (hex::encode(report.chip_id()), String::new())
            };
            needs.push(json!({
                "kind": "amd-kds-vcek",
                "product": product,
                "url": format!(
                    "{KDS_URL}/vcek/v1/{product}/{hwid}?{fmc}blSPL={}&teeSPL={}&snpSPL={}&ucodeSPL={}",
                    tcb.bootloader, tcb.tee, tcb.snp, tcb.microcode
                ),
            }));
        }
        if want_chain {
            needs.push(json!({
                "kind": "amd-kds-chain",
                "product": product,
                "url": format!("{KDS_URL}/{}/v1/{product}/cert_chain", signer.as_str()),
            }));
        }
    }
    if want_leaf && signer == Signer::Vlek {
        needs.push(json!({ "kind": "amd-vlek", "note": "a VLEK certificate comes from the cloud provider, with the evidence" }));
    }
    needs
}

fn leaf_kind(cert: &Cert) -> Option<Signer> {
    if cert.extension(&OID_HWID).is_some() {
        Some(Signer::Vcek)
    } else if cert.extension(&OID_CSP_ID).is_some() {
        Some(Signer::Vlek)
    } else {
        None
    }
}

struct Chain {
    leaf: Cert,
    product: String,
    custom: bool,
}

// Both inspect and verify need two distinct issuers, even if one was supplied twice.
fn issuers(certs: &[Cert]) -> Vec<&Cert> {
    certs.iter().filter(|c| matches!(c.public_key(), PublicKey::Rsa(_))).collect()
}

fn incomplete_chain(rsa: &[&Cert]) -> bool {
    rsa.first().is_none_or(|first| rsa.iter().all(|cert| cert.der() == first.der()))
}

fn build_chain(evidence: &HardwareEvidence, report: &Report, signer: Signer, host: &Host) -> Result<Chain, HardwareError> {
    let hint = evidence.product_hint.as_deref();
    let rejected = |why: String| HardwareError::Rejected(why);
    let mut certs = Vec::new();
    for der in &evidence.certs {
        certs.push(Cert::from_der(der).map_err(|e| rejected(format!("a certificate with the report does not parse: {e}")))?);
    }
    let (pins, custom) = host.amd_roots();
    let pin_of = |cert: &Cert| -> Option<String> {
        let spki = cert.spki_sha256_hex().ok()?;
        pins.iter().find(|(_, pin)| *pin == spki).map(|(product, _)| product.clone())
    };

    let mut leaves: Vec<&Cert> = certs.iter().filter(|c| c.is_p384() && leaf_kind(c) == Some(signer)).collect();
    leaves.sort_by(|a, b| a.der().cmp(b.der()));
    leaves.dedup_by(|a, b| a.der() == b.der());
    let rsa = issuers(&certs);
    let missing_chain = incomplete_chain(&rsa);
    let leaf = match leaves.as_slice() {
        [] => {
            return Err(HardwareError::Unavailable {
                message: format!("the report's {} certificate did not come with the request", signer.as_str().to_uppercase()),
                needs: kds_needs(report, signer, hint, true, missing_chain),
            });
        }
        [leaf] => *leaf,
        _ => return Err(rejected(format!("more than one {} certificate came with the report", signer.as_str().to_uppercase()))),
    };
    if missing_chain {
        return Err(HardwareError::Unavailable {
            message: "AMD's certificate chain (intermediate and ARK) is incomplete".into(),
            needs: kds_needs(report, signer, hint, false, true),
        });
    }
    let (ark, pinned_product) = rsa
        .iter()
        .find_map(|c| pin_of(c).map(|product| (*c, product)))
        .ok_or_else(|| rejected("no certificate with the report is a pinned AMD root (ARK)".into()))?;
    let ask = rsa
        .iter()
        .copied()
        .find(|c| c.der() != ark.der() && leaf.issued_by_name(c))
        .ok_or_else(|| rejected("no certificate with the report is the issuer of the leaf certificate (ASK)".into()))?;

    for (what, cert) in [("the AMD root (ARK)", ark), ("the AMD intermediate (ASK)", ask), ("the leaf certificate", leaf)] {
        if let Some(oid) = cert.unknown_critical_extension() {
            return Err(rejected(format!("{what} has a critical extension this verifier does not know ({oid})")));
        }
    }
    let step = |what: &str, result: Result<(), String>| result.map_err(|e| rejected(format!("{what}: {e}")));
    step("the AMD root (ARK)", ark.valid_at(host.now))?;
    step("the AMD root's own signature", ark.verify_signed_by(ark))?;
    if !ark.is_self_issued() || ark.ca_path_len().is_none() {
        return Err(rejected("the pinned AMD root is not a self-issued CA certificate".into()));
    }
    step("the AMD intermediate (ASK)", ask.valid_at(host.now))?;
    if !ask.issued_by_name(ark) || ask.ca_path_len().is_none() {
        return Err(rejected("the intermediate is not a CA certificate issued by the pinned AMD root".into()));
    }
    step("the intermediate's signature by the AMD root", ask.verify_signed_by(ark))?;
    step("the leaf certificate", leaf.valid_at(host.now))?;
    step("the leaf certificate's signature by the intermediate", leaf.verify_signed_by(ask))?;

    // The pin table names the product for AMD's roots. A host's own root names itself.
    let product = if pinned_product.is_empty() {
        ark.subject_cn().and_then(|cn| cn.strip_prefix("ARK-").map(str::to_string)).unwrap_or_else(|| "unknown".into())
    } else {
        pinned_product
    };
    let leaf = Cert::from_der(leaf.der()).map_err(rejected)?;
    Ok(Chain { leaf, product, custom })
}

/// The leaf certificate must be the one for this report's TCB and chip.
fn check_leaf_matches(leaf: &Cert, report: &Report, signer: Signer, tcb: &SnpTcb) -> Result<(), String> {
    let spl = |oid: &ObjectIdentifier, name: &str| -> Result<u8, String> {
        leaf.extension(oid).and_then(der_small_integer).ok_or_else(|| format!("the leaf certificate has no readable {name}"))
    };
    let mut pairs = vec![
        ("blSPL", spl(&OID_BL_SPL, "blSPL")?, tcb.bootloader),
        ("teeSPL", spl(&OID_TEE_SPL, "teeSPL")?, tcb.tee),
        ("snpSPL", spl(&OID_SNP_SPL, "snpSPL")?, tcb.snp),
        ("ucodeSPL", spl(&OID_UCODE_SPL, "ucodeSPL")?, tcb.microcode),
    ];
    if let Some(fmc) = tcb.fmc {
        pairs.push(("fmcSPL", spl(&OID_FMC_SPL, "fmcSPL")?, fmc));
    }
    if let Some((name, in_cert, in_report)) = pairs.into_iter().find(|(_, c, r)| c != r) {
        return Err(format!("the leaf certificate is for {name} {in_cert}, the report says {in_report}"));
    }
    if signer == Signer::Vcek {
        let hwid = leaf.extension(&OID_HWID).ok_or("the VCEK certificate has no hardware id")?;
        let chip = report.chip_id();
        // MASK_CHIP_KEY and MASK_CHIP_ID leave the chip id zero: the signature alone ties the report to the key.
        let masked = chip.iter().all(|b| *b == 0);
        let same = match hwid.len() {
            64 => hwid == chip,
            8 => hwid == &chip[..8] && chip[8..].iter().all(|b| *b == 0),
            _ => false,
        };
        if !masked && !same {
            return Err("the VCEK certificate is for another chip than the report's".into());
        }
    }
    Ok(())
}

fn summary(report: &Report, product: Option<&str>) -> Map<String, Value> {
    let bytes = report.0;
    let mut facts = Map::new();
    facts.insert("version".into(), json!(report.version()));
    facts.insert("guest_svn".into(), json!(report.guest_svn()));
    facts.insert("policy".into(), json!(format!("{:#018x}", report.policy())));
    let policy = report.policy();
    facts.insert(
        "policy_flags".into(),
        json!({
            "abi_major": (policy >> 8) & 0xff,
            "abi_minor": policy & 0xff,
            "smt": policy & POLICY_SMT != 0,
            "migrate_ma": policy & POLICY_MIGRATE_MA != 0,
            "debug": policy & POLICY_DEBUG != 0,
            "single_socket": policy & POLICY_SINGLE_SOCKET != 0,
        }),
    );
    facts.insert("vmpl".into(), json!(report.vmpl()));
    facts.insert("platform_info".into(), json!(format!("{:#018x}", report.u64(0x040))));
    for (name, range) in [
        ("family_id", 0x010..0x020),
        ("image_id", 0x020..0x030),
        ("report_data", 0x050..0x090),
        ("measurement", 0x090..0x0C0),
        ("host_data", 0x0C0..0x0E0),
        ("id_key_digest", 0x0E0..0x110),
        ("author_key_digest", 0x110..0x140),
        ("report_id", 0x140..0x160),
        ("report_id_ma", 0x160..0x180),
        ("chip_id", 0x1A0..0x1E0),
    ] {
        facts.insert(name.into(), hex_value(&bytes[range]));
    }
    if let Some(product) = product {
        facts.insert("product".into(), json!(product));
        for (name, at) in [("current_tcb", 0x038), ("reported_tcb", 0x180), ("committed_tcb", 0x1E0), ("launch_tcb", 0x1F0)] {
            facts.insert(name.into(), tcb_json(&decode_tcb(bytes[at..at + 8].try_into().unwrap(), product)));
        }
    }
    if let Some((family, model)) = report.cpuid() {
        facts.insert("cpuid".into(), json!({ "family": family, "model": model, "stepping": bytes[0x18A] }));
    }
    facts
}

pub struct Snp;

impl HardwareVerifier for Snp {
    fn kind(&self) -> &'static str {
        "sev-snp"
    }

    fn inspect(&self, evidence: &HardwareEvidence) -> Result<Inspection, HardwareError> {
        let report = Report::parse(&evidence.body).map_err(HardwareError::Malformed)?;
        let product = report.cpuid().and_then(|(f, m)| product_of_cpuid(f, m)).or(evidence.product_hint.as_deref());
        let mut summary = summary(&report, product);
        let mut needs = Vec::new();
        match report.signer() {
            Ok(signer) => {
                summary.insert("signer".into(), json!(signer.as_str()));
                let certs: Vec<Cert> = evidence.certs.iter().filter_map(|der| Cert::from_der(der).ok()).collect();
                let has_leaf = certs.iter().any(|c| c.is_p384() && leaf_kind(c) == Some(signer));
                let missing_chain = incomplete_chain(&issuers(&certs));
                needs = kds_needs(&report, signer, evidence.product_hint.as_deref(), !has_leaf, missing_chain);
            }
            Err(why) => {
                summary.insert("signer".into(), json!(why));
            }
        }
        Ok(Inspection { summary, needs })
    }

    fn verify(&self, evidence: &HardwareEvidence, host: &Host) -> Result<HardwareFacts, HardwareError> {
        let report = Report::parse(&evidence.body).map_err(HardwareError::Malformed)?;
        let rejected = HardwareError::Rejected;
        if report.signature_algo() != 1 {
            return Err(rejected(format!("signature algorithm {} is not ECDSA P-384 with SHA-384", report.signature_algo())));
        }
        if report.policy() & POLICY_RESERVED_ONE == 0 {
            return Err(rejected("the guest policy's reserved bit 17 is not set".into()));
        }
        let signer = report.signer().map_err(rejected)?;
        let chain = build_chain(evidence, &report, signer, host)?;

        let PublicKey::P384(point) = chain.leaf.public_key() else {
            return Err(rejected("the leaf certificate's key is not on P-384".into()));
        };
        let signature = report.signature().map_err(rejected)?;
        verify_p384_raw(&point, &evidence.body[..SIGNED_LEN], &signature)
            .map_err(|e| rejected(format!("the report's signature by its {} key: {e}", signer.as_str().to_uppercase())))?;

        // MSG_REPORT_REQ takes a VMPL of 0 to 3. Any other value is not a report the guest asked
        // for, so its report data is not the guest's.
        if report.vmpl() > 3 {
            return Err(rejected(format!("the report's VMPL is {:#x}: it was not requested by the guest", report.vmpl())));
        }
        if let Some((family, model)) = report.cpuid() {
            match product_of_cpuid(family, model) {
                Some(by_cpuid) if by_cpuid == chain.product => {}
                Some(by_cpuid) => {
                    return Err(rejected(format!("the report is from a {by_cpuid} processor, its certificates are {}'s", chain.product)));
                }
                None => {
                    return Err(rejected(format!(
                        "the report names a processor this verifier does not know (family {family:#04x}, model {model:#04x}), so it cannot be matched to its certificates"
                    )));
                }
            }
        }
        let reported_tcb = decode_tcb(report.reported_tcb(), &chain.product);
        check_leaf_matches(&chain.leaf, &report, signer, &reported_tcb).map_err(rejected)?;

        let mut facts = summary(&report, Some(&chain.product));
        facts.insert("signer".into(), json!(signer.as_str()));
        // AMD 58369, table 9. Only the leaf that verified this report names the CSP.
        if signer == Signer::Vlek {
            let id = chain
                .leaf
                .extension(&OID_CSP_ID)
                .and_then(|value| Ia5StringRef::from_der(value).ok())
                .filter(|id| !id.as_str().is_empty())
                .ok_or_else(|| rejected("the VLEK certificate has no readable CSP ID".into()))?;
            facts.insert("csp_id".into(), json!(id.as_str()));
        }
        if let Some(name) = chain.leaf.extension(&OID_PRODUCT_NAME).and_then(der_text) {
            facts.insert("product_name".into(), json!(name));
        }
        let measurements: BTreeMap<String, String> =
            ["measurement", "host_data", "id_key_digest", "author_key_digest", "family_id", "image_id"]
                .iter()
                .map(|name| (name.to_string(), facts[*name].as_str().unwrap_or_default().to_string()))
                .collect();
        Ok(HardwareFacts {
            report_data: report.report_data().to_vec(),
            debug: report.policy() & POLICY_DEBUG != 0,
            details: Details::Snp {
                reported_tcb,
                policy: report.policy(),
                vmpl: report.vmpl(),
                guest_svn: report.guest_svn(),
                product: chain.product.clone(),
                signer: signer.as_str(),
            },
            measurements,
            facts,
            custom_anchors: chain.custom,
        })
    }
}

/// Read the certificates out of a GHCB certificate table (the `auxblob` Linux returns with a
/// report): 24-byte entries of GUID, offset, length, ended by a zero GUID. Which certificate
/// is which is decided from the certificates themselves, not from the GUIDs.
pub fn cert_table(table: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    let mut certs = Vec::new();
    for entry in table.as_chunks::<24>().0 {
        if entry[..16].iter().all(|b| *b == 0) {
            return Ok(certs);
        }
        let offset = u32::from_le_bytes(entry[16..20].try_into().unwrap()) as usize;
        let length = u32::from_le_bytes(entry[20..24].try_into().unwrap()) as usize;
        let data = offset
            .checked_add(length)
            .and_then(|end| table.get(offset..end))
            .ok_or("a certificate table entry points outside the table")?;
        if data.starts_with(b"-----BEGIN") {
            let text = std::str::from_utf8(data).map_err(|_| "a certificate table entry is not text")?;
            certs.extend(crate::encoding::pem_certificates("cert_table", text).map_err(|e| e.message)?);
        } else {
            certs.push(data.to_vec());
        }
        if certs.len() > 16 {
            return Err("more than 16 certificates in the table".into());
        }
    }
    Err("the certificate table has no end entry".into())
}
