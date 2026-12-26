//! Vendor-neutral TPM 2.0 measured-boot verifier for AMD SEV-SNP (and Intel TDX / bare metal).
//!
//! Verifies a `TPM2_Quote` (`TPMS_ATTEST` + `TPMT_SIGNATURE`) and optional TCG2 crypto-agile
//! event log (`binary_bios_measurements`) bound cryptographically to the hardware TEE report via
//! `qualifying_data = SHA-256(hardware_report_bytes)`.
//!
//! Trust anchors work identically on cloud and bare metal:
//! - Default (GCP Shielded VM / N2D SEV-SNP): embedded Google Cloud EK/AK Root CA (`gcp-tpm-root-ca.pem`).
//! - Bare metal / custom CA: caller supplies `policy.tpm.root_ca_pem` (OEM EK/AK CA).
//! - Self-managed bare metal TPM 2.0 / COCONUT-SVSM without a CA: caller pins `policy.tpm.ak_spki_sha256`.
//!
//! Pure: no network, no clock (`now` comes from `Host`), no C dependencies (`wasm32` clean).

use crate::x509::{self, Cert, PublicKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

/// Embedded Google Cloud EK/AK Root CA (valid 2022–2122).
pub const GCP_TPM_ROOT_CA_PEM: &str = include_str!("gcp-tpm-root-ca.pem");

const TPM_GENERATED_VALUE: u32 = 0xFF54_4347;
const TPM_ST_ATTEST_QUOTE: u16 = 0x8018;
const TPM_ALG_SHA256: u16 = 0x000B;
const TPM_ALG_RSASSA: u16 = 0x0014;
const TPM_ALG_ECDSA: u16 = 0x0018;

const EV_NO_ACTION: u32 = 0x0000_0003;
const EV_EFI_BOOT_SERVICES_APPLICATION: u32 = 0x8000_0003;
const MAX_CHAIN_LEN: usize = 6;
const MAX_EVENTS: usize = 4096;

/// Wire representation of TPM 2.0 evidence attached to a TEE report (`evidence.tpm`).
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Tpm2Evidence {
    /// Base64 `TPMS_ATTEST` bytes returned by `TPM2_Quote`.
    pub message: String,
    /// Base64 `TPMT_SIGNATURE` bytes returned by `TPM2_Quote`.
    pub signature: String,
    /// Base64 DER AK certificate (from NV `0x01C10002`/`0x01C10000` on GCP, or EK/AK cert on bare metal).
    pub ak_cert: String,
    /// Optional base64/PEM intermediate CA certificates bridging `ak_cert` to the root CA.
    #[serde(default)]
    pub cert_chain: Vec<String>,
    /// Quoted SHA-256 PCR values: `{ "0": "<64-hex>", "4": "<64-hex>", ... }`.
    pub pcrs: BTreeMap<String, String>,
    /// Optional base64 TCG2 crypto-agile event log (`/sys/kernel/security/tpm0/binary_bios_measurements`).
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "crate::model::present")]
    pub event_log: Option<String>,
}

/// Optional TPM 2.0 verification policy (`policy.tpm`).
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TpmPolicy {
    /// When true, evidence must include a valid TPM2 quote bound to the hardware report.
    #[serde(default)]
    pub required: bool,
    /// Expected SHA-256 PCR values (`{ "0": "<64-hex>", "4": "<64-hex>" }`). Implies `required`.
    #[serde(default)]
    pub pcrs: BTreeMap<String, String>,
    /// Expected SHA-256 Authenticode digest present in PCR 4 (`EV_EFI_BOOT_SERVICES_APPLICATION`).
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "crate::model::present")]
    pub expected_pcr4_boot_digest: Option<String>,
    /// Require the TCG2 event log to be present and replay cleanly against every quoted PCR.
    #[serde(default)]
    pub require_event_log: bool,
    /// Custom bare-metal/private TPM EK/AK root CA (PEM). Defaults to embedded GCP EK/AK Root CA.
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "crate::model::present")]
    pub root_ca_pem: Option<String>,
    /// Optional direct pin of the AK SubjectPublicKeyInfo SHA-256 (64 lowercase hex), for bare-metal TPMs.
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "crate::model::present")]
    pub ak_spki_sha256: Option<String>,
}

impl TpmPolicy {
    pub fn is_active(&self) -> bool {
        self.required || !self.pcrs.is_empty() || self.expected_pcr4_boot_digest.is_some() || self.require_event_log
            || self.ak_spki_sha256.is_some() || self.root_ca_pem.is_some()
    }
}

/// Verified TPM 2.0 facts produced when `verify_tpm2_quote` succeeds.
#[derive(Debug, Clone)]
pub struct VerifiedTpm2 {
    pub pcrs: BTreeMap<u32, String>,
    pub trust_anchor: &'static str,
    pub ak_subject_cn: Option<String>,
    pub ak_spki_sha256: String,
    pub event_count: usize,
    pub event_log_verified: bool,
    pub pcr4_boot_digests: Vec<String>,
}

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self.pos.checked_add(n).ok_or("TPM buffer overflow")?;
        if end > self.data.len() {
            return Err("truncated TPM structure".into());
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }
    fn u8(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }
    fn u16_be(&mut self) -> Result<u16, String> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }
    fn u32_be(&mut self) -> Result<u32, String> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn u64_be(&mut self) -> Result<u64, String> {
        let b = self.take(8)?;
        Ok(u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
    }
    fn sized_2b(&mut self) -> Result<&'a [u8], String> {
        let len = self.u16_be()? as usize;
        self.take(len)
    }
}

struct ParsedAttest {
    qualifying_data: Vec<u8>,
    pcr_indices: Vec<u32>,
    pcr_digest: Vec<u8>,
}

fn parse_tpms_attest_quote(message: &[u8]) -> Result<ParsedAttest, String> {
    let mut c = Cursor::new(message);
    let magic = c.u32_be()?;
    if magic != TPM_GENERATED_VALUE {
        return Err(format!("bad TPM_GENERATED_VALUE magic {magic:#010x}"));
    }
    let att_type = c.u16_be()?;
    if att_type != TPM_ST_ATTEST_QUOTE {
        return Err(format!("unexpected TPMS_ATTEST type {att_type:#06x} (expected TPM_ST_ATTEST_QUOTE)"));
    }
    let _qualified_signer = c.sized_2b()?;
    let qualifying_data = c.sized_2b()?.to_vec();
    // TPMS_CLOCK_INFO: clock(8) + resetCount(4) + restartCount(4) + safe(1)
    let _clock = c.u64_be()?;
    let _reset = c.u32_be()?;
    let _restart = c.u32_be()?;
    let _safe = c.u8()?;
    let _firmware_version = c.u64_be()?;
    // TPMS_QUOTE_INFO: TPML_PCR_SELECTION + TPM2B_DIGEST pcrDigest
    let sel_count = c.u32_be()?;
    if sel_count == 0 || sel_count > 8 {
        return Err(format!("invalid PCR selection count {sel_count}"));
    }
    let mut pcr_indices = Vec::new();
    let mut seen = BTreeSet::new();
    for _ in 0..sel_count {
        let hash_alg = c.u16_be()?;
        if hash_alg != TPM_ALG_SHA256 {
            return Err(format!("unsupported PCR bank {hash_alg:#06x} (only SHA-256 0x000b is supported)"));
        }
        let sizeof_select = c.u8()? as usize;
        if sizeof_select == 0 || sizeof_select > 4 {
            return Err("invalid sizeofSelect in PCR selection".into());
        }
        let bitmap = c.take(sizeof_select)?;
        if bitmap.iter().all(|b| *b == 0) || bitmap.get(3).is_some_and(|b| *b != 0) {
            return Err("each PCR selection must quote registers in 0..23".into());
        }
        for (byte_idx, byte) in bitmap.iter().enumerate().take(sizeof_select) {
            for bit in 0..8 {
                if (byte & (1 << bit)) != 0 {
                    let pcr = (byte_idx * 8 + bit) as u32;
                    if !seen.insert(pcr) {
                        return Err(format!("duplicate PCR index {pcr} in TPMS_ATTEST"));
                    }
                    pcr_indices.push(pcr);
                }
            }
        }
    }
    let pcr_digest = c.sized_2b()?.to_vec();
    if c.pos != message.len() {
        return Err("trailing bytes in TPMS_ATTEST".into());
    }
    Ok(ParsedAttest { qualifying_data, pcr_indices, pcr_digest })
}

fn verify_tpmt_signature(ak_key: &PublicKey, message: &[u8], sig_bytes: &[u8]) -> Result<(), String> {
    let mut c = Cursor::new(sig_bytes);
    let sig_alg = c.u16_be()?;
    let hash_alg = c.u16_be()?;
    if hash_alg != TPM_ALG_SHA256 {
        return Err(format!("unsupported TPM signature hash {hash_alg:#06x} (expected SHA-256)"));
    }
    match (sig_alg, ak_key) {
        (TPM_ALG_ECDSA, PublicKey::P256(point)) => {
            let r = c.sized_2b()?;
            let s = c.sized_2b()?;
            if c.pos != sig_bytes.len() {
                return Err("trailing bytes in TPMT_SIGNATURE".into());
            }
            if r.len() > 32 || s.len() > 32 {
                return Err("invalid P-256 signature component length".into());
            }
            let mut rs = [0u8; 64];
            rs[32 - r.len()..32].copy_from_slice(r);
            rs[64 - s.len()..64].copy_from_slice(s);
            x509::verify_p256_raw(point, message, &rs)
        }
        (TPM_ALG_RSASSA, PublicKey::Rsa(key)) => {
            let sig = c.sized_2b()?;
            if c.pos != sig_bytes.len() {
                return Err("trailing bytes in TPMT_SIGNATURE".into());
            }
            x509::verify_rsa_pkcs1_sha256(key, message, sig)
        }
        _ => Err(format!("unsupported TPM signature algorithm {sig_alg:#06x} for AK key type")),
    }
}

fn decode_pem_or_der_certs(raw: &str, label: &str) -> Result<Vec<Cert>, String> {
    let trimmed = raw.trim();
    if trimmed.contains("-----BEGIN CERTIFICATE-----") {
        let ders = crate::encoding::certificates(label, trimmed).map_err(|e| e.message)?;
        ders.into_iter().map(|d| Cert::from_der(&d)).collect()
    } else {
        use base64::Engine;
        let der = base64::engine::general_purpose::STANDARD
            .decode(trimmed)
            .map_err(|_| format!("{label} is neither PEM nor base64 DER"))?;
        Ok(vec![Cert::from_der(&der)?])
    }
}

fn verify_ak_chain(leaf: &Cert, intermediates: &[Cert], root: &Cert, now_unix_s: u64) -> Result<(), String> {
    if intermediates.len() > MAX_CHAIN_LEN {
        return Err("AK certificate chain too deep".into());
    }
    root.valid_at(now_unix_s)?;
    let root_limit = root.ca_path_len().ok_or("TPM root certificate is not a signing CA")?;
    if let Some(ext) = root.unknown_critical_extension() {
        return Err(format!("TPM root cert has unknown critical extension {ext}"));
    }
    root.verify_signed_by(root)?;

    let mut current = leaf;
    let mut used = vec![false; intermediates.len()];
    for depth in 0..=intermediates.len() {
        if current.issued_by_name(root) && current.verify_signed_by(root).is_ok() {
            if root_limit.is_some_and(|max| depth > usize::from(max)) {
                return Err("TPM root CA pathLenConstraint violated".into());
            }
            return Ok(());
        }
        let next = intermediates
            .iter()
            .enumerate()
            .find(|(i, cand)| !used[*i] && current.issued_by_name(cand) && current.verify_signed_by(cand).is_ok());
        let Some((idx, issuer)) = next else {
            return Err("AK certificate does not chain to the trusted TPM root CA".into());
        };
        used[idx] = true;
        issuer.valid_at(now_unix_s)?;
        if let Some(ext) = issuer.unknown_critical_extension() {
            return Err(format!("TPM intermediate cert has unknown critical extension {ext}"));
        }
        match issuer.ca_path_len() {
            None => return Err("TPM intermediate certificate is not a signing CA".into()),
            Some(Some(max_len)) if depth > usize::from(max_len) => {
                return Err("TPM intermediate CA pathLenConstraint violated".into());
            }
            Some(_) => {}
        }
        current = issuer;
    }
    Err("AK certificate chain did not reach the trusted TPM root CA".into())
}

fn replay_tcg2_event_log(evlog: &[u8], quoted: &BTreeMap<u32, [u8; 32]>) -> Result<(usize, Vec<String>), String> {
    if evlog.len() < 32 {
        return Err("TCG2 event log too short".into());
    }
    let ev_size = u32::from_le_bytes([evlog[28], evlog[29], evlog[30], evlog[31]]) as usize;
    let hdr_end = 32usize.checked_add(ev_size).ok_or("event log header overflow")?;
    if hdr_end > evlog.len() {
        return Err("truncated TCG2 Spec ID header".into());
    }
    let spec_hdr = &evlog[32..hdr_end];
    if !spec_hdr.starts_with(b"Spec ID Event03\0") || spec_hdr.len() < 28 {
        return Err("event log is not a TCG2 crypto-agile (Spec ID Event03) log".into());
    }
    let num_algs = u32::from_le_bytes([spec_hdr[24], spec_hdr[25], spec_hdr[26], spec_hdr[27]]) as usize;
    if num_algs == 0 || num_algs > 16 || 28 + num_algs * 4 > spec_hdr.len() {
        return Err("invalid algorithm table in TCG2 header".into());
    }
    let mut alg_sizes = BTreeMap::new();
    for i in 0..num_algs {
        let base = 28 + i * 4;
        let alg_id = u16::from_le_bytes([spec_hdr[base], spec_hdr[base + 1]]);
        let dsz = u16::from_le_bytes([spec_hdr[base + 2], spec_hdr[base + 3]]) as usize;
        if dsz == 0 || dsz > 128 {
            return Err(format!("invalid digest size {dsz} for alg {alg_id:#06x}"));
        }
        if alg_sizes.insert(alg_id, dsz).is_some() {
            return Err("duplicate digest algorithm in TCG2 header".into());
        }
    }
    if alg_sizes.get(&TPM_ALG_SHA256) != Some(&32) {
        return Err("TCG2 event log lacks SHA-256 bank".into());
    }

    let mut pcrs = [[0u8; 32]; 24];
    let mut pos = hdr_end;
    let mut events = 0usize;
    let mut pcr4_boot_digests = Vec::new();
    while pos < evlog.len() {
        if events >= MAX_EVENTS {
            return Err("TCG2 event log exceeds maximum event count".into());
        }
        if pos + 12 > evlog.len() {
            return Err("truncated TCG2 event header".into());
        }
        let pcr_idx = u32::from_le_bytes([evlog[pos], evlog[pos + 1], evlog[pos + 2], evlog[pos + 3]]);
        let ev_type = u32::from_le_bytes([evlog[pos + 4], evlog[pos + 5], evlog[pos + 6], evlog[pos + 7]]);
        let digest_count = u32::from_le_bytes([evlog[pos + 8], evlog[pos + 9], evlog[pos + 10], evlog[pos + 11]]) as usize;
        pos += 12;
        if digest_count > 16 {
            return Err("invalid digest count in TCG2 event".into());
        }
        let mut sha256_dig: Option<[u8; 32]> = None;
        for _ in 0..digest_count {
            if pos + 2 > evlog.len() {
                return Err("truncated TCG2 digest algorithm id".into());
            }
            let alg_id = u16::from_le_bytes([evlog[pos], evlog[pos + 1]]);
            pos += 2;
            let dsz = *alg_sizes.get(&alg_id).ok_or_else(|| format!("unknown digest alg {alg_id:#06x} in event log"))?;
            if pos + dsz > evlog.len() {
                return Err("truncated TCG2 digest bytes".into());
            }
            if alg_id == TPM_ALG_SHA256 && dsz == 32 {
                if sha256_dig.is_some() {
                    return Err("duplicate SHA-256 digest in TCG2 event".into());
                }
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&evlog[pos..pos + 32]);
                sha256_dig = Some(arr);
            }
            pos += dsz;
        }
        if pos + 4 > evlog.len() {
            return Err("truncated TCG2 event data length".into());
        }
        let ev_len = u32::from_le_bytes([evlog[pos], evlog[pos + 1], evlog[pos + 2], evlog[pos + 3]]) as usize;
        pos += 4;
        let ev_end = pos.checked_add(ev_len).ok_or("TCG2 event data overflow")?;
        if ev_end > evlog.len() {
            return Err("truncated TCG2 event data".into());
        }
        let ev_data = &evlog[pos..ev_end];
        pos = ev_end;
        events += 1;

        if pcr_idx < 24 {
            if ev_type == EV_NO_ACTION {
                if pcr_idx == 0 && ev_data.starts_with(b"StartupLocality\0") && ev_data.len() >= 17 {
                    pcrs[0] = [0u8; 32];
                    pcrs[0][31] = ev_data[16];
                }
            } else if let Some(dig) = sha256_dig {
                let mut h = Sha256::new();
                h.update(pcrs[pcr_idx as usize]);
                h.update(dig);
                pcrs[pcr_idx as usize] = h.finalize().into();
                if pcr_idx == 4 && quoted.contains_key(&4) && ev_type == EV_EFI_BOOT_SERVICES_APPLICATION {
                    pcr4_boot_digests.push(hex::encode(dig));
                }
            }
        }
    }

    for (idx, expected) in quoted {
        if *idx >= 24 {
            return Err(format!("quoted PCR {idx} out of range for TCG2 replay"));
        }
        if pcrs[*idx as usize] != *expected {
            return Err(format!("TCG2 event log replay mismatch for PCR {idx}"));
        }
    }
    Ok((events, pcr4_boot_digests))
}

/// Verify a TPM 2.0 quote + AK cert chain + optional TCG2 event log bound to `hardware_report_bytes`.
pub fn verify_tpm2_quote(
    evidence: &Tpm2Evidence,
    hardware_report_bytes: &[u8],
    now_unix_s: u64,
    policy: &TpmPolicy,
) -> Result<VerifiedTpm2, String> {
    use base64::Engine;
    if policy.expected_pcr4_boot_digest.is_some() && !policy.pcrs.contains_key("4") {
        return Err("expected_pcr4_boot_digest requires a reviewed final policy.tpm.pcrs[4] value".into());
    }
    if policy.ak_spki_sha256.is_some() && policy.root_ca_pem.is_some() {
        return Err("choose one TPM trust anchor".into());
    }
    let b64 = base64::engine::general_purpose::STANDARD;
    let message = b64.decode(evidence.message.trim()).map_err(|_| "evidence.tpm.message is not valid base64".to_string())?;
    let signature = b64.decode(evidence.signature.trim()).map_err(|_| "evidence.tpm.signature is not valid base64".to_string())?;
    let ak_certs = decode_pem_or_der_certs(&evidence.ak_cert, "evidence.tpm.ak_cert")?;
    if ak_certs.len() != 1 {
        return Err("evidence.tpm.ak_cert must contain exactly one certificate".into());
    }
    let ak_cert = &ak_certs[0];
    ak_cert.valid_at(now_unix_s)?;
    if !ak_cert.permits_attestation() || ak_cert.unknown_critical_extension().is_some() {
        return Err("AK must be a signing end entity with supported critical extensions".into());
    }

    let mut intermediates = Vec::new();
    for (i, raw) in evidence.cert_chain.iter().enumerate() {
        intermediates.extend(decode_pem_or_der_certs(raw, &format!("evidence.tpm.cert_chain[{i}]"))?);
    }

    // 1. Parse TPMS_ATTEST and verify cryptographic binding to the hardware TEE report.
    let attest = parse_tpms_attest_quote(&message)?;
    let expected_qd = Sha256::digest(hardware_report_bytes);
    if attest.qualifying_data != expected_qd.as_slice() {
        return Err("TPM qualifying_data does not equal SHA-256(hardware report)".into());
    }

    // 2. Match provided PCRs one-to-one with the quoted PCR selection and verify pcrDigest.
    if evidence.pcrs.len() != attest.pcr_indices.len() {
        return Err("provided PCR map length does not match quoted PCR selection".into());
    }
    let mut quoted_pcrs: BTreeMap<u32, [u8; 32]> = BTreeMap::new();
    let mut concat = Vec::with_capacity(attest.pcr_indices.len() * 32);
    for idx in &attest.pcr_indices {
        let hex_val = evidence.pcrs.get(&idx.to_string()).ok_or_else(|| format!("missing quoted PCR {idx} value"))?;
        let bytes = hex::decode(hex_val.trim()).map_err(|_| format!("PCR {idx} is not valid hex"))?;
        if bytes.len() != 32 {
            return Err(format!("PCR {idx} must be 32 bytes (SHA-256)"));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        concat.extend_from_slice(&arr);
        quoted_pcrs.insert(*idx, arr);
    }
    let computed_pcr_digest = Sha256::digest(&concat);
    if attest.pcr_digest != computed_pcr_digest.as_slice() {
        return Err("TPM pcrDigest does not match SHA-256 of concatenated quoted PCRs".into());
    }

    // 3. Verify TPMT_SIGNATURE over TPMS_ATTEST with the AK public key.
    verify_tpmt_signature(&ak_cert.public_key(), &message, &signature)?;

    // 4. Verify AK trust anchor: pinned bare-metal AK SPKI, custom bare-metal CA, or embedded GCP CA.
    let ak_spki_sha256 = ak_cert.spki_sha256_hex()?;
    let trust_anchor = if let Some(pin) = &policy.ak_spki_sha256 {
        let want = pin.trim().to_ascii_lowercase();
        if ak_spki_sha256 != want {
            return Err("AK public key SPKI does not match policy.tpm.ak_spki_sha256".into());
        }
        "pinned-ak"
    } else {
        let (pem, label) = match &policy.root_ca_pem {
            Some(custom) => (custom.as_str(), "custom"),
            None => (GCP_TPM_ROOT_CA_PEM, "gcp-shielded-vm"),
        };
        let roots = decode_pem_or_der_certs(pem, "tpm root CA")?;
        if roots.len() != 1 {
            return Err("TPM root CA PEM must contain exactly one certificate".into());
        }
        verify_ak_chain(ak_cert, &intermediates, &roots[0], now_unix_s)?;
        label
    };

    // 5. Replay TCG2 event log when supplied (or required).
    let (event_count, event_log_verified, pcr4_boot_digests) = match &evidence.event_log {
        Some(raw_b64) => {
            let evlog = b64.decode(raw_b64.trim()).map_err(|_| "evidence.tpm.event_log is not valid base64".to_string())?;
            let (cnt, digests) = replay_tcg2_event_log(&evlog, &quoted_pcrs)?;
            (cnt, true, digests)
        }
        None if policy.require_event_log => {
            return Err("policy.tpm.require_event_log is true, but evidence.tpm.event_log is missing".into());
        }
        None => (0, false, Vec::new()),
    };

    // 6. Enforce policy PCR pins and expected PCR 4 UKI/boot Authenticode digest.
    for (k, want_hex) in &policy.pcrs {
        let idx: u32 = k.parse().map_err(|_| format!("invalid PCR index {k:?} in policy.tpm.pcrs"))?;
        let got = quoted_pcrs.get(&idx).ok_or_else(|| format!("policy requires PCR {idx}, which was not quoted"))?;
        let want = want_hex.trim().to_ascii_lowercase();
        if hex::encode(got) != want {
            return Err(format!("quoted PCR {idx} does not match policy.tpm.pcrs[{k:?}]"));
        }
    }
    if let Some(want_pcr4) = &policy.expected_pcr4_boot_digest {
        if !quoted_pcrs.contains_key(&4) {
            return Err("expected_pcr4_boot_digest requires quoted PCR 4".into());
        }
        let want = want_pcr4.trim().to_ascii_lowercase();
        if !event_log_verified {
            return Err("policy.tpm.expected_pcr4_boot_digest requires a verified TCG2 event_log".into());
        }
        if !pcr4_boot_digests.iter().any(|d| d == &want) {
            return Err("PCR 4 EV_EFI_BOOT_SERVICES_APPLICATION does not contain expected_pcr4_boot_digest".into());
        }
    }

    Ok(VerifiedTpm2 {
        pcrs: quoted_pcrs.into_iter().map(|(k, v)| (k, hex::encode(v))).collect(),
        trust_anchor,
        ak_subject_cn: ak_cert.subject_cn(),
        ak_spki_sha256,
        event_count,
        event_log_verified,
        pcr4_boot_digests,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;

    #[test]
    fn trust_selectors_require_evidence_and_null_is_not_an_omission() {
        for name in ["ak_spki_sha256", "root_ca_pem", "expected_pcr4_boot_digest"] {
            assert!(serde_json::from_value::<TpmPolicy>(serde_json::json!({(name): null})).is_err());
            let policy: TpmPolicy = serde_json::from_value(serde_json::json!({(name): "pin"})).unwrap();
            assert!(policy.is_active());
        }
    }

    #[test]
    fn every_selection_must_quote_at_least_one_supported_pcr() {
        // TPMS_ATTEST prefix: empty signer and qualifying data, zero clock and firmware.
        let parse = |selection: &str| {
            let mut message = hex::decode("ff544347801800000000").unwrap();
            message.extend([0; 25]);
            message.extend(hex::decode(selection).unwrap());
            message.extend([0, 32]);
            message.extend([0; 32]);
            parse_tpms_attest_quote(&message)
        };
        assert_eq!(parse("00000001000b03100000").unwrap().pcr_indices, [4]);
        for bad in ["00000000", "00000001000b03000000", "00000002000b03100000000b03000000", "00000001000b0410000001"] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn unquoted_boot_events_are_not_reported() {
        let fixture: Tpm2Evidence = serde_json::from_str(include_str!("../../tests/fixtures/gcp-n2d-tpm2.json")).unwrap();
        let log = base64::engine::general_purpose::STANDARD.decode(fixture.event_log.unwrap()).unwrap();
        let pcr0 = hex::decode(&fixture.pcrs["0"]).unwrap().try_into().unwrap();
        let (_, boot) = replay_tcg2_event_log(&log, &BTreeMap::from([(0, pcr0)])).unwrap();
        assert!(boot.is_empty());
        let ca = decode_pem_or_der_certs(GCP_TPM_ROOT_CA_PEM, "test CA").unwrap();
        assert!(!ca[0].permits_attestation());
    }
}
