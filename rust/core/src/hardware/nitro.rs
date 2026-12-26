//! AWS Nitro Enclaves attestation documents (COSE_Sign1 over a CBOR payload).
//!
//! `quote` passes when all of this holds (AWS, "Verifying the root of trust"):
//!   - the document is a COSE_Sign1 whose protected header says ES384 and nothing critical;
//!   - the payload has the mandatory fields with the documented types and sizes;
//!   - `cabundle[0]` is a pinned AWS Nitro root, each next certificate is issued and signed
//!     (ECDSA P-384/SHA-384) by the one before, the issuers are CAs within their path
//!     lengths, the last signs `certificate`, and all are inside their validity at the
//!     host's time;
//!   - the COSE signature verifies with the key of `certificate`.

use super::{Details, HardwareError, HardwareEvidence, HardwareFacts, HardwareVerifier, Inspection, hex_value};
use crate::cbor::{self, Cbor};
use crate::trust::Host;
use crate::x509::{Cert, PublicKey, verify_p384_raw};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;

/// COSE algorithm ES384 is -35, which CBOR writes as the negative integer with argument 34.
const COSE_ES384_ARGUMENT: u64 = 34;
const COSE_HEADER_ALG: u64 = 1;
const COSE_HEADER_CRIT: u64 = 2;
const COSE_SIGN1_TAG: u64 = 18;
const MAX_DOCUMENT: usize = 64 * 1024;

struct Document {
    protected: Vec<u8>,
    payload: Vec<u8>,
    signature: Vec<u8>,
    module_id: String,
    digest: String,
    timestamp_ms: u64,
    pcrs: BTreeMap<u64, Vec<u8>>,
    certificate: Vec<u8>,
    cabundle: Vec<Vec<u8>>,
    public_key: Option<Vec<u8>>,
    user_data: Option<Vec<u8>>,
    nonce: Option<Vec<u8>>,
}

fn optional_bytes(payload: &Cbor, name: &str, max: usize) -> Result<Option<Vec<u8>>, String> {
    match payload.get(name) {
        None | Some(Cbor::Null) => Ok(None),
        Some(Cbor::Bytes(b)) if b.len() <= max => Ok(Some(b.clone())),
        Some(_) => Err(format!("{name} is not a byte string of at most {max} bytes")),
    }
}

fn parse(bytes: &[u8]) -> Result<Document, String> {
    if bytes.len() > MAX_DOCUMENT {
        return Err("the attestation document is too large".into());
    }
    let outer = match cbor::decode(bytes)? {
        Cbor::Tag(COSE_SIGN1_TAG, inner) => *inner,
        other => other,
    };
    let Cbor::Array(parts) = outer else { return Err("not a COSE_Sign1 array".into()) };
    let [Cbor::Bytes(protected), Cbor::Map(_), Cbor::Bytes(payload), Cbor::Bytes(signature)] = parts.as_slice() else {
        return Err("not a COSE_Sign1 of protected, unprotected, payload, signature".into());
    };
    let header = cbor::decode(protected).map_err(|e| format!("the protected header: {e}"))?;
    if !matches!(header.get_int(COSE_HEADER_ALG), Some(Cbor::Nint(COSE_ES384_ARGUMENT))) {
        return Err("the signature algorithm is not ES384".into());
    }
    if header.get_int(COSE_HEADER_CRIT).is_some() {
        return Err("the document marks a header critical that this verifier does not know".into());
    }
    if signature.len() != 96 {
        return Err("the signature is not 96 bytes".into());
    }

    let doc = cbor::decode_nitro_payload(payload).map_err(|e| format!("the payload: {e}"))?;
    if !matches!(doc, Cbor::Map(_)) {
        return Err("the payload is not a map".into());
    }
    let module_id = match doc.get("module_id") {
        Some(Cbor::Text(t)) if !t.is_empty() => t.clone(),
        _ => return Err("module_id is missing or empty".into()),
    };
    let digest = match doc.get("digest") {
        Some(Cbor::Text(t)) if t == "SHA384" => t.clone(),
        _ => return Err("digest is not SHA384".into()),
    };
    let timestamp_ms = match doc.get("timestamp") {
        Some(Cbor::Uint(t)) if *t > 0 => *t,
        _ => return Err("timestamp is missing or zero".into()),
    };
    // NitroTPM shares the AWS root but its PCRs describe the parent VM.
    if doc.get("nitrotpm_pcrs").is_some() {
        return Err("NitroTPM documents cannot establish Nitro enclave measurements".into());
    }
    let mut pcrs = BTreeMap::new();
    match doc.get("pcrs") {
        Some(Cbor::Map(entries)) if !entries.is_empty() && entries.len() <= 32 => {
            for (key, value) in entries {
                match (key, value) {
                    (Cbor::Uint(index), Cbor::Bytes(v)) if *index < 32 && [32, 48, 64].contains(&v.len()) => {
                        pcrs.insert(*index, v.clone());
                    }
                    _ => return Err("a PCR has a bad index or length".into()),
                }
            }
        }
        _ => return Err("pcrs is missing, empty or has more than 32 entries".into()),
    }
    let certificate = match doc.get("certificate") {
        Some(Cbor::Bytes(b)) if !b.is_empty() && b.len() <= 1024 => b.clone(),
        _ => return Err("certificate is missing or not 1 to 1024 bytes".into()),
    };
    let mut cabundle = Vec::new();
    match doc.get("cabundle") {
        Some(Cbor::Array(items)) if !items.is_empty() => {
            for item in items {
                match item {
                    Cbor::Bytes(b) if !b.is_empty() && b.len() <= 1024 => cabundle.push(b.clone()),
                    _ => return Err("a cabundle entry is not 1 to 1024 bytes".into()),
                }
            }
        }
        _ => return Err("cabundle is missing or empty".into()),
    }
    Ok(Document {
        protected: protected.clone(),
        payload: payload.clone(),
        signature: signature.clone(),
        module_id,
        digest,
        timestamp_ms,
        pcrs,
        certificate,
        cabundle,
        public_key: optional_bytes(&doc, "public_key", 1024)?.filter(|b| !b.is_empty()),
        user_data: optional_bytes(&doc, "user_data", 512)?,
        nonce: optional_bytes(&doc, "nonce", 512)?,
    })
}

/// `Sig_structure` of RFC 9052 §4.4 for COSE_Sign1 with no external data.
fn sig_structure(protected: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0x84, 0x6a];
    out.extend_from_slice(b"Signature1");
    out.extend(cbor::bytes_header(protected.len()));
    out.extend_from_slice(protected);
    out.push(0x40);
    out.extend(cbor::bytes_header(payload.len()));
    out.extend_from_slice(payload);
    out
}

/// Walk root → intermediates → leaf. Returns the leaf's P-384 key and whether the root is custom.
fn verify_chain(doc: &Document, host: &Host) -> Result<(Vec<u8>, bool), String> {
    let (pins, custom) = host.nitro_roots();
    let mut chain = Vec::new();
    for (i, der) in doc.cabundle.iter().chain(std::iter::once(&doc.certificate)).enumerate() {
        chain.push(Cert::from_der(der).map_err(|e| format!("certificate {i} of the chain: {e}"))?);
    }
    let root = &chain[0];
    if !pins.contains(&root.der_sha256_hex()) {
        return Err("the chain does not start at a pinned AWS Nitro root".into());
    }
    if !root.is_self_issued() {
        return Err("the pinned root is not self-issued".into());
    }
    if !root.is_p384() {
        return Err("the pinned root does not have a P-384 key".into());
    }
    root.verify_signed_by(root).map_err(|e| format!("the root's own signature: {e}"))?;
    let last = chain.len() - 1;
    for (i, cert) in chain.iter().enumerate() {
        // Nitro's chain is ECDSA P-384 from the root down; no other key is an issuer or a signer here.
        if !cert.is_p384() {
            return Err(format!("certificate {i} of the chain does not have a P-384 key"));
        }
        if let Some(oid) = cert.unknown_critical_extension() {
            return Err(format!("certificate {i} of the chain has a critical extension this verifier does not know ({oid})"));
        }
        cert.valid_at(host.now).map_err(|e| format!("certificate {i} of the chain: {e}"))?;
        if i == last {
            break;
        }
        // Certificates still to come below this one, the leaf not counted.
        let below = (last - i - 1) as u8;
        match cert.ca_path_len() {
            None => return Err(format!("certificate {i} of the chain is not a CA")),
            Some(Some(limit)) if below > limit => return Err(format!("certificate {i} of the chain has too many certificates below it")),
            Some(_) => {}
        }
        let next = &chain[i + 1];
        if !next.issued_by_name(cert) {
            return Err(format!("certificate {} of the chain is not issued by the one before it", i + 1));
        }
        next.verify_signed_by(cert).map_err(|e| format!("certificate {} of the chain: {e}", i + 1))?;
    }
    match chain[last].public_key() {
        PublicKey::P384(point) => Ok((point, custom)),
        _ => Err("the enclave certificate's key is not on P-384".into()),
    }
}

fn facts_of(doc: &Document) -> (Map<String, Value>, BTreeMap<String, String>) {
    let mut facts = Map::new();
    facts.insert("module_id".into(), json!(doc.module_id));
    facts.insert("digest".into(), json!(doc.digest));
    facts.insert("timestamp_ms".into(), json!(doc.timestamp_ms));
    let pcrs: Map<String, Value> = doc.pcrs.iter().map(|(i, v)| (i.to_string(), hex_value(v))).collect();
    facts.insert("pcrs".into(), Value::Object(pcrs));
    for (name, value) in [("public_key", &doc.public_key), ("user_data", &doc.user_data), ("nonce", &doc.nonce)] {
        facts.insert(name.into(), value.as_ref().map(|v| hex_value(v)).unwrap_or(Value::Null));
    }
    let measurements = doc.pcrs.iter().map(|(i, v)| (format!("pcr{i}"), hex::encode(v))).collect();
    (facts, measurements)
}

pub struct Nitro;

impl HardwareVerifier for Nitro {
    fn kind(&self) -> &'static str {
        "nitro"
    }

    fn inspect(&self, evidence: &HardwareEvidence) -> Result<Inspection, HardwareError> {
        let doc = parse(&evidence.body).map_err(HardwareError::Malformed)?;
        Ok(Inspection { summary: facts_of(&doc).0, needs: vec![] })
    }

    fn verify(&self, evidence: &HardwareEvidence, host: &Host) -> Result<HardwareFacts, HardwareError> {
        let doc = parse(&evidence.body).map_err(HardwareError::Malformed)?;
        let (key, custom_anchors) = verify_chain(&doc, host).map_err(HardwareError::Rejected)?;
        verify_p384_raw(&key, &sig_structure(&doc.protected, &doc.payload), &doc.signature)
            .map_err(|e| HardwareError::Rejected(format!("the document's signature by the enclave certificate: {e}")))?;
        let (facts, measurements) = facts_of(&doc);
        // A debug-mode enclave attests with PCR0 (its image) all zero.
        let debug = doc.pcrs.get(&0).is_none_or(|pcr| pcr.iter().all(|b| *b == 0));
        Ok(HardwareFacts {
            report_data: vec![],
            debug,
            details: Details::Nitro {
                nonce: doc.nonce,
                public_key: doc.public_key,
                user_data: doc.user_data,
                timestamp_ms: doc.timestamp_ms,
            },
            measurements,
            facts,
            custom_anchors,
        })
    }
}
