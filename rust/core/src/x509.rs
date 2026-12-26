//! Just enough X.509 for the two vendor PKIs verified here: AMD's (RSA-4096 roots signing with
//! RSASSA-PSS/SHA-384, P-384 leaves) and AWS Nitro's (P-384 throughout, ECDSA/SHA-384).
//!
//! Parsing is `x509-cert` (strict DER). A signature is checked over the certificate's own
//! TBS bytes as received, never over a re-encoding.

use der::oid::ObjectIdentifier;
use der::{Decode, Encode};
use sha2::{Digest, Sha256, Sha384};
use signature::Verifier;
use x509_cert::Certificate;
use x509_cert::ext::pkix::{BasicConstraints, KeyUsage, KeyUsages};

const ID_EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const SECP256R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
const SECP384R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
const RSA_ENCRYPTION: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
const ECDSA_WITH_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
const ECDSA_WITH_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");
const SHA256_WITH_RSA_ENCRYPTION: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11");
const RSASSA_PSS: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.10");
const BASIC_CONSTRAINTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.19");
const KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.15");
const COMMON_NAME: &str = "CN=";

/// The salt length AMD's certificates use with RSASSA-PSS/SHA-384.
const PSS_SALT_LEN: usize = 48;

/// One DER element's header and content lengths.
fn tlv(bytes: &[u8], at: usize) -> Result<(usize, usize), String> {
    let first = *bytes.get(at + 1).ok_or("truncated DER")? as usize;
    let (header, len) = if first < 0x80 {
        (2, first)
    } else {
        let n = first & 0x7f;
        if n == 0 || n > 4 {
            return Err("unsupported DER length".into());
        }
        let mut len = 0usize;
        for i in 0..n {
            len = (len << 8) | *bytes.get(at + 2 + i).ok_or("truncated DER")? as usize;
        }
        (2 + n, len)
    };
    // Checked: on a 32-bit target a four-byte length can pass the end of the address space.
    match at.checked_add(header).and_then(|n| n.checked_add(len)) {
        Some(end) if end <= bytes.len() => Ok((header, len)),
        _ => Err("truncated DER".into()),
    }
}

pub enum PublicKey {
    /// An uncompressed SEC1 point on P-256 (TPM2 EK/AK keys).
    P256(Vec<u8>),
    /// An uncompressed SEC1 point on P-384.
    P384(Vec<u8>),
    Rsa(rsa::PublicKey),
    Other,
}

pub struct Cert {
    der: Vec<u8>,
    tbs: std::ops::Range<usize>,
    cert: Certificate,
}

impl Cert {
    pub fn from_der(der: &[u8]) -> Result<Cert, String> {
        let cert = Certificate::from_der(der).map_err(|e| format!("not an X.509 certificate: {e}"))?;
        if der.first() != Some(&0x30) {
            return Err("not an X.509 certificate".into());
        }
        let (outer_header, outer_len) = tlv(der, 0)?;
        if outer_header + outer_len != der.len() {
            return Err("trailing bytes after the certificate".into());
        }
        let (tbs_header, tbs_len) = tlv(der, outer_header)?;
        // RFC 5280 §4.1.1.2: the algorithm named outside the signed part must be the one named
        // inside it, parameters included. Only the inner one is covered by the signature.
        if cert.signature_algorithm() != cert.tbs_certificate().signature() {
            return Err("the certificate names one signature algorithm outside its signed part and another inside".into());
        }
        Ok(Cert { der: der.to_vec(), tbs: outer_header..outer_header + tbs_header + tbs_len, cert })
    }

    pub fn der(&self) -> &[u8] {
        &self.der
    }

    pub fn der_sha256_hex(&self) -> String {
        hex::encode(Sha256::digest(&self.der))
    }

    fn spki_der(&self) -> Result<Vec<u8>, String> {
        self.cert.tbs_certificate().subject_public_key_info().to_der().map_err(|e| format!("the public key does not encode: {e}"))
    }

    pub fn spki_sha256_hex(&self) -> Result<String, String> {
        Ok(hex::encode(Sha256::digest(self.spki_der()?)))
    }

    pub fn public_key(&self) -> PublicKey {
        let spki = self.cert.tbs_certificate().subject_public_key_info();
        if spki.algorithm.oid == ID_EC_PUBLIC_KEY {
            let curve = spki.algorithm.parameters.as_ref().and_then(|p| p.decode_as::<ObjectIdentifier>().ok());
            return match (curve, spki.subject_public_key.as_bytes()) {
                (Some(SECP256R1), Some(point)) => PublicKey::P256(point.to_vec()),
                (Some(SECP384R1), Some(point)) => PublicKey::P384(point.to_vec()),
                _ => PublicKey::Other,
            };
        }
        if spki.algorithm.oid == RSA_ENCRYPTION {
            use rsa::pkcs8::DecodePublicKey;
            if let Ok(der) = self.spki_der()
                && let Ok(key) = rsa::PublicKey::from_public_key_der(&der)
            {
                return PublicKey::Rsa(key);
            }
        }
        PublicKey::Other
    }

    pub fn is_p384(&self) -> bool {
        matches!(self.public_key(), PublicKey::P384(_))
    }

    fn name_der(name: &x509_cert::name::Name) -> Vec<u8> {
        name.to_der().unwrap_or_default()
    }

    pub fn subject_der(&self) -> Vec<u8> {
        Self::name_der(self.cert.tbs_certificate().subject())
    }

    pub fn issuer_der(&self) -> Vec<u8> {
        Self::name_der(self.cert.tbs_certificate().issuer())
    }

    /// The subject's common name, for labels only (never for a trust decision).
    pub fn subject_cn(&self) -> Option<String> {
        let text = self.cert.tbs_certificate().subject().to_string();
        text.split(',').find_map(|part| part.trim().strip_prefix(COMMON_NAME).map(str::to_string))
    }

    pub fn is_self_issued(&self) -> bool {
        self.subject_der() == self.issuer_der()
    }

    /// Whether `issuer` names itself as this certificate names its issuer.
    pub fn issued_by_name(&self, issuer: &Cert) -> bool {
        let wanted = self.issuer_der();
        !wanted.is_empty() && wanted == issuer.subject_der()
    }

    /// Inside notBefore..=notAfter at `now` (Unix seconds).
    pub fn valid_at(&self, now: u64) -> Result<(), String> {
        let validity = self.cert.tbs_certificate().validity();
        let from = validity.not_before.to_unix_duration().as_secs();
        let to = validity.not_after.to_unix_duration().as_secs();
        if now < from {
            return Err(format!("not valid before {from} (now {now})"));
        }
        if now > to {
            return Err(format!("expired at {to} (now {now})"));
        }
        Ok(())
    }

    /// `Some(path length)` when the certificate is a CA allowed to sign certificates.
    /// `None` when basicConstraints is absent or not a CA, or keyUsage forbids signing.
    pub fn ca_path_len(&self) -> Option<Option<u8>> {
        let tbs = self.cert.tbs_certificate();
        let (_, constraints) = tbs.get_extension::<BasicConstraints>().ok()??;
        if !constraints.ca {
            return None;
        }
        match tbs.get_extension::<KeyUsage>() {
            Ok(None) => {}
            Ok(Some((_, usage))) if usage.0.contains(KeyUsages::KeyCertSign) => {}
            // A key usage that forbids signing certificates, or one that cannot be read.
            _ => return None,
        }
        Some(constraints.path_len_constraint)
    }

    /// An attestation key is an end entity, never a certificate issuer.
    pub fn permits_attestation(&self) -> bool {
        let tbs = self.cert.tbs_certificate();
        match tbs.get_extension::<BasicConstraints>() {
            Ok(None) => {}
            Ok(Some((_, bc))) if !bc.ca && bc.path_len_constraint.is_none() => {}
            _ => return false,
        }
        match tbs.get_extension::<KeyUsage>() {
            Ok(None) => true,
            Ok(Some((_, usage))) => usage.0.contains(KeyUsages::DigitalSignature) && !usage.0.contains(KeyUsages::KeyCertSign),
            Err(_) => false,
        }
    }

    /// RFC 5280 §4.2: a certificate with a critical extension the verifier does not process
    /// must be rejected. The two processed here are basicConstraints and keyUsage.
    pub fn unknown_critical_extension(&self) -> Option<String> {
        let extensions = self.cert.tbs_certificate().extensions()?;
        extensions.iter().find(|e| e.critical && e.extn_id != BASIC_CONSTRAINTS && e.extn_id != KEY_USAGE).map(|e| e.extn_id.to_string())
    }

    /// The raw value of an extension (the contents of its OCTET STRING).
    pub fn extension(&self, oid: &ObjectIdentifier) -> Option<&[u8]> {
        self.cert.tbs_certificate().extensions()?.iter().find(|e| &e.extn_id == oid).map(|e| e.extn_value.as_bytes())
    }

    /// Check this certificate's signature with `issuer`'s key. Accepts ECDSA P-384/SHA-384 and
    /// RSASSA-PSS/SHA-384 (salt 48) only; anything else is refused.
    pub fn verify_signed_by(&self, issuer: &Cert) -> Result<(), String> {
        let algorithm = self.cert.signature_algorithm().oid;
        let signature = self.cert.signature().as_bytes().ok_or("the signature is not a whole number of bytes")?;
        let tbs = &self.der[self.tbs.clone()];
        match (algorithm, issuer.public_key()) {
            (ECDSA_WITH_SHA256, PublicKey::P256(point)) => verify_p256_der(&point, tbs, signature),
            (ECDSA_WITH_SHA384, PublicKey::P384(point)) => verify_p384_der(&point, tbs, signature),
            (SHA256_WITH_RSA_ENCRYPTION, PublicKey::Rsa(key)) => verify_rsa_pkcs1_sha256(&key, tbs, signature),
            (RSASSA_PSS, PublicKey::Rsa(key)) => {
                let key = rsa::pss::VerifyingKey::<Sha384>::new_with_salt_len(key, PSS_SALT_LEN);
                let signature = rsa::pss::Signature::try_from(signature).map_err(|_| "malformed RSA signature".to_string())?;
                key.verify(tbs, &signature).map_err(|_| "the RSASSA-PSS signature does not verify".to_string())
            }
            _ => Err("a signature algorithm or issuer key not accepted here".into()),
        }
    }
}

fn p256_key(point: &[u8]) -> Result<p256::ecdsa::VerifyingKey, String> {
    p256::ecdsa::VerifyingKey::from_sec1_bytes(point).map_err(|_| "not a P-256 public key".to_string())
}

/// ECDSA P-256 over SHA-256(message), signature as DER (X.509).
pub fn verify_p256_der(point: &[u8], message: &[u8], signature_der: &[u8]) -> Result<(), String> {
    let signature = p256::ecdsa::DerSignature::from_bytes(signature_der).map_err(|_| "malformed ECDSA signature".to_string())?;
    p256_key(point)?.verify(message, &signature).map_err(|_| "the ECDSA signature does not verify".to_string())
}

/// ECDSA P-256 over SHA-256(message), signature as big-endian r ‖ s (64 bytes: TPM2_Quote).
pub fn verify_p256_raw(point: &[u8], message: &[u8], r_s: &[u8]) -> Result<(), String> {
    let signature = p256::ecdsa::Signature::from_slice(r_s).map_err(|_| "malformed ECDSA signature".to_string())?;
    p256_key(point)?.verify(message, &signature).map_err(|_| "the ECDSA signature does not verify".to_string())
}

/// RSASSA-PKCS1-v1_5 over SHA-256(message) (Google Cloud TPM EK/AK CA & RSA TPM2_Quote).
pub fn verify_rsa_pkcs1_sha256(key: &rsa::PublicKey, message: &[u8], signature: &[u8]) -> Result<(), String> {
    let key = rsa::pkcs1v15::VerifyingKey::<Sha256>::new(key.clone());
    let signature = rsa::pkcs1v15::Signature::try_from(signature).map_err(|_| "malformed RSA signature".to_string())?;
    key.verify(message, &signature).map_err(|_| "the RSASSA-PKCS1-v1_5 signature does not verify".to_string())
}

fn p384_key(point: &[u8]) -> Result<p384::ecdsa::VerifyingKey, String> {
    p384::ecdsa::VerifyingKey::from_sec1_bytes(point).map_err(|_| "not a P-384 public key".to_string())
}

/// ECDSA P-384 over SHA-384(message), signature as DER (X.509).
pub fn verify_p384_der(point: &[u8], message: &[u8], signature_der: &[u8]) -> Result<(), String> {
    let signature = p384::ecdsa::DerSignature::from_bytes(signature_der).map_err(|_| "malformed ECDSA signature".to_string())?;
    p384_key(point)?.verify(message, &signature).map_err(|_| "the ECDSA signature does not verify".to_string())
}

/// ECDSA P-384 over SHA-384(message), signature as big-endian r ‖ s (96 bytes: COSE, and the
/// SNP report after its byte order is turned).
pub fn verify_p384_raw(point: &[u8], message: &[u8], r_s: &[u8]) -> Result<(), String> {
    let signature = p384::ecdsa::Signature::from_slice(r_s).map_err(|_| "malformed ECDSA signature".to_string())?;
    p384_key(point)?.verify(message, &signature).map_err(|_| "the ECDSA signature does not verify".to_string())
}

/// Read a DER INTEGER that must fit one byte (AMD's SPL extensions).
pub fn der_small_integer(value: &[u8]) -> Option<u8> {
    match value {
        [0x02, 0x01, v] if *v < 0x80 => Some(*v),
        [0x02, 0x02, 0x00, v] if *v >= 0x80 => Some(*v),
        _ => None,
    }
}

/// Read a DER IA5String or UTF8String as text.
pub fn der_text(value: &[u8]) -> Option<String> {
    match value {
        [0x16 | 0x0c | 0x13, len, rest @ ..] if *len as usize == rest.len() && *len < 0x80 => String::from_utf8(rest.to_vec()).ok(),
        _ => None,
    }
}
