//! The TLS 1.3 exporter (RFC 8446 §7.5) and the channel binding built on it (UNIVERSAL §5.2).
//!
//! A TLS stack normally computes the exporter itself (`SSL_export_keying_material`,
//! rustls `export_keying_material`, Node `exportKeyingMaterial`). [`tls13_exporter`] derives the
//! same value from the connection's `exporter_master_secret`, for stacks that expose only the
//! secret, and so that the rule has vectors every implementation is held to.

use hkdf::Hkdf;
use sha2::{Digest, Sha256, Sha384, Sha512};

/// RFC 9266: the registered label of the `tls-exporter` channel binding, used with an empty
/// context and 32 bytes of output.
pub const CHANNEL_BINDING_LABEL: &str = "EXPORTER-Channel-Binding";
pub const CHANNEL_BINDING_LEN: usize = 32;

/// The domain of the `channel/v1` report-data rule.
pub const CHANNEL_V1_DOMAIN: &str = "tee-attest/channel/v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SuiteHash {
    /// TLS_AES_128_GCM_SHA256, TLS_CHACHA20_POLY1305_SHA256.
    Sha256,
    /// TLS_AES_256_GCM_SHA384.
    Sha384,
}

impl SuiteHash {
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "sha256" => Some(SuiteHash::Sha256),
            "sha384" => Some(SuiteHash::Sha384),
            _ => None,
        }
    }

    fn len(self) -> usize {
        match self {
            SuiteHash::Sha256 => 32,
            SuiteHash::Sha384 => 48,
        }
    }

    fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            SuiteHash::Sha256 => Sha256::digest(data).to_vec(),
            SuiteHash::Sha384 => Sha384::digest(data).to_vec(),
        }
    }

    fn expand(self, secret: &[u8], info: &[u8], length: usize) -> Result<Vec<u8>, String> {
        let mut out = vec![0u8; length];
        let bad = |_| "the secret or the length does not fit this hash".to_string();
        match self {
            SuiteHash::Sha256 => Hkdf::<Sha256>::from_prk(secret).map_err(bad)?.expand(info, &mut out).map_err(|_| "length too long")?,
            SuiteHash::Sha384 => Hkdf::<Sha384>::from_prk(secret).map_err(bad)?.expand(info, &mut out).map_err(|_| "length too long")?,
        }
        Ok(out)
    }
}

/// RFC 8446 §7.1: `HKDF-Expand-Label(Secret, Label, Context, Length)`.
pub fn hkdf_expand_label(hash: SuiteHash, secret: &[u8], label: &str, context: &[u8], length: usize) -> Result<Vec<u8>, String> {
    let full = [b"tls13 ", label.as_bytes()].concat();
    if full.len() > 255 || context.len() > 255 || length > u16::MAX as usize {
        return Err("label, context or length too long for HkdfLabel".into());
    }
    let mut info = (length as u16).to_be_bytes().to_vec();
    info.push(full.len() as u8);
    info.extend_from_slice(&full);
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    hash.expand(secret, &info, length)
}

/// RFC 8446 §7.5: `TLS-Exporter(label, context_value, key_length)` from the connection's
/// `exporter_master_secret`. `hash` is the cipher suite's.
pub fn tls13_exporter(
    hash: SuiteHash,
    exporter_master_secret: &[u8],
    label: &str,
    context: &[u8],
    length: usize,
) -> Result<Vec<u8>, String> {
    if exporter_master_secret.len() != hash.len() {
        return Err("the exporter master secret is not the size of the suite's hash".into());
    }
    let derived = hkdf_expand_label(hash, exporter_master_secret, label, &hash.digest(b""), hash.len())?;
    hkdf_expand_label(hash, &derived, "exporter", &hash.digest(context), length)
}

/// The report data of the `channel/v1` rule: `SHA-512(domain ‖ 0x00 ‖ exporter ‖ nonce)`.
/// The enclave computes it from its end of the connection before asking for a quote; the
/// caller computes it from its own end. A relay that terminates TLS sees another exporter.
pub fn channel_v1_report_data(tls_exporter: &[u8; 32], nonce: &[u8; 32]) -> [u8; 64] {
    let mut hasher = Sha512::new();
    hasher.update(CHANNEL_V1_DOMAIN.as_bytes());
    hasher.update([0u8]);
    hasher.update(tls_exporter);
    hasher.update(nonce);
    hasher.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 8448 §3 ("Simple 1-RTT Handshake"): the client application traffic secret and the
    /// write key derived from it with `HKDF-Expand-Label(secret, "key", "", 16)`.
    #[test]
    fn hkdf_expand_label_matches_rfc_8448() {
        let secret = hex::decode("9e40646ce79a7f9dc05af8889bce6552875afa0b06df0087f792ebb7c17504a5").unwrap();
        let key = hkdf_expand_label(SuiteHash::Sha256, &secret, "key", b"", 16).unwrap();
        assert_eq!(hex::encode(key), "17422dda596ed5d9acd890e3c63f5051");
    }

    #[test]
    fn a_secret_of_the_wrong_size_is_refused() {
        assert!(tls13_exporter(SuiteHash::Sha384, &[0u8; 32], CHANNEL_BINDING_LABEL, b"", 32).is_err());
    }
}
