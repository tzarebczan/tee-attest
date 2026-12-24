//! How bytes travel in a request (UNIVERSAL §3.1).
//!
//! A binary value is hex (an optional `0x`, either case) unless it starts with `base64:`
//! (standard alphabet, canonical padding). Hex is the default because hex digits are also
//! valid base64: a value is never guessed. Certificates may also be PEM text.

use crate::error::VerifyError;
use base64::Engine;
use sha2::{Digest, Sha256};

pub fn hex_lower(bytes: &[u8]) -> String {
    hex::encode(bytes)
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Decode one binary field. `max` bounds the decoded length.
pub fn binary(field: &str, value: &str, max: usize) -> Result<Vec<u8>, VerifyError> {
    let bytes = if let Some(b64) = value.strip_prefix("base64:") {
        base64::engine::general_purpose::STANDARD
            .decode(b64)
            .map_err(|_| VerifyError::malformed(format!("{field} is not canonical base64")))?
    } else {
        let h = value.strip_prefix("0x").or_else(|| value.strip_prefix("0X")).unwrap_or(value);
        hex::decode(h).map_err(|_| VerifyError::malformed(format!("{field} is not hex (prefix base64 with \"base64:\")")))?
    };
    if bytes.is_empty() {
        return Err(VerifyError::malformed(format!("{field} is empty")));
    }
    if bytes.len() > max {
        return Err(VerifyError::malformed(format!("{field} is longer than {max} bytes")));
    }
    Ok(bytes)
}

/// A hex field of an exact byte length, lowercased without `0x`.
pub fn hex_exact(field: &str, value: &str, len: usize) -> Result<Vec<u8>, VerifyError> {
    let h = value.strip_prefix("0x").or_else(|| value.strip_prefix("0X")).unwrap_or(value);
    let bytes = hex::decode(h).map_err(|_| VerifyError::unsupported(format!("{field} is not hex")))?;
    if bytes.len() != len {
        return Err(VerifyError::unsupported(format!("{field} must be {len} bytes, got {}", bytes.len())));
    }
    Ok(bytes)
}

/// A hex field of a bounded byte length.
pub fn hex_bounded(field: &str, value: &str, min: usize, max: usize) -> Result<Vec<u8>, VerifyError> {
    let h = value.strip_prefix("0x").or_else(|| value.strip_prefix("0X")).unwrap_or(value);
    let bytes = hex::decode(h).map_err(|_| VerifyError::unsupported(format!("{field} is not hex")))?;
    if bytes.len() < min || bytes.len() > max {
        return Err(VerifyError::unsupported(format!("{field} must be {min} to {max} bytes, got {}", bytes.len())));
    }
    Ok(bytes)
}

const MAX_CERT: usize = 16 * 1024;
const MAX_CERTS: usize = 16;

/// One or more certificates: PEM text (any number of blocks) or one DER value as a binary field.
pub fn certificates(field: &str, value: &str) -> Result<Vec<Vec<u8>>, VerifyError> {
    if value.contains("-----BEGIN") {
        return pem_certificates(field, value);
    }
    Ok(vec![binary(field, value, MAX_CERT)?])
}

/// Every `CERTIFICATE` block of a PEM text, as DER.
pub fn pem_certificates(field: &str, text: &str) -> Result<Vec<Vec<u8>>, VerifyError> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find(BEGIN) {
        let after = &rest[start + BEGIN.len()..];
        let end = after.find(END).ok_or_else(|| VerifyError::malformed(format!("{field}: a PEM block does not end")))?;
        let body: String = after[..end].chars().filter(|c| !c.is_ascii_whitespace()).collect();
        let der = base64::engine::general_purpose::STANDARD
            .decode(body)
            .map_err(|_| VerifyError::malformed(format!("{field}: a PEM block is not base64")))?;
        if der.is_empty() || der.len() > MAX_CERT {
            return Err(VerifyError::malformed(format!("{field}: a certificate is empty or too large")));
        }
        out.push(der);
        if out.len() > MAX_CERTS {
            return Err(VerifyError::malformed(format!("{field}: more than {MAX_CERTS} certificates")));
        }
        rest = &after[end + END.len()..];
    }
    if out.is_empty() {
        return Err(VerifyError::malformed(format!("{field}: no certificate in the PEM text")));
    }
    Ok(out)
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
