//! Signature recovery and the secp256k1 end-to-end encryption used by dstack
//! inference enclaves (SPEC §8.1, §9).
//!
//!   ECDH(secp256k1) -> HKDF-SHA256(info "ecdsa_encryption") -> AES-256-GCM
//!   wire, lowercase hex: ephemeral public key (65) | nonce (12) | ciphertext+tag

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use k256::ecdsa::{RecoveryId, Signature, SigningKey, VerifyingKey};
use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::{PublicKey, SecretKey};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use sha3::Keccak256;

/// Lowercase hex of sha256(bytes).
pub fn sha256_hex(bytes: impl AsRef<[u8]>) -> String {
    hex::encode(Sha256::digest(bytes.as_ref()))
}

/// Strip an optional `0x` and lowercase.
pub fn strip0x(value: &str) -> String {
    let v = value.strip_prefix("0x").or_else(|| value.strip_prefix("0X")).unwrap_or(value);
    v.to_ascii_lowercase()
}

/// Decode hex, with or without `0x`.
pub fn from_hex(value: &str) -> Result<Vec<u8>, String> {
    hex::decode(strip0x(value)).map_err(|_| "not hex".to_string())
}

/// 32 random bytes as lowercase hex: the nonce every attestation commits to.
pub fn fresh_nonce() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// Ethereum address (`0x` + 40 lowercase hex) of an uncompressed secp256k1 key (65 bytes, 04‖x‖y).
pub fn eth_address(public_key: &[u8]) -> Result<String, String> {
    if public_key.len() != 65 || public_key[0] != 4 {
        return Err("not an uncompressed secp256k1 key".into());
    }
    let hash = Keccak256::digest(&public_key[1..]);
    Ok(format!("0x{}", hex::encode(&hash[12..])))
}

/// Normalise a provider's public key field to `04‖x‖y` hex, or None.
pub fn normalise_public_key(value: Option<&str>) -> Option<String> {
    let clean = strip0x(value?);
    if clean.len() == 128 && clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(format!("04{clean}"))
    } else if clean.len() == 130 && clean.starts_with("04") && clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(clean)
    } else {
        None
    }
}

fn eip191_digest(text: &str) -> [u8; 32] {
    let mut hasher = Keccak256::new();
    hasher.update(format!("\x19Ethereum Signed Message:\n{}", text.len()).as_bytes());
    hasher.update(text.as_bytes());
    hasher.finalize().into()
}

/// Recover the signer address of an EIP-191 personal message. `signature` is r‖s‖v hex
/// (65 bytes). `v` must be 0, 1, 27 or 28 (SPEC §9); any other value is malformed. A high-`s`
/// signature is accepted: it is normalised to low `s` with the recovery parity flipped.
pub fn recover_eip191_signer(text: &str, signature: &str) -> Result<String, String> {
    let raw = from_hex(signature)?;
    if raw.len() != 65 {
        return Err("signature is not 65 bytes".into());
    }
    let parity = match raw[64] {
        0 | 27 => 0u8,
        1 | 28 => 1u8,
        v => return Err(format!("bad recovery id {v}")),
    };
    let sig = Signature::from_slice(&raw[..64]).map_err(|e| e.to_string())?;
    let (sig, parity) = match sig.normalize_s() {
        Some(low) => (low, parity ^ 1),
        None => (sig, parity),
    };
    let recid = RecoveryId::from_byte(parity).ok_or("bad recovery id")?;
    let key = VerifyingKey::recover_from_prehash(&eip191_digest(text), &sig, recid).map_err(|e| e.to_string())?;
    eth_address(key.to_encoded_point(false).as_bytes())
}

/// For tests and fixtures: sign as an enclave would (r‖s‖v hex, v = 27/28).
pub fn sign_eip191(text: &str, secret_key: &[u8]) -> Result<String, String> {
    let key = SigningKey::from_slice(secret_key).map_err(|e| e.to_string())?;
    let (sig, recid) = key.sign_prehash_recoverable(&eip191_digest(text)).map_err(|e| e.to_string())?;
    let mut out = sig.to_bytes().to_vec();
    out.push(recid.to_byte() + 27);
    Ok(hex::encode(out))
}

fn derive_key(secret: &SecretKey, peer: &PublicKey) -> [u8; 32] {
    let shared = k256::ecdh::diffie_hellman(secret.to_nonzero_scalar(), peer.as_affine());
    let hk = Hkdf::<Sha256>::new(None, shared.raw_secret_bytes());
    let mut key = [0u8; 32];
    hk.expand(b"ecdsa_encryption", &mut key).expect("32 bytes is a valid HKDF length");
    key
}

/// One request's key pair: replies are sealed to its public half.
#[derive(Clone)]
pub struct E2eeSession {
    secret: SecretKey,
    /// Uncompressed public key, `04‖x‖y` hex.
    pub public_key_hex: String,
}

impl std::fmt::Debug for E2eeSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("E2eeSession").field("public_key_hex", &self.public_key_hex).finish_non_exhaustive()
    }
}

impl E2eeSession {
    /// A fresh random key pair.
    pub fn new() -> Self {
        Self::from_secret(SecretKey::random(&mut OsRng))
    }

    /// A session around a known secret (32 bytes). For tests and vectors.
    pub fn from_secret_bytes(secret: &[u8]) -> Result<Self, String> {
        Ok(Self::from_secret(SecretKey::from_slice(secret).map_err(|e| e.to_string())?))
    }

    fn from_secret(secret: SecretKey) -> Self {
        let public_key_hex = hex::encode(secret.public_key().to_encoded_point(false).as_bytes());
        Self { secret, public_key_hex }
    }

    /// Open a message sealed to this session's key.
    pub fn decrypt(&self, payload_hex: &str, aad: Option<&[u8]>) -> Result<String, String> {
        e2ee_decrypt(payload_hex, &self.secret.to_bytes(), aad)
    }
}

impl Default for E2eeSession {
    fn default() -> Self {
        Self::new()
    }
}

/// Seal one message to an enclave key (128 or 130 hex). A fresh ephemeral key per message.
pub fn e2ee_encrypt(plaintext: &str, recipient_public_key_hex: &str, aad: Option<&[u8]>) -> Result<String, String> {
    let recipient = normalise_public_key(Some(recipient_public_key_hex)).ok_or("not a secp256k1 public key")?;
    let recipient = PublicKey::from_sec1_bytes(&hex::decode(recipient).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    let ephemeral = SecretKey::random(&mut OsRng);
    let ephemeral_public = ephemeral.public_key().to_encoded_point(false);
    let key = derive_key(&ephemeral, &recipient);
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|e| e.to_string())?;
    let body = cipher
        .encrypt(Nonce::from_slice(&nonce), Payload { msg: plaintext.as_bytes(), aad: aad.unwrap_or(&[]) })
        .map_err(|_| "encryption failed".to_string())?;
    let mut out = Vec::with_capacity(65 + 12 + body.len());
    out.extend_from_slice(ephemeral_public.as_bytes());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&body);
    Ok(hex::encode(out))
}

/// 65 + 12 + 16 bytes, as hex: the shortest sealed message.
pub const E2EE_MIN_HEX: usize = 186;

/// Whether a string has the shape of a sealed message (lowercase hex, ≥ 186 chars, starts `04`).
pub fn looks_encrypted(value: &str) -> bool {
    value.len() >= E2EE_MIN_HEX
        && value.len().is_multiple_of(2)
        && value.starts_with("04")
        && value.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Open a message sealed to `secret_key` (32 bytes). Fails if it was tampered with or the AAD differs.
pub fn e2ee_decrypt(payload_hex: &str, secret_key: &[u8], aad: Option<&[u8]>) -> Result<String, String> {
    let payload = hex::decode(payload_hex).map_err(|_| "not a sealed message")?;
    if payload.len() < 65 + 12 + 16 || payload[0] != 4 {
        return Err("not a sealed message".into());
    }
    let secret = SecretKey::from_slice(secret_key).map_err(|e| e.to_string())?;
    let ephemeral = PublicKey::from_sec1_bytes(&payload[..65]).map_err(|e| e.to_string())?;
    let key = derive_key(&secret, &ephemeral);
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|e| e.to_string())?;
    let plain = cipher
        .decrypt(Nonce::from_slice(&payload[65..77]), Payload { msg: &payload[77..], aad: aad.unwrap_or(&[]) })
        .map_err(|_| "decryption failed".to_string())?;
    String::from_utf8(plain).map_err(|_| "plaintext is not UTF-8".to_string())
}
