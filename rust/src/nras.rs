//! NVIDIA Remote Attestation Service (SPEC §4). The response shape is checked strictly, then
//! every token against NVIDIA's published JWKS (fetched from NVIDIA's own URL over TLS): ES384,
//! issuer `https://nras.attestation.nvidia.com`, a present unexpired `exp`, key chosen by `kid`.
//! The overall result must be true and its `eat_nonce` ours. A key set that cannot be fetched
//! or parsed is `verifier_unavailable`.

use crate::error::Error;
use crate::verifiers::{GpuVerdict, NRAS_ISSUER, NRAS_JWKS_URL, NRAS_URL};
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use serde_json::Value;
use std::collections::HashSet;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;

pub struct NrasVerifier {
    url: String,
    jwks_url: String,
    http: reqwest::Client,
    jwks: Mutex<Option<(Instant, JwkSet)>>,
}

impl Default for NrasVerifier {
    fn default() -> Self {
        Self::new()
    }
}

const JWKS_TTL: Duration = Duration::from_secs(3600);

impl NrasVerifier {
    pub fn new() -> Self {
        Self::with_urls(NRAS_URL, NRAS_JWKS_URL)
    }

    pub fn with_urls(url: impl Into<String>, jwks_url: impl Into<String>) -> Self {
        let http = reqwest::Client::builder().timeout(Duration::from_secs(60)).build().expect("reqwest client builds");
        Self { url: url.into(), jwks_url: jwks_url.into(), http, jwks: Mutex::new(None) }
    }

    async fn fetch_jwks(&self) -> Result<JwkSet, Error> {
        let unavailable = |m: String| Error::VerifierUnavailable(format!("NVIDIA JWKS unavailable: {m}"));
        let resp =
            self.http.get(&self.jwks_url).header("accept", "application/json").send().await.map_err(|e| unavailable(e.to_string()))?;
        let status = resp.status().as_u16();
        let text = resp.text().await.map_err(|e| unavailable(e.to_string()))?;
        if status != 200 {
            return Err(unavailable(format!("HTTP {status}")));
        }
        serde_json::from_str(&text).map_err(|e| unavailable(format!("not a JWKS: {e}")))
    }

    /// NVIDIA's key set: cached for an hour, refetched once when a token names a kid the cached
    /// set does not hold exactly once.
    async fn keys_for(&self, kids: &[String]) -> Result<JwkSet, Error> {
        let mut guard = self.jwks.lock().await;
        let stale = guard.as_ref().is_none_or(|(at, _)| at.elapsed() > JWKS_TTL);
        if stale {
            *guard = Some((Instant::now(), self.fetch_jwks().await?));
        }
        let set = &guard.as_ref().expect("filled above").1;
        let all_known = kids.iter().all(|k| set.keys.iter().filter(|j| j.common.key_id.as_deref() == Some(k)).count() == 1);
        if !all_known && !stale {
            *guard = Some((Instant::now(), self.fetch_jwks().await?));
        }
        Ok(guard.as_ref().expect("filled above").1.clone())
    }

    pub async fn verify(&self, payload: &str, nonce: &str) -> Result<GpuVerdict, Error> {
        let fail = |d: &str| Ok(GpuVerdict { pass: false, detail: d.to_string() });
        let evidence: Value = match serde_json::from_str(payload) {
            Ok(v) => v,
            Err(_) => return fail("GPU evidence is not JSON"),
        };
        let evidence_nonce = evidence.get("nonce").and_then(Value::as_str).unwrap_or("").to_ascii_lowercase();
        if evidence_nonce != nonce {
            return fail("GPU evidence nonce is not ours");
        }
        let resp = self
            .http
            .post(&self.url)
            .header("content-type", "application/json")
            .header("accept", "application/json")
            .body(payload.to_string())
            .send()
            .await
            .map_err(|e| Error::VerifierUnavailable(format!("NRAS unreachable: {e}")))?;
        let status = resp.status().as_u16();
        let body = resp.text().await.map_err(|e| Error::VerifierUnavailable(format!("NRAS reply broke: {e}")))?;
        if status >= 500 || status == 429 {
            return Err(Error::VerifierUnavailable(format!("NRAS HTTP {status}")));
        }
        if status != 200 {
            return fail(&format!("NRAS rejected the evidence (HTTP {status})"));
        }
        let tokens = match parse_response(&body) {
            Ok(t) => t,
            Err(why) => return fail(&why),
        };
        let mut kids = Vec::new();
        for token in &tokens {
            match token_kid(token) {
                Ok(kid) => kids.push(kid),
                Err(why) => return fail(&why),
            }
        }
        let keys = self.keys_for(&kids).await?;
        check_tokens(&tokens, &keys, nonce)
    }
}

/// The tokens of an NRAS response, overall first. The response must be exactly
/// `[["JWT", overall], {"GPU-0": token, ...}]` with at least one detached token, every one a string.
pub fn parse_response(body: &str) -> Result<Vec<String>, String> {
    let bad = || "NRAS response was not understood".to_string();
    let parsed: Value = serde_json::from_str(body).map_err(|_| bad())?;
    let [head, detached] = parsed.as_array().map(Vec::as_slice).ok_or_else(bad)? else { return Err(bad()) };
    let [tag, overall] = head.as_array().map(Vec::as_slice).ok_or_else(bad)? else { return Err(bad()) };
    let (Some("JWT"), Some(overall)) = (tag.as_str(), overall.as_str()) else { return Err(bad()) };
    let detached = detached.as_object().filter(|m| !m.is_empty()).ok_or_else(bad)?;
    let mut tokens = vec![overall.to_string()];
    for (name, token) in detached {
        let token = token.as_str().ok_or_else(|| format!("NRAS detached entry {name} is not a token"))?;
        tokens.push(token.to_string());
    }
    Ok(tokens)
}

/// The `kid` of an ES384 token, or why it cannot be checked.
fn token_kid(token: &str) -> Result<String, String> {
    let header = decode_header(token).map_err(|e| format!("an NRAS token is malformed: {e}"))?;
    if header.alg != Algorithm::ES384 {
        return Err("an NRAS token is not ES384".into());
    }
    header.kid.ok_or_else(|| "an NRAS token names no key (kid)".into())
}

/// Check every token (overall first) against a key set: ES384, NVIDIA's issuer, a present and
/// unexpired `exp`, the key chosen by `kid` (none or several matching keys fail). The overall
/// token must say `x-nvidia-overall-att-result: true` and carry `eat_nonce` equal to `nonce`.
/// A key that cannot be parsed is `verifier_unavailable`.
pub fn check_tokens(tokens: &[String], keys: &JwkSet, nonce: &str) -> Result<GpuVerdict, Error> {
    let fail = |d: String| Ok(GpuVerdict { pass: false, detail: d });
    if tokens.is_empty() {
        return fail("NRAS returned no tokens".into());
    }
    let mut validation = Validation::new(Algorithm::ES384);
    validation.set_issuer(&[NRAS_ISSUER]);
    validation.validate_aud = false;
    validation.validate_exp = true;
    validation.required_spec_claims = HashSet::from(["iss".to_string(), "exp".to_string()]);
    let mut overall_claims: Option<Value> = None;
    for token in tokens {
        let kid = match token_kid(token) {
            Ok(k) => k,
            Err(why) => return fail(why),
        };
        let matching: Vec<_> = keys.keys.iter().filter(|j| j.common.key_id.as_deref() == Some(kid.as_str())).collect();
        let jwk = match matching.as_slice() {
            [one] => *one,
            [] => return fail("an NRAS token is signed by a key NVIDIA does not publish".into()),
            _ => return fail("an NRAS token's kid matches several of NVIDIA's keys".into()),
        };
        let key =
            DecodingKey::from_jwk(jwk).map_err(|e| Error::VerifierUnavailable(format!("NVIDIA JWKS key {kid} cannot be parsed: {e}")))?;
        match decode::<Value>(token, &key, &validation) {
            Ok(data) => {
                if overall_claims.is_none() {
                    overall_claims = Some(data.claims);
                }
            }
            Err(e) => return fail(format!("an NRAS token did not verify against NVIDIA's keys: {e}")),
        }
    }
    let claims = overall_claims.unwrap_or(Value::Null);
    if claims.get("x-nvidia-overall-att-result") != Some(&Value::Bool(true)) {
        return fail("NRAS overall result is not true".into());
    }
    match claims.get("eat_nonce").and_then(Value::as_str) {
        Some(n) if n.to_ascii_lowercase() == nonce => {}
        Some(_) => return fail("NRAS token nonce is not ours".into()),
        None => return fail("NRAS overall token carries no nonce (eat_nonce)".into()),
    }
    Ok(GpuVerdict { pass: true, detail: format!("NRAS overall result true; {} token(s) signed by NVIDIA, nonce bound", tokens.len()) })
}
