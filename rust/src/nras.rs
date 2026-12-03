//! NVIDIA Remote Attestation Service (SPEC §4). The returned tokens are checked here against
//! NVIDIA's published JWKS (ES384, issuer `https://nras.attestation.nvidia.com`), the overall
//! result must be true, and the token's nonce (when present) must be ours.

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

    /// The key for `kid`, refetching the JWKS once when the kid is unknown or the cache is old.
    async fn key_for(&self, kid: Option<&str>) -> Result<Option<DecodingKey>, Error> {
        let mut guard = self.jwks.lock().await;
        for attempt in 0..2 {
            let stale = guard.as_ref().is_none_or(|(at, _)| at.elapsed() > JWKS_TTL);
            if stale || attempt == 1 {
                *guard = Some((Instant::now(), self.fetch_jwks().await?));
            }
            let set = &guard.as_ref().expect("filled above").1;
            let jwk = match kid {
                Some(k) => set.find(k),
                None if set.keys.len() == 1 => set.keys.first(),
                None => None,
            };
            if let Some(jwk) = jwk {
                return Ok(DecodingKey::from_jwk(jwk).ok());
            }
            if stale {
                break;
            }
        }
        Ok(None)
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
        // [["JWT", overall], { "GPU-0": token, ... }]
        let parsed: Value = match serde_json::from_str(&body) {
            Ok(v) => v,
            Err(_) => return fail("NRAS response was not understood"),
        };
        let Some(overall) = parsed.get(0).and_then(|p| p.get(1)).and_then(Value::as_str) else {
            return fail("NRAS response was not understood");
        };
        let mut tokens = vec![overall.to_string()];
        if let Some(map) = parsed.get(1).and_then(Value::as_object) {
            tokens.extend(map.values().filter_map(Value::as_str).map(str::to_string));
        }

        let mut validation = Validation::new(Algorithm::ES384);
        validation.set_issuer(&[NRAS_ISSUER]);
        validation.validate_aud = false;
        validation.required_spec_claims = HashSet::from(["iss".to_string()]);
        let mut overall_claims: Option<Value> = None;
        for token in &tokens {
            let header = match decode_header(token) {
                Ok(h) => h,
                Err(e) => return fail(&format!("an NRAS token is malformed: {e}")),
            };
            if header.alg != Algorithm::ES384 {
                return fail("an NRAS token is not ES384");
            }
            let Some(key) = self.key_for(header.kid.as_deref()).await? else {
                return fail("an NRAS token is signed by a key NVIDIA does not publish");
            };
            match decode::<Value>(token, &key, &validation) {
                Ok(data) => {
                    if overall_claims.is_none() {
                        overall_claims = Some(data.claims);
                    }
                }
                Err(e) => return fail(&format!("an NRAS token's signature did not verify against NVIDIA's keys: {e}")),
            }
        }
        let claims = overall_claims.unwrap_or(Value::Null);
        if claims.get("x-nvidia-overall-att-result") != Some(&Value::Bool(true)) {
            return fail("NRAS overall result is not true");
        }
        let token_nonce = claims.get("eat_nonce").and_then(Value::as_str).map(str::to_ascii_lowercase);
        if let Some(n) = &token_nonce {
            if n != nonce {
                return fail("NRAS token nonce is not ours");
            }
        }
        Ok(GpuVerdict {
            pass: true,
            detail: format!(
                "NRAS overall result true; {} token(s) signed by NVIDIA{}",
                tokens.len(),
                if token_nonce.is_some() { ", nonce bound" } else { "" }
            ),
        })
    }
}
