//! NEAR AI Cloud: an attested gateway (its quote binds its TLS key) in front of attested model
//! enclaves (Intel TDX + NVIDIA GPU, dstack). Model enclaves accept secp256k1 E2EE (nearai-v3)
//! and sign `"{model}:{sha256(request)}:{sha256(response)}"`; the gateway signs the two hashes.

use super::{Evidence, Headers, Provider, SignedText, Wire, as_report, bearer, get_json, path_segment, query};
use crate::e2ee::Codec;
use crate::enclave::Role;
use crate::error::Error;
use crate::http::Http;
use async_trait::async_trait;
use serde_json::Value;

pub const NEAR_BASE_URL: &str = "https://cloud-api.near.ai/v1";

pub struct Near {
    base: String,
    api_key: Option<String>,
    tls_host: Option<String>,
}

/// NEAR AI Cloud. `base_url` defaults to [`NEAR_BASE_URL`].
pub fn near(api_key: Option<String>, base_url: Option<String>) -> Near {
    let base = base_url.unwrap_or_else(|| NEAR_BASE_URL.into()).trim_end_matches('/').to_string();
    let host = url::Url::parse(&base).ok().and_then(|u| u.host_str().map(str::to_string));
    let tls_host = host.filter(|h| h == "cloud-api.near.ai");
    Near { base, api_key, tls_host }
}

impl Near {
    async fn report(&self, model: &str, nonce: &str, tls: bool, http: &dyn Http) -> Result<Value, Error> {
        let q = query(&[
            ("model", model),
            ("nonce", nonce),
            ("signing_algo", "ecdsa"),
            ("include_tls_fingerprint", if tls { "true" } else { "false" }),
        ]);
        let mut headers = bearer(self.api_key.as_deref());
        headers.push(("x-no-aliasing".into(), "true".into()));
        get_json("near", &format!("{}/attestation/report?{q}", self.base), headers, http).await
    }
}

const WIRES: [Wire; 2] = [Wire::E2ee, Wire::TlsPinnedGateway];

#[async_trait]
impl Provider for Near {
    fn id(&self) -> &str {
        "near"
    }
    fn base_url(&self) -> &str {
        &self.base
    }
    fn headers(&self) -> Headers {
        bearer(self.api_key.as_deref())
    }
    fn wires(&self) -> &[Wire] {
        &WIRES
    }
    fn gateway_tls_host(&self) -> Option<&str> {
        self.tls_host.as_deref()
    }
    fn codec(&self) -> Option<Codec> {
        Some(Codec::NearaiV3)
    }
    fn e2ee_headers(&self, client: &str, model: &str) -> Headers {
        let model = model.strip_prefix("04").filter(|_| model.len() == 130).unwrap_or(model);
        vec![
            ("x-signing-algo".into(), "ecdsa".into()),
            ("x-client-pub-key".into(), client.into()),
            ("x-model-pub-key".into(), model.into()),
            ("x-encryption-version".into(), "3".into()),
            ("x-encrypt-all-fields".into(), "true".into()),
        ]
    }
    async fn fetch_evidence(&self, model: &str, nonce: &str, http: &dyn Http) -> Result<Evidence, Error> {
        // The gateway is asked for its TLS binding; model enclaves, which sit behind it, for the plain signer binding.
        let (bound, plain) = futures::try_join!(self.report(model, nonce, true, http), self.report(model, nonce, false, http))?;
        // NEAR always fronts its models with an attested gateway: a model-only response is refused.
        let gateway = match bound.get("gateway_attestation") {
            Some(g) if g.is_object() => as_report("near", g)?,
            _ => return Err(Error::EvidenceMalformed("near: the response has no gateway_attestation".into())),
        };
        let models = match plain.get("model_attestations").and_then(Value::as_array) {
            Some(list) if !list.is_empty() => list.iter().map(crate::enclave::RawReport::from_value).collect(),
            _ => return Err(Error::EvidenceMalformed("near: model_attestations is not a non-empty list".into())),
        };
        Ok(Evidence { gateway: Some(gateway), models })
    }
    fn signature_url(&self, model: &str, response_id: &str) -> String {
        format!("{}/signature/{}?{}", self.base, path_segment(response_id), query(&[("model", model), ("signing_algo", "ecdsa")]))
    }
    fn signed_text(&self, model: &str, role: Role, request_hash: &str, response_hash: &str) -> SignedText {
        let exact = match role {
            Role::Gateway => format!("{request_hash}:{response_hash}"),
            Role::Model => format!("{model}:{request_hash}:{response_hash}"),
        };
        SignedText { exact: Some(exact), suffix: None }
    }
    fn bytes_preserved(&self) -> bool {
        true
    }
    fn request_headers(&self, _wire: Wire) -> Headers {
        vec![("x-no-aliasing".into(), "true".into())]
    }
}
