//! Venice: a relay in front of dstack model enclaves (for its `e2ee-*` models). No gateway of
//! its own to attest; prompts are sealed to the model enclave key with `dstack-v1`.

use super::{Evidence, Headers, Provider, SignedText, Wire, as_report, bearer, get_json, query};
use crate::e2ee::Codec;
use crate::enclave::Role;
use crate::error::Error;
use crate::http::Http;
use async_trait::async_trait;

pub const VENICE_BASE_URL: &str = "https://api.venice.ai/api/v1";

pub struct Venice {
    base: String,
    api_key: Option<String>,
}

/// Venice. `base_url` defaults to [`VENICE_BASE_URL`].
pub fn venice(api_key: Option<String>, base_url: Option<String>) -> Venice {
    let base = base_url.unwrap_or_else(|| VENICE_BASE_URL.into()).trim_end_matches('/').to_string();
    Venice { base, api_key }
}

const WIRES: [Wire; 1] = [Wire::E2ee];

#[async_trait]
impl Provider for Venice {
    fn id(&self) -> &str {
        "venice"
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
    fn codec(&self) -> Option<Codec> {
        Some(Codec::DstackV1)
    }
    fn e2ee_headers(&self, client: &str, model: &str) -> Headers {
        vec![
            ("x-venice-tee-client-pub-key".into(), client.into()),
            ("x-venice-tee-model-pub-key".into(), model.into()),
            ("x-venice-tee-signing-algo".into(), "ecdsa".into()),
        ]
    }
    async fn fetch_evidence(&self, model: &str, nonce: &str, http: &dyn Http) -> Result<Evidence, Error> {
        let url = format!("{}/tee/attestation?{}", self.base, query(&[("model", model), ("nonce", nonce)]));
        let body = get_json("venice", &url, bearer(self.api_key.as_deref()), http).await?;
        Ok(Evidence { gateway: None, models: vec![as_report("venice", &body)?] })
    }
    fn signature_url(&self, model: &str, response_id: &str) -> String {
        format!("{}/tee/signature?{}", self.base, query(&[("model", model), ("request_id", response_id)]))
    }
    /// Undocumented layout: require that it ends with our two hashes.
    fn signed_text(&self, _model: &str, _role: Role, request_hash: &str, response_hash: &str) -> SignedText {
        SignedText { exact: None, suffix: Some(format!("{request_hash}:{response_hash}")) }
    }
    fn bytes_preserved(&self) -> bool {
        false
    }
}
