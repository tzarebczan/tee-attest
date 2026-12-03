//! A provider adapter says where evidence comes from and how its wire works. The checks,
//! pinning, caching, sealing and signature logic are shared. Add a provider by implementing
//! [`Provider`] (see `near.rs`, `venice.rs`).

mod near;
mod venice;

pub use near::{NEAR_BASE_URL, Near, near};
pub use venice::{VENICE_BASE_URL, Venice, venice};

use crate::e2ee::Codec;
use crate::enclave::{RawReport, Role};
use crate::error::Error;
use crate::http::{Http, HttpRequest};
use async_trait::async_trait;
use serde_json::Value;

/// One attestation's evidence.
#[derive(Debug, Clone)]
pub struct Evidence {
    /// The provider's own attested gateway, when it fronts models with one.
    pub gateway: Option<RawReport>,
    pub models: Vec<RawReport>,
}

/// How a prompt is protected on the way.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Wire {
    /// Sealed to the model enclave's attested key; nothing in between can read it.
    E2ee,
    /// Sent over TLS pinned to the key the provider's gateway enclave attested.
    TlsPinnedGateway,
}

impl Wire {
    pub fn as_str(self) -> &'static str {
        match self {
            Wire::E2ee => "e2ee",
            Wire::TlsPinnedGateway => "tls-pinned-gateway",
        }
    }
}

/// The text an enclave must have signed for one exchange.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SignedText {
    /// Binds our bytes exactly.
    pub exact: Option<String>,
    /// Used where the layout is undocumented: the text must end with this.
    pub suffix: Option<String>,
}

pub type Headers = Vec<(String, String)>;

#[async_trait]
pub trait Provider: Send + Sync {
    /// Stable id used in pins, receipts and errors: "near", "venice".
    fn id(&self) -> &str;
    /// OpenAI-compatible base URL, without a trailing slash.
    fn base_url(&self) -> &str;
    /// Headers every call needs (authorization).
    fn headers(&self) -> Headers;
    fn wires(&self) -> &[Wire];
    /// Host whose TLS key a gateway quote binds (tls-pinned-gateway).
    fn gateway_tls_host(&self) -> Option<&str> {
        None
    }
    /// The E2EE codec, when the provider offers the e2ee wire.
    fn codec(&self) -> Option<Codec> {
        None
    }
    /// Request headers that tell the enclave which keys to use (e2ee wire).
    fn e2ee_headers(&self, _client_public_key: &str, _model_public_key: &str) -> Headers {
        vec![]
    }
    async fn fetch_evidence(&self, model: &str, nonce: &str, http: &dyn Http) -> Result<Evidence, Error>;
    /// Where the enclave's signature for a finished response is.
    fn signature_url(&self, model: &str, response_id: &str) -> String;
    fn signed_text(&self, model: &str, role: Role, request_hash: &str, response_hash: &str) -> SignedText;
    /// True when the provider forwards request and response bytes unchanged (exact binding possible).
    fn bytes_preserved(&self) -> bool;
    /// Extra headers for an inference call on a given wire.
    fn request_headers(&self, _wire: Wire) -> Headers {
        vec![]
    }
}

pub fn bearer(api_key: Option<&str>) -> Headers {
    match api_key {
        Some(k) if !k.is_empty() => vec![("authorization".into(), format!("Bearer {k}"))],
        _ => vec![],
    }
}

const RETRYABLE: [u16; 7] = [408, 425, 429, 500, 502, 503, 504];

/// GET JSON evidence; maps failures to `evidence_unavailable` / `evidence_malformed`.
pub async fn get_json(provider: &str, url: &str, headers: Headers, http: &dyn Http) -> Result<Value, Error> {
    let mut headers = headers;
    headers.push(("accept".into(), "application/json".into()));
    let response = http
        .send(HttpRequest::get(url, headers))
        .await
        .map_err(|e| Error::EvidenceUnavailable { message: format!("{provider}: network error: {e}"), retryable: true })?;
    let text = response.text();
    if !response.is_success() {
        let head: String = text.chars().take(200).collect();
        return Err(Error::EvidenceUnavailable {
            message: format!("{provider}: HTTP {}: {head}", response.status),
            retryable: RETRYABLE.contains(&response.status),
        });
    }
    serde_json::from_str(&text).map_err(|_| Error::EvidenceMalformed(format!("{provider}: evidence is not JSON")))
}

/// Read one enclave report out of a provider's JSON.
pub fn as_report(provider: &str, value: &Value) -> Result<RawReport, Error> {
    let ok = value.get("intel_quote").is_some_and(Value::is_string) && value.get("signing_address").is_some_and(Value::is_string);
    if !ok {
        return Err(Error::EvidenceMalformed(format!("{provider}: no enclave evidence in the response")));
    }
    serde_json::from_value(value.clone()).map_err(|e| Error::EvidenceMalformed(format!("{provider}: enclave evidence malformed: {e}")))
}

/// `application/x-www-form-urlencoded` query from pairs.
pub(crate) fn query(pairs: &[(&str, &str)]) -> String {
    url::form_urlencoded::Serializer::new(String::new()).extend_pairs(pairs).finish()
}
