//! A narrow, injectable HTTP transport. Providers fetch evidence and signatures through it and
//! the attested client sends chat requests through it, so tests can serve a fake enclave
//! without a socket. `ReqwestHttp` is the real one.
//!
//! Neither type's `Debug` output shows header values or bodies: requests carry bearer tokens,
//! and on the TLS-pinned wire the body is the readable prompt.

use async_trait::async_trait;
use std::time::Duration;

#[derive(Clone)]
pub struct HttpRequest {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
}

impl HttpRequest {
    pub fn get(url: impl Into<String>, headers: Vec<(String, String)>) -> Self {
        Self { method: "GET".into(), url: url.into(), headers, body: None }
    }

    pub fn post(url: impl Into<String>, headers: Vec<(String, String)>, body: Vec<u8>) -> Self {
        Self { method: "POST".into(), url: url.into(), headers, body: Some(body) }
    }

    /// Case-insensitive header lookup.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
}

impl std::fmt::Debug for HttpRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpRequest")
            .field("method", &self.method)
            .field("url", &self.url)
            .field("headers", &redacted(&self.headers))
            .field("body", &self.body.as_ref().map(|b| format!("<{} bytes>", b.len())))
            .finish()
    }
}

/// Header names with their values withheld.
fn redacted(headers: &[(String, String)]) -> Vec<String> {
    headers.iter().map(|(k, _)| format!("{k}: <redacted>")).collect()
}

#[derive(Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    /// The exact bytes received (no decompression).
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }

    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }

    /// The body as text with invalid UTF-8 replaced: for diagnostics only, never for a signed reply.
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

impl std::fmt::Debug for HttpResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpResponse")
            .field("status", &self.status)
            .field("headers", &redacted(&self.headers))
            .field("body", &format!("<{} bytes>", self.body.len()))
            .finish()
    }
}

/// The marker a pinned TLS verifier puts in its error when the server's key is not the attested one.
pub const TLS_PIN_MISMATCH: &str = "TLS_PIN_MISMATCH";

/// A transport-level failure (DNS, connect, TLS, reset): no HTTP status was had.
#[derive(Debug, Clone, thiserror::Error)]
#[error("{message}")]
pub struct HttpError {
    pub message: String,
    /// The TLS handshake failed because the server's key is not the pinned one.
    pub pin_mismatch: bool,
}

impl HttpError {
    /// A transport failure; a message carrying `TLS_PIN_MISMATCH` is marked as a pin mismatch.
    pub fn new(message: impl Into<String>) -> Self {
        let message = message.into();
        let pin_mismatch = message.contains(TLS_PIN_MISMATCH);
        Self { message, pin_mismatch }
    }
}

#[async_trait]
pub trait Http: Send + Sync {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, HttpError>;
}

/// The real transport. Bodies are read whole, byte for byte (reqwest decompresses nothing here).
/// Redirects are never followed: a 3xx comes back as it is.
#[derive(Clone)]
pub struct ReqwestHttp {
    client: reqwest::Client,
}

impl ReqwestHttp {
    pub fn new() -> Self {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(300))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("reqwest client builds");
        Self { client }
    }

    /// Wrap a client you built. Configure it not to follow redirects (`redirect::Policy::none()`):
    /// inference requests must never be carried anywhere but the checked URL.
    pub fn from_client(client: reqwest::Client) -> Self {
        Self { client }
    }
}

impl Default for ReqwestHttp {
    fn default() -> Self {
        Self::new()
    }
}

/// The full error chain: reqwest's top-level message hides the TLS reason.
fn chain(error: &dyn std::error::Error) -> String {
    let mut out = error.to_string();
    let mut source = error.source();
    while let Some(s) = source {
        out.push_str(": ");
        out.push_str(&s.to_string());
        source = s.source();
    }
    out
}

#[async_trait]
impl Http for ReqwestHttp {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, HttpError> {
        let method = reqwest::Method::from_bytes(request.method.as_bytes()).map_err(|e| HttpError::new(e.to_string()))?;
        let mut builder = self.client.request(method, &request.url);
        for (k, v) in &request.headers {
            builder = builder.header(k, v);
        }
        if let Some(body) = request.body {
            builder = builder.body(body);
        }
        let response = builder.send().await.map_err(|e| HttpError::new(chain(&e)))?;
        let status = response.status().as_u16();
        let headers =
            response.headers().iter().filter_map(|(k, v)| v.to_str().ok().map(|v| (k.as_str().to_string(), v.to_string()))).collect();
        let body = response.bytes().await.map_err(|e| HttpError::new(chain(&e)))?.to_vec();
        Ok(HttpResponse { status, headers, body })
    }
}
