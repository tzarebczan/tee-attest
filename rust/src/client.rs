//! The attested client: OpenAI-compatible chat completions (SPEC §8–§10). Per call it
//!   1. attests (fresh nonce every call, or a result younger than a TTL),
//!   2. seals the request to the attested model enclave key (e2ee), or pins TLS to the key the
//!      provider's gateway enclave attested (tls-pinned-gateway),
//!   3. opens the reply, refusing anything in it that was not sealed to this request,
//!   4. fetches the enclave's signature for the exchange and judges who signed it and what:
//!      - exact   the signed hashes are of the very bytes we sent and received
//!      - signer  an attested enclave key signed the returned text, which does not cover our
//!        bytes; it does not tie this reply to the enclave
//!      - none    no signature, or not from an attested enclave
//!
//!      By mode, it holds the reply until that is known (`Await`), checks it after handing it
//!      over (`Background`), or skips it (`Off`).
//!
//! Nothing is sent before attestation succeeds, and only `POST {base path}/chat/completions` on
//! the provider's origin is carried; redirects are never followed.

use crate::attestor::{Attestation, Attestor, Binding, Receipt, now_iso};
use crate::crypto::{recover_eip191_signer, sha256_hex};
use crate::e2ee::Opener;
use crate::error::Error;
use crate::http::{Http, HttpError, HttpRequest, HttpResponse, ReqwestHttp};
use crate::providers::{Provider, Wire};
use crate::sse::{ReplyEvent, aggregate_sse, canonical, read_reply, top_id};
use serde::Serialize;
use serde_json::Value;
use std::collections::HashMap;
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::watch;

fn bad_option(name: &str, value: &str, allowed: &str) -> Error {
    Error::UnsupportedRequest(format!("{name} {value:?} is not one of {allowed}"))
}

/// How often to attest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttestMode {
    /// A fresh attestation before every request.
    PerCall,
    /// Reuse a passing attestation younger than this. `Ttl(Duration::ZERO)` never reuses a
    /// finished one (concurrent callers still share one in flight).
    Ttl(Duration),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureMode {
    /// No reply is handed over before its signature is checked.
    Await,
    /// Hand the reply over, check after.
    Background,
    Off,
}

impl FromStr for SignatureMode {
    type Err = Error;
    /// `await`, `background` or `off` exactly; anything else is `unsupported_request`.
    fn from_str(s: &str) -> Result<Self, Error> {
        match s {
            "await" => Ok(Self::Await),
            "background" => Ok(Self::Background),
            "off" => Ok(Self::Off),
            _ => Err(bad_option("signatures", s, "await, background, off")),
        }
    }
}

/// Background mode: what a failed check does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnUnverified {
    /// Latch the client shut (`transport_stopped`).
    Stop,
    Warn,
}

impl FromStr for OnUnverified {
    type Err = Error;
    /// `stop` or `warn` exactly; anything else is `unsupported_request`.
    fn from_str(s: &str) -> Result<Self, Error> {
        match s {
            "stop" => Ok(Self::Stop),
            "warn" => Ok(Self::Warn),
            _ => Err(bad_option("on_unverified", s, "stop, warn")),
        }
    }
}

/// The weakest reply binding accepted (SPEC §9). There is deliberately no "none".
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum RequiredBinding {
    /// The enclave signed the hashes of the very bytes sent and received. The default.
    #[default]
    Exact,
    /// An attested enclave key signed the returned text, which need not cover our bytes. It
    /// does not tie the reply to the enclave; unsuitable for executing tool calls.
    Signer,
}

impl RequiredBinding {
    pub fn binding(self) -> Binding {
        match self {
            Self::Exact => Binding::Exact,
            Self::Signer => Binding::Signer,
        }
    }
}

impl std::fmt::Display for RequiredBinding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.binding().as_str())
    }
}

impl FromStr for RequiredBinding {
    type Err = Error;
    /// `exact` or `signer` exactly; anything else (`none`, `Exact`) is `unsupported_request`.
    fn from_str(s: &str) -> Result<Self, Error> {
        match s {
            "exact" => Ok(Self::Exact),
            "signer" => Ok(Self::Signer),
            _ => Err(bad_option("require", s, "exact, signer")),
        }
    }
}

/// Build a transport whose TLS handshakes only complete with the given SPKI sha256. It must
/// refuse plain HTTP and redirects, as [`crate::tls::pinned_client`] does.
pub type PinnedFactory = Arc<dyn Fn(&str) -> Result<Arc<dyn Http>, Error> + Send + Sync>;

pub const DEFAULT_SIGNATURE_WAITS_MS: [u64; 7] = [500, 1000, 2000, 3000, 5000, 8000, 13000];

#[derive(Clone)]
pub struct ClientOptions {
    /// Default: e2ee when the provider offers it, else tls-pinned-gateway.
    pub wire: Option<Wire>,
    /// Default `Ttl(10 min)`.
    pub attest: AttestMode,
    /// Default `Await`.
    pub signatures: SignatureMode,
    /// The weakest binding accepted. Default `Exact`, for every provider.
    pub require: RequiredBinding,
    pub on_unverified: OnUnverified,
    /// Transport for inference and signatures. Default: the attestor's. A transport you supply
    /// must not follow redirects.
    pub http: Option<Arc<dyn Http>>,
    /// tls-pinned-gateway transport factory. Default: a reqwest client with an SPKI-pinning
    /// verifier, HTTPS only, no redirects, no proxies.
    pub pinned_http: Option<PinnedFactory>,
    /// Waits between signature polls.
    pub signature_waits: Vec<Duration>,
    /// Background mode: a reply not read by then ends its check with binding none
    /// ("incomplete") and the call with `network_error`. Default 120 s.
    pub read_deadline: Duration,
}

impl Default for ClientOptions {
    fn default() -> Self {
        Self {
            wire: None,
            attest: AttestMode::Ttl(Duration::from_secs(600)),
            signatures: SignatureMode::Await,
            require: RequiredBinding::Exact,
            on_unverified: OnUnverified::Stop,
            http: None,
            pinned_http: None,
            signature_waits: DEFAULT_SIGNATURE_WAITS_MS.iter().map(|ms| Duration::from_millis(*ms)).collect(),
            read_deadline: Duration::from_secs(120),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ReplyProof {
    pub response_id: Option<String>,
    pub binding: Binding,
    pub signer: Option<String>,
    pub request_hash: String,
    pub response_hash: String,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Stats {
    pub exact: u64,
    pub signer: u64,
    pub none: u64,
}

/// One reply as handed over.
#[derive(Debug, Clone)]
pub struct Reply {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    /// For a non-streaming caller: chat.completion JSON (aggregated from SSE on the e2ee wire).
    /// For a streaming caller: the SSE text (canonical, opened, on the e2ee wire).
    /// For a non-2xx status: the provider's body (diagnostic; invalid UTF-8 replaced).
    pub body: String,
    /// The signature verdict (Await mode, and Background once settled via `AttestedClient::last`).
    /// None for a non-2xx status: nothing was checked.
    pub proof: Option<ReplyProof>,
    /// The attestation the request was sent under.
    pub attestation: Arc<Attestation>,
}

impl Reply {
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }

    pub fn json(&self) -> Result<Value, serde_json::Error> {
        serde_json::from_str(&self.body)
    }
}

/// Fetch the enclave signature for one exchange and judge it. Never errors.
#[allow(clippy::too_many_arguments)]
pub async fn check_reply_signature(
    provider: &dyn Provider,
    model: &str,
    attestation: &Attestation,
    response_id: &str,
    request_hash: &str,
    response_hash: &str,
    http: &dyn Http,
    waits: &[Duration],
) -> ReplyProof {
    let proof = |binding: Binding, detail: String, signer: Option<String>| ReplyProof {
        response_id: Some(response_id.to_string()),
        binding,
        signer,
        request_hash: request_hash.to_string(),
        response_hash: response_hash.to_string(),
        detail,
    };
    if response_id.is_empty() {
        return proof(Binding::None, "the reply's id is empty, so its signature cannot be looked up".into(), None);
    }
    let mut last: String;
    let mut attempt = 0usize;
    loop {
        let mut headers = vec![("accept".to_string(), "application/json".to_string())];
        headers.extend(provider.headers());
        match http.send(HttpRequest::get(provider.signature_url(model, response_id), headers)).await {
            Ok(response) if response.is_success() => {
                let body: Value = serde_json::from_slice(&response.body).unwrap_or(Value::Null);
                let text = body.get("text").and_then(Value::as_str).filter(|s| !s.is_empty());
                let signature = body.get("signature").and_then(Value::as_str).filter(|s| !s.is_empty());
                let error_code = body.get("error_code").filter(|v| !v.is_null() && v.as_str() != Some(""));
                match (text, signature, error_code) {
                    (Some(text), Some(signature), None) => {
                        let signer = match recover_eip191_signer(text, signature) {
                            Ok(s) => s.to_ascii_lowercase(),
                            Err(_) => return proof(Binding::None, "the signature is malformed".into(), None),
                        };
                        let Some(enclave) = attestation.trusted.iter().find(|e| e.signing_address.to_ascii_lowercase() == signer) else {
                            return proof(Binding::None, format!("signer {signer} is not an attested enclave"), Some(signer));
                        };
                        let expected = provider.signed_text(model, enclave.role, request_hash, response_hash);
                        let covers = match (&expected.exact, &expected.suffix) {
                            (Some(exact), _) => text == exact,
                            (None, Some(suffix)) => text.ends_with(suffix.as_str()),
                            (None, None) => false,
                        };
                        if covers {
                            return proof(
                                Binding::Exact,
                                format!("the {} enclave signed the hashes of the bytes exchanged", enclave.role),
                                Some(signer),
                            );
                        }
                        let tail: String = text.chars().rev().take(40).collect::<Vec<_>>().into_iter().rev().collect();
                        return proof(
                            Binding::Signer,
                            format!("the {} enclave key signed other text (…{tail}); it does not cover these bytes", enclave.role),
                            Some(signer),
                        );
                    }
                    (_, _, Some(code)) => {
                        last = format!("provider reported {}", code.as_str().map(str::to_string).unwrap_or_else(|| code.to_string()))
                    }
                    _ => last = "empty signature".into(),
                }
            }
            Ok(response) => {
                last = format!("HTTP {}", response.status);
                if response.status != 404 && response.status != 429 && response.status < 500 {
                    break;
                }
                if response.status == 429 {
                    let wait = response.header("retry-after").and_then(|v| v.trim().parse::<f64>().ok()).unwrap_or(0.0).clamp(0.0, 30.0);
                    if wait > 0.0 {
                        tokio::time::sleep(Duration::from_secs_f64(wait)).await;
                    }
                }
            }
            Err(e) => last = e.to_string(),
        }
        let Some(wait) = waits.get(attempt) else { break };
        tokio::time::sleep(*wait).await;
        attempt += 1;
    }
    proof(Binding::None, format!("no signature could be had: {last}"), None)
}

#[derive(Default)]
struct State {
    stopped: Option<String>,
    stats: Stats,
    last: Option<ReplyProof>,
    current: Option<Arc<Attestation>>,
}

/// Counts background checks from dispatch to completion; the count drops even if a task panics.
struct Ticket(Arc<watch::Sender<usize>>);

impl Drop for Ticket {
    fn drop(&mut self) {
        self.0.send_modify(|n| *n -= 1);
    }
}

/// Chat completions over a channel bound to what was attested.
pub struct AttestedClient {
    attestor: Attestor,
    provider: Arc<dyn Provider>,
    wire: Wire,
    options: ClientOptions,
    http: Arc<dyn Http>,
    state: Arc<Mutex<State>>,
    tracked: Arc<watch::Sender<usize>>,
    pinned: Mutex<HashMap<String, Arc<dyn Http>>>,
}

fn default_pinned(spki: &str) -> Result<Arc<dyn Http>, Error> {
    Ok(Arc::new(ReqwestHttp::from_client(crate::tls::pinned_client(spki)?)))
}

fn is_https(url: &str) -> bool {
    url::Url::parse(url).is_ok_and(|u| u.scheme() == "https")
}

impl AttestedClient {
    pub fn new(attestor: Attestor, provider: Arc<dyn Provider>, options: ClientOptions) -> Result<Self, Error> {
        let wire = options.wire.unwrap_or(if provider.wires().contains(&Wire::E2ee) { Wire::E2ee } else { Wire::TlsPinnedGateway });
        if !provider.wires().contains(&wire) {
            return Err(Error::UnsupportedRequest(format!("{} does not offer the {} wire", provider.id(), wire.as_str())));
        }
        if wire == Wire::E2ee && provider.codec().is_none() {
            return Err(Error::UnsupportedRequest(format!("{} has no e2ee codec", provider.id())));
        }
        if url::Url::parse(provider.base_url()).is_err() {
            return Err(Error::UnsupportedRequest(format!("the provider's base URL {} is not a URL", provider.base_url())));
        }
        if wire == Wire::TlsPinnedGateway && !is_https(provider.base_url()) {
            return Err(Error::UnsupportedRequest(format!(
                "the tls-pinned-gateway wire needs an https provider URL, not {}",
                provider.base_url()
            )));
        }
        let http = options.http.clone().unwrap_or_else(|| attestor.http());
        Ok(Self {
            attestor,
            provider,
            wire,
            options,
            http,
            state: Arc::new(Mutex::new(State::default())),
            tracked: Arc::new(watch::Sender::new(0)),
            pinned: Mutex::new(HashMap::new()),
        })
    }

    pub fn wire(&self) -> Wire {
        self.wire
    }

    /// Totals of reply bindings so far.
    pub fn stats(&self) -> Stats {
        self.state.lock().unwrap().stats
    }

    /// The proof for the most recent reply whose check finished. Diagnostic: with concurrent
    /// calls it may belong to another call; read `Reply::proof` in Await mode.
    pub fn last(&self) -> Option<ReplyProof> {
        self.state.lock().unwrap().last.clone()
    }

    /// The attestation the most recent request was sent under.
    pub fn attestation(&self) -> Option<Arc<Attestation>> {
        self.state.lock().unwrap().current.clone()
    }

    /// Wait for every background check, including ones registered while waiting; returns the totals.
    pub async fn settle(&self) -> Stats {
        let mut rx = self.tracked.subscribe();
        let _ = rx.wait_for(|n| *n == 0).await;
        self.stats()
    }

    /// `POST {base}/chat/completions`. A body with `stream: true` gets SSE text back; otherwise
    /// one chat.completion JSON.
    pub async fn chat_completions(&self, body: Value) -> Result<Reply, Error> {
        let url = format!("{}/chat/completions", self.provider.base_url());
        self.post(&url, body).await
    }

    /// As `chat_completions` with `stream: true`: the reply body is SSE text.
    pub async fn chat_completions_stream(&self, mut body: Value) -> Result<Reply, Error> {
        if let Some(o) = body.as_object_mut() {
            o.insert("stream".into(), Value::Bool(true));
        }
        self.chat_completions(body).await
    }

    fn stopped(&self) -> Result<(), Error> {
        match self.state.lock().unwrap().stopped.clone() {
            Some(why) => Err(Error::TransportStopped(format!("stopped: {why}"))),
            None => Ok(()),
        }
    }

    fn judge(&self, model: &str) -> Judge {
        Judge {
            provider: self.provider.clone(),
            attestor: self.attestor.clone(),
            http: self.http.clone(),
            state: self.state.clone(),
            require: self.options.require.binding(),
            waits: self.options.signature_waits.clone(),
            model: model.to_string(),
        }
    }

    /// Carry one request: a POST to exactly `{base path}/chat/completions` on the provider's origin.
    pub async fn post(&self, url: &str, payload: Value) -> Result<Reply, Error> {
        let target = url::Url::parse(url).map_err(|_| Error::UnsupportedRequest(format!("{url} is not a URL")))?;
        let base = url::Url::parse(self.provider.base_url())
            .map_err(|_| Error::UnsupportedRequest("the provider's base URL is not a URL".into()))?;
        if target.origin() != base.origin() {
            return Err(Error::UnsupportedRequest(format!("{url} is not on the attested provider's {}", self.provider.base_url())));
        }
        let endpoint = format!("{}/chat/completions", base.path().trim_end_matches('/'));
        if target.path() != endpoint || target.query().is_some() || target.fragment().is_some() {
            return Err(Error::UnsupportedRequest(format!("only POST {endpoint} is carried, not {}", target.path())));
        }
        if self.wire == Wire::TlsPinnedGateway && target.scheme() != "https" {
            return Err(Error::UnsupportedRequest("the tls-pinned-gateway wire is only carried over https".into()));
        }
        let Some(model) = payload.get("model").and_then(Value::as_str).map(str::to_string) else {
            return Err(Error::UnsupportedRequest("the request names no model".into()));
        };
        let want_stream = payload.get("stream") == Some(&Value::Bool(true));
        // A request shape the codec would not seal is refused before anything is sent.
        if self.wire == Wire::E2ee {
            self.provider.codec().expect("checked in new").check(&payload)?;
        }

        self.stopped()?;
        let attestation = match self.options.attest {
            AttestMode::PerCall => self.attestor.attest(self.provider.clone(), &model).await?,
            AttestMode::Ttl(ttl) => self.attestor.attest_cached(self.provider.clone(), &model, ttl).await?,
        };
        self.state.lock().unwrap().current = Some(attestation.clone());

        let mut headers: Vec<(String, String)> =
            vec![("content-type".into(), "application/json".into()), ("accept-encoding".into(), "identity".into())];
        let mut set = |k: String, v: String| {
            headers.retain(|(hk, _)| !hk.eq_ignore_ascii_case(&k));
            headers.push((k, v));
        };
        for (k, v) in self.provider.headers() {
            set(k, v);
        }
        for (k, v) in self.provider.request_headers(self.wire) {
            set(k, v);
        }

        let mut opener = None;
        let mut send_with = self.http.clone();
        let body: Vec<u8> = match self.wire {
            Wire::E2ee => {
                let codec = self.provider.codec().expect("checked in new");
                let key = attestation
                    .trusted
                    .iter()
                    .find(|e| e.role == crate::enclave::Role::Model && e.signing_public_key.is_some())
                    .and_then(|e| e.signing_public_key.clone())
                    .ok_or_else(|| Error::E2eeFailed("no attested model enclave key to seal to".into()))?;
                let sealed = codec.seal(&payload, &key)?;
                for (k, v) in self.provider.e2ee_headers(&sealed.client_public_key, &key) {
                    set(k, v);
                }
                opener = Some(codec.opener(sealed.session));
                serde_json::to_vec(&sealed.body).expect("JSON value serializes")
            }
            Wire::TlsPinnedGateway => {
                let spki = attestation
                    .gateway
                    .as_ref()
                    .and_then(|g| g.tls_spki_sha256.clone())
                    .ok_or_else(|| Error::UnsupportedRequest("no TLS key observed in the gateway's attestation to pin to".into()))?;
                // One pinned transport per key, looked up and built in one step.
                send_with = {
                    let mut cache = self.pinned.lock().unwrap();
                    match cache.get(&spki) {
                        Some(h) => h.clone(),
                        None => {
                            let h = match &self.options.pinned_http {
                                Some(factory) => factory(&spki)?,
                                None => default_pinned(&spki)?,
                            };
                            cache.insert(spki.clone(), h.clone());
                            h
                        }
                    }
                };
                serde_json::to_vec(&payload).expect("JSON value serializes")
            }
        };

        let exchange =
            Exchange { send_with, request: HttpRequest::post(url, headers, body), opener, want_stream, attestation: attestation.clone() };
        // A background check may have latched the client while this call was attesting.
        self.stopped()?;
        match self.options.signatures {
            SignatureMode::Off => {
                let carried = exchange.carry().await?;
                Ok(carried.deliver()?.0)
            }
            SignatureMode::Await => {
                let carried = exchange.carry().await?;
                let job = self.judge(&model);
                if !carried.success() {
                    return Ok(carried.deliver()?.0);
                }
                let (request_hash, response_hash) = (carried.request_hash.clone(), carried.response_hash.clone());
                let (mut reply, p) = if carried.compressed() {
                    // The hashes are over bytes we cannot read as sent: binding none.
                    let p = job.judge(&attestation, None, Some("compressed reply"), &request_hash, &response_hash).await;
                    (None, p)
                } else {
                    let (reply, id) = carried.deliver()?;
                    let p = job.judge(&attestation, id, None, &request_hash, &response_hash).await;
                    (Some(reply), p)
                };
                if p.binding < self.options.require.binding() {
                    // A reply that fails its check means the cached attestation should not be trusted to keep going.
                    self.attestor.invalidate(Some(self.provider.as_ref()), Some(&model));
                    let message = format!(
                        "The reply was not shown to be the attested enclave's answer to this request ({}, needed {}): {}",
                        p.binding, self.options.require, p.detail
                    );
                    return Err(if p.binding == Binding::None {
                        Error::SignatureUnavailable(message)
                    } else {
                        Error::SignatureMismatch(message)
                    });
                }
                let mut reply = reply.take().expect("a compressed reply never reaches the required binding");
                reply.proof = Some(p);
                Ok(reply)
            }
            SignatureMode::Background => {
                // Tracked from dispatch until the check completes, whatever the caller does.
                self.tracked.send_modify(|n| *n += 1);
                let ticket = Ticket(self.tracked.clone());
                let job = self.judge(&model);
                let deadline = self.options.read_deadline;
                let stop = self.options.on_unverified == OnUnverified::Stop;
                let (tx, rx) = tokio::sync::oneshot::channel();
                tokio::spawn(async move {
                    let _ticket = ticket;
                    let request_hash = sha256_hex(exchange.request.body.as_deref().unwrap_or_default());
                    let carried = match tokio::time::timeout(deadline, exchange.carry()).await {
                        Ok(Ok(c)) => c,
                        Ok(Err(e)) => {
                            let _ = tx.send(Err(e));
                            return;
                        }
                        Err(_) => {
                            let detail = format!("incomplete: the reply was not read within {} s", deadline.as_secs_f64());
                            let p = job.judge(&attestation, None, Some(&detail), &request_hash, "").await;
                            if stop {
                                job.state.lock().unwrap().stopped = Some(p.detail.clone());
                            }
                            let cause = HttpError::new(detail.clone());
                            let _ = tx.send(Err(Error::Network { message: format!("the request could not be carried: {detail}"), cause }));
                            return;
                        }
                    };
                    if !carried.success() {
                        let _ = tx.send(carried.deliver().map(|(r, _)| r));
                        return;
                    }
                    let (request_hash, response_hash) = (carried.request_hash.clone(), carried.response_hash.clone());
                    let compressed = carried.compressed();
                    let id = match carried.deliver() {
                        Ok((reply, id)) => {
                            let _ = tx.send(Ok(reply));
                            id
                        }
                        Err(e) => {
                            let _ = tx.send(Err(e));
                            if !compressed {
                                return;
                            }
                            None
                        }
                    };
                    let forced = compressed.then_some("compressed reply");
                    let p = job.judge(&attestation, id, forced, &request_hash, &response_hash).await;
                    if p.binding < job.require && stop {
                        job.state.lock().unwrap().stopped = Some(p.detail.clone());
                    }
                });
                rx.await.unwrap_or_else(|_| Err(Error::TransportStopped("the request task ended without a reply".into())))
            }
        }
    }
}

/// One request ready to go, with what is needed to read its reply.
struct Exchange {
    send_with: Arc<dyn Http>,
    request: HttpRequest,
    opener: Option<Opener>,
    want_stream: bool,
    attestation: Arc<Attestation>,
}

/// A reply received whole, not yet read.
struct Carried {
    status: u16,
    headers: Vec<(String, String)>,
    bytes: Vec<u8>,
    request_hash: String,
    response_hash: String,
    opener: Option<Opener>,
    want_stream: bool,
    attestation: Arc<Attestation>,
}

impl Exchange {
    /// Send the request and read the whole reply. Any transport failure is `network_error`,
    /// with the transport's error kept as the source.
    async fn carry(self) -> Result<Carried, Error> {
        let request_hash = sha256_hex(self.request.body.as_deref().unwrap_or_default());
        let response = self
            .send_with
            .send(self.request)
            .await
            .map_err(|cause| Error::Network { message: format!("the request could not be carried: {cause}"), cause })?;
        let HttpResponse { status, headers, body } = response;
        Ok(Carried {
            status,
            headers,
            response_hash: sha256_hex(&body),
            bytes: body,
            request_hash,
            opener: self.opener,
            want_stream: self.want_stream,
            attestation: self.attestation,
        })
    }
}

impl Carried {
    fn success(&self) -> bool {
        (200..300).contains(&self.status)
    }

    /// The reply carries a content encoding other than identity: its hashes are of bytes we
    /// cannot read as they were signed.
    fn compressed(&self) -> bool {
        self.headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("content-encoding") && !v.trim().is_empty() && !v.trim().eq_ignore_ascii_case("identity"))
    }

    /// Read the reply into what a caller is handed, and the reply id. A 2xx reply that is not
    /// UTF-8, not well-formed SSE, or (e2ee) not sealed to this request is `reply_unsealed`.
    fn deliver(self) -> Result<(Reply, Option<String>), Error> {
        let reply = |body: String, headers: Vec<(String, String)>| Reply {
            status: self.status,
            headers,
            body,
            proof: None,
            attestation: self.attestation.clone(),
        };
        if !(200..300).contains(&self.status) {
            return Ok((reply(String::from_utf8_lossy(&self.bytes).into_owned(), self.headers.clone()), None));
        }
        let text = String::from_utf8(self.bytes.clone())
            .map_err(|_| Error::ReplyUnsealed("The reply was refused: it is not valid UTF-8.".into()))?;
        if self.compressed() {
            return Err(Error::ReplyUnsealed("The reply was refused: it is compressed, so it cannot be read as signed.".into()));
        }
        if let Some(mut opener) = self.opener {
            // A sealed reply is read whole: opened, checked, and only then handed over.
            let parsed = read_reply(&text)?;
            let mut opened = String::new();
            for event in parsed.events {
                match event {
                    ReplyEvent::Done => opened.push_str(&canonical(&ReplyEvent::Done)),
                    ReplyEvent::Data(mut value) => {
                        opener.open_event(&mut value)?;
                        opened.push_str(&canonical(&ReplyEvent::Data(value)));
                    }
                }
            }
            let out = if self.want_stream {
                (opened, vec![("content-type".to_string(), "text/event-stream".to_string())])
            } else {
                (aggregate_sse(&opened)?.to_string(), vec![("content-type".to_string(), "application/json".to_string())])
            };
            return Ok((reply(out.0, out.1), parsed.id));
        }
        let is_json = self.headers.iter().any(|(k, v)| k.eq_ignore_ascii_case("content-type") && v.contains("json"));
        let id = if is_json {
            serde_json::from_str::<Value>(&text).ok().and_then(|v| top_id(&v))
        } else {
            // Parsed whether or not signatures are checked: mixed ids or broken SSE are refused.
            read_reply(&text)?.id
        };
        Ok((reply(text, self.headers.clone()), id))
    }
}

/// Everything one signature check needs, detachable for background mode.
struct Judge {
    provider: Arc<dyn Provider>,
    attestor: Attestor,
    http: Arc<dyn Http>,
    state: Arc<Mutex<State>>,
    require: Binding,
    waits: Vec<Duration>,
    model: String,
}

impl Judge {
    /// Judge one reply and record the verdict (stats, `last`, a receipt). `forced` ends the
    /// check with binding none for that reason, without looking for a signature.
    async fn judge(
        &self,
        attestation: &Attestation,
        id: Option<String>,
        forced: Option<&str>,
        request_hash: &str,
        response_hash: &str,
    ) -> ReplyProof {
        let none = |id: Option<String>, detail: String| ReplyProof {
            response_id: id,
            binding: Binding::None,
            signer: None,
            request_hash: request_hash.into(),
            response_hash: response_hash.into(),
            detail,
        };
        let p = match (forced, id) {
            (Some(why), id) => none(id, why.to_string()),
            (None, None) => none(None, "the reply carried no id to check its signature by".into()),
            (None, Some(id)) => {
                check_reply_signature(
                    self.provider.as_ref(),
                    &self.model,
                    attestation,
                    &id,
                    request_hash,
                    response_hash,
                    self.http.as_ref(),
                    &self.waits,
                )
                .await
            }
        };
        {
            let mut state = self.state.lock().unwrap();
            state.last = Some(p.clone());
            match p.binding {
                Binding::Exact => state.stats.exact += 1,
                Binding::Signer => state.stats.signer += 1,
                Binding::None => state.stats.none += 1,
            }
        }
        self.attestor.receipt(Receipt::Reply {
            at: now_iso(),
            ok: p.binding >= self.require,
            provider: self.provider.id().into(),
            model: self.model.clone(),
            response_id: p.response_id.clone(),
            binding: p.binding,
            signer: p.signer.clone(),
            request_hash: p.request_hash.clone(),
            response_hash: p.response_hash.clone(),
            detail: p.detail.clone(),
        });
        p
    }
}
