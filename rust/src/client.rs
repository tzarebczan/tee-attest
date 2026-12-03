//! The attested client: OpenAI-compatible chat completions (SPEC §8–§10). Per call it
//!   1. attests (fresh nonce every call, or a result younger than a TTL),
//!   2. seals the request to the attested model enclave key (e2ee), or pins TLS to the key the
//!      provider's gateway enclave attested (tls-pinned-gateway),
//!   3. opens the reply, refusing anything in it that was not sealed to this request,
//!   4. fetches the enclave's signature for the exchange and judges who signed it and what:
//!      - exact   the signed hashes are of the very bytes we sent and received
//!      - signer  an attested enclave signed for this reply id, over bytes a relay re-serialized
//!      - none    no signature, or not from an attested enclave
//!
//!      By mode, it holds the reply until that is known (`Await`), checks it after handing it
//!      over (`Background`), or skips it (`Off`).
//!
//! Nothing is sent before attestation succeeds.

use crate::attestor::{Attestation, Attestor, Binding, Receipt, now_iso};
use crate::crypto::{recover_eip191_signer, sha256_hex};
use crate::error::Error;
use crate::http::{Http, HttpRequest, HttpResponse, ReqwestHttp};
use crate::providers::{Provider, Wire};
use crate::sse::{ReplyEvent, aggregate_sse, canonical, read_reply, top_id};
use serde::Serialize;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::task::JoinHandle;

/// How often to attest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttestMode {
    /// A fresh attestation before every request.
    PerCall,
    /// Reuse a passing attestation younger than this.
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

/// Background mode: what a failed check does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnUnverified {
    /// Latch the client shut (`transport_stopped`).
    Stop,
    Warn,
}

/// Build a transport whose TLS handshakes only complete with the given SPKI sha256.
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
    /// The weakest binding accepted. Default: exact where the provider preserves bytes, else signer.
    pub require: Option<Binding>,
    pub on_unverified: OnUnverified,
    /// Transport for inference and signatures. Default: the attestor's.
    pub http: Option<Arc<dyn Http>>,
    /// tls-pinned-gateway transport factory. Default: a reqwest client with an SPKI-pinning verifier.
    pub pinned_http: Option<PinnedFactory>,
    /// Waits between signature polls.
    pub signature_waits: Vec<Duration>,
}

impl Default for ClientOptions {
    fn default() -> Self {
        Self {
            wire: None,
            attest: AttestMode::Ttl(Duration::from_secs(600)),
            signatures: SignatureMode::Await,
            require: None,
            on_unverified: OnUnverified::Stop,
            http: None,
            pinned_http: None,
            signature_waits: DEFAULT_SIGNATURE_WAITS_MS.iter().map(|ms| Duration::from_millis(*ms)).collect(),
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
    /// For a non-2xx status: the provider's body, unchanged.
    pub body: String,
    /// The signature verdict (Await mode, and Background once settled via `AttestedClient::last`).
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
                            format!("the {} enclave signed for this reply, over other bytes (signed …{tail})", enclave.role),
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

/// Chat completions over a channel bound to what was attested.
pub struct AttestedClient {
    attestor: Attestor,
    provider: Arc<dyn Provider>,
    wire: Wire,
    options: ClientOptions,
    require: Binding,
    http: Arc<dyn Http>,
    state: Arc<Mutex<State>>,
    pending: Mutex<Vec<JoinHandle<()>>>,
    pinned: Mutex<HashMap<String, Arc<dyn Http>>>,
}

fn default_pinned(spki: &str) -> Result<Arc<dyn Http>, Error> {
    Ok(Arc::new(ReqwestHttp::from_client(crate::tls::pinned_client(spki)?)))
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
        let require = options.require.unwrap_or(if provider.bytes_preserved() { Binding::Exact } else { Binding::Signer });
        let http = options.http.clone().unwrap_or_else(|| attestor.http());
        Ok(Self {
            attestor,
            provider,
            wire,
            options,
            require,
            http,
            state: Arc::new(Mutex::new(State::default())),
            pending: Mutex::new(Vec::new()),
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

    /// The proof for the most recent reply whose check finished.
    pub fn last(&self) -> Option<ReplyProof> {
        self.state.lock().unwrap().last.clone()
    }

    /// The attestation the most recent request was sent under.
    pub fn attestation(&self) -> Option<Arc<Attestation>> {
        self.state.lock().unwrap().current.clone()
    }

    /// Wait for background checks; returns the totals.
    pub async fn settle(&self) -> Stats {
        loop {
            let handles: Vec<JoinHandle<()>> = std::mem::take(&mut *self.pending.lock().unwrap());
            if handles.is_empty() {
                break;
            }
            for h in handles {
                let _ = h.await;
            }
        }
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

    /// Carry one request. Only `.../chat/completions` under the provider's base URL is carried.
    pub async fn post(&self, url: &str, payload: Value) -> Result<Reply, Error> {
        let target = url::Url::parse(url).map_err(|_| Error::UnsupportedRequest(format!("{url} is not a URL")))?;
        let base = url::Url::parse(self.provider.base_url())
            .map_err(|_| Error::UnsupportedRequest("the provider's base URL is not a URL".into()))?;
        if target.origin() != base.origin() || !target.path().starts_with(base.path()) {
            return Err(Error::UnsupportedRequest(format!("{url} is not under the attested provider's {}", self.provider.base_url())));
        }
        if !target.path().ends_with("/chat/completions") {
            return Err(Error::UnsupportedRequest(format!("only chat completions are carried, not {}", target.path())));
        }
        let Some(model) = payload.get("model").and_then(Value::as_str).map(str::to_string) else {
            return Err(Error::UnsupportedRequest("the request names no model".into()));
        };
        let want_stream = payload.get("stream") == Some(&Value::Bool(true));

        if let Some(why) = self.state.lock().unwrap().stopped.clone() {
            return Err(Error::TransportStopped(format!("stopped: {why}")));
        }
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
                let cached = self.pinned.lock().unwrap().get(&spki).cloned();
                send_with = match cached {
                    Some(h) => h,
                    None => {
                        let h = match &self.options.pinned_http {
                            Some(factory) => factory(&spki)?,
                            None => default_pinned(&spki)?,
                        };
                        self.pinned.lock().unwrap().insert(spki.clone(), h.clone());
                        h
                    }
                };
                serde_json::to_vec(&payload).expect("JSON value serializes")
            }
        };

        let request_hash = sha256_hex(&body);
        let response = send_with
            .send(HttpRequest::post(url, headers, body))
            .await
            .map_err(|e| Error::Network(format!("the request could not be carried: {e}")))?;
        let HttpResponse { status, headers: response_headers, body: bytes } = response;
        if !(200..300).contains(&status) {
            return Ok(Reply {
                status,
                headers: response_headers,
                body: String::from_utf8_lossy(&bytes).into_owned(),
                proof: None,
                attestation,
            });
        }
        let response_hash = sha256_hex(&bytes);
        let text = String::from_utf8_lossy(&bytes).into_owned();

        let (out_body, out_headers, id) = if let Some(mut opener) = opener {
            // A sealed reply is read whole: opened, checked, and only then handed over.
            let reply = read_reply(&text)?;
            let mut opened = String::new();
            for event in reply.events {
                match event {
                    ReplyEvent::Done => opened.push_str(&canonical(&ReplyEvent::Done)),
                    ReplyEvent::Data(mut value) => {
                        opener.open_event(&mut value)?;
                        opened.push_str(&canonical(&ReplyEvent::Data(value)));
                    }
                }
            }
            if want_stream {
                (opened, vec![("content-type".to_string(), "text/event-stream".to_string())], reply.id)
            } else {
                let json = aggregate_sse(&opened)?;
                (json.to_string(), vec![("content-type".to_string(), "application/json".to_string())], reply.id)
            }
        } else {
            let is_json = response_headers.iter().any(|(k, v)| k.eq_ignore_ascii_case("content-type") && v.contains("json"));
            let id = if is_json {
                serde_json::from_str::<Value>(&text).ok().and_then(|v| top_id(&v))
            } else {
                read_reply(&text).ok().and_then(|r| r.id)
            };
            (text, response_headers, id)
        };

        let reply = |proof: Option<ReplyProof>| Reply {
            status,
            headers: out_headers.clone(),
            body: out_body.clone(),
            proof,
            attestation: attestation.clone(),
        };
        match self.options.signatures {
            SignatureMode::Off => Ok(reply(None)),
            SignatureMode::Background => {
                let job = Judge {
                    provider: self.provider.clone(),
                    attestor: self.attestor.clone(),
                    http: self.http.clone(),
                    state: self.state.clone(),
                    require: self.require,
                    waits: self.options.signature_waits.clone(),
                    model: model.clone(),
                };
                let attestation = attestation.clone();
                let stop = self.options.on_unverified == OnUnverified::Stop;
                let handle = tokio::spawn(async move {
                    let p = job.judge(&attestation, id, &request_hash, &response_hash).await;
                    if p.binding < job.require && stop {
                        job.state.lock().unwrap().stopped = Some(p.detail.clone());
                    }
                });
                self.pending.lock().unwrap().push(handle);
                Ok(reply(None))
            }
            SignatureMode::Await => {
                let job = Judge {
                    provider: self.provider.clone(),
                    attestor: self.attestor.clone(),
                    http: self.http.clone(),
                    state: self.state.clone(),
                    require: self.require,
                    waits: self.options.signature_waits.clone(),
                    model: model.clone(),
                };
                let p = job.judge(&attestation, id, &request_hash, &response_hash).await;
                if p.binding < self.require {
                    // A reply that fails its check means the cached attestation should not be trusted to keep going.
                    self.attestor.invalidate(Some(self.provider.as_ref()), Some(&model));
                    let message = format!(
                        "The reply was not shown to be the attested enclave's answer to this request ({}, needed {}): {}",
                        p.binding, self.require, p.detail
                    );
                    return Err(if p.binding == Binding::None {
                        Error::SignatureUnavailable(message)
                    } else {
                        Error::SignatureMismatch(message)
                    });
                }
                Ok(reply(Some(p)))
            }
        }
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
    async fn judge(&self, attestation: &Attestation, id: Option<String>, request_hash: &str, response_hash: &str) -> ReplyProof {
        let p = match id {
            None => ReplyProof {
                response_id: None,
                binding: Binding::None,
                signer: None,
                request_hash: request_hash.into(),
                response_hash: response_hash.into(),
                detail: "the reply carried no id to check its signature by".into(),
            },
            Some(id) => {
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
