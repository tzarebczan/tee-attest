//! A fake dstack enclave and provider for tests: real keys, real report-data binding, a real
//! event log; only Intel's and NVIDIA's signatures are stubbed. Mirrors js/test/fake.ts.
#![allow(dead_code)]

use async_trait::async_trait;
use serde_json::{Value, json};
use sha2::{Digest, Sha256, Sha384};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tee_attest::crypto::{e2ee_decrypt, e2ee_encrypt, eth_address, sha256_hex, sign_eip191};
use tee_attest::enclave::{RawReport, Role};
use tee_attest::http::{Http, HttpError, HttpRequest, HttpResponse};
use tee_attest::providers::{Evidence, Headers, Provider, SignedText, Wire};
use tee_attest::{Codec, Error, GpuVerdict, QuoteError, QuoteFacts, Verifiers};

pub fn vectors_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../spec/vectors")
}

pub fn load_vector(name: &str) -> Value {
    serde_json::from_str(&std::fs::read_to_string(vectors_dir().join(name)).expect("vector file")).expect("vector JSON")
}

pub struct FakeEnclave {
    pub secret: Vec<u8>,
    /// 04‖x‖y hex.
    pub public_key: String,
    pub address: String,
    pub compose: String,
    events: Vec<Value>,
    rtmr3: String,
}

#[derive(Default, Clone)]
pub struct Tweak {
    pub tcb_status: Option<String>,
    pub debug: bool,
    pub mr_td: Option<String>,
    /// Gateway: bind sha256(address ‖ fp) instead of the padded address.
    pub tls_fp: Option<String>,
}

fn event(name: &str, payload: &str) -> Value {
    let mut h = Sha384::new();
    h.update([0x01, 0x00, 0x00, 0x08]);
    h.update(b":");
    h.update(name.as_bytes());
    h.update(b":");
    h.update(hex::decode(payload).unwrap());
    json!({ "imr": 3, "event_type": 0x0800_0001u32, "digest": hex::encode(h.finalize()), "event": name, "event_payload": payload })
}

impl FakeEnclave {
    pub fn new() -> Self {
        Self::with_compose(r#"{"services":{"vllm":{}}}"#)
    }

    pub fn with_compose(compose: &str) -> Self {
        Self::build(compose, true)
    }

    /// An enclave whose (replayable) event log has no `os-image-hash` event.
    pub fn without_os_image() -> Self {
        Self::build(r#"{"services":{"vllm":{}}}"#, false)
    }

    fn build(compose: &str, os_image: bool) -> Self {
        let signing = k256_secret();
        let public_key = signing.1;
        let address = eth_address(&hex::decode(&public_key).unwrap()).unwrap();
        let compose_hash = hex::encode(Sha256::digest(compose.as_bytes()));
        let mut events = vec![event("app-id", &"aa".repeat(20)), event("compose-hash", &compose_hash)];
        if os_image {
            events.push(event("os-image-hash", &"bb".repeat(32)));
        }
        let mut rtmr = vec![0u8; 48];
        for e in &events {
            let mut h = Sha384::new();
            h.update(&rtmr);
            h.update(hex::decode(e["digest"].as_str().unwrap()).unwrap());
            rtmr = h.finalize().to_vec();
        }
        Self { secret: signing.0, public_key, address, compose: compose.into(), events, rtmr3: hex::encode(rtmr) }
    }

    pub fn compose_hash(&self) -> String {
        hex::encode(Sha256::digest(self.compose.as_bytes()))
    }

    pub fn report(&self, nonce: &str, tweak: &Tweak) -> RawReport {
        let addr = self.address.trim_start_matches("0x");
        let first = match &tweak.tls_fp {
            Some(fp) => {
                let mut h = Sha256::new();
                h.update(hex::decode(addr).unwrap());
                h.update(hex::decode(fp).unwrap());
                hex::encode(h.finalize())
            }
            None => format!("{addr:0<64}"),
        };
        let facts = json!({
            "tcbStatus": tweak.tcb_status.clone().unwrap_or_else(|| "UpToDate".into()),
            "advisoryIds": [],
            "debugEnabled": tweak.debug,
            "reportData": format!("{first}{nonce}"),
            "mrTd": tweak.mr_td.clone().unwrap_or_else(|| "11".repeat(48)),
            "mrConfigId": format!("01{:0<94}", self.compose_hash()),
            "rtMr3": self.rtmr3,
        });
        let mut report = json!({
            "signing_address": self.address,
            "signing_public_key": &self.public_key[2..],
            "request_nonce": nonce,
            // The tests' quote verifier reads the facts straight out of the "quote".
            "intel_quote": hex::encode(facts.to_string()),
            "nvidia_payload": json!({ "nonce": nonce }).to_string(),
            "event_log": self.events,
            "info": { "tcb_info": { "app_compose": self.compose }, "compose_hash": self.compose_hash(), "os_image_hash": "bb".repeat(32) },
        });
        if let Some(fp) = &tweak.tls_fp {
            report["tls_cert_fingerprint"] = json!(fp);
            report.as_object_mut().unwrap().remove("nvidia_payload");
        }
        serde_json::from_value(report).unwrap()
    }
}

/// A random secp256k1 key: (secret bytes, 04‖x‖y hex).
pub fn k256_secret() -> (Vec<u8>, String) {
    use k256::elliptic_curve::sec1::ToEncodedPoint;
    let secret = k256::SecretKey::random(&mut rand_core::OsRng);
    (secret.to_bytes().to_vec(), hex::encode(secret.public_key().to_encoded_point(false).as_bytes()))
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum QuoteBehaviour {
    Ok,
    Bad,
    Unavailable,
}

pub struct StubVerifiers {
    pub quote: QuoteBehaviour,
    pub gpu_fail: bool,
    /// The detail a failed GPU verdict carries.
    pub gpu_detail: Option<String>,
    pub tls: Option<String>,
}

impl StubVerifiers {
    pub fn new() -> Self {
        Self { quote: QuoteBehaviour::Ok, gpu_fail: false, gpu_detail: None, tls: None }
    }
}

#[async_trait]
impl Verifiers for StubVerifiers {
    async fn tdx_quote(&self, quote_hex: &str) -> Result<QuoteFacts, QuoteError> {
        match self.quote {
            QuoteBehaviour::Bad => return Err(QuoteError::Bad("bad signature".into())),
            QuoteBehaviour::Unavailable => return Err(QuoteError::Unavailable("down".into())),
            QuoteBehaviour::Ok => {}
        }
        let f: Value = serde_json::from_slice(&hex::decode(quote_hex).unwrap()).unwrap();
        let h = |k: &str| hex::decode(f[k].as_str().unwrap()).unwrap();
        Ok(QuoteFacts {
            tcb_status: f["tcbStatus"].as_str().unwrap().into(),
            advisory_ids: vec![],
            debug_enabled: f["debugEnabled"].as_bool().unwrap(),
            report_data: h("reportData"),
            mr_td: h("mrTd"),
            mr_config_id: h("mrConfigId"),
            rt_mr3: h("rtMr3"),
        })
    }
    async fn gpu_evidence(&self, payload: &str, nonce: &str) -> Result<GpuVerdict, Error> {
        if self.gpu_fail {
            return Ok(GpuVerdict { pass: false, detail: self.gpu_detail.clone().unwrap_or_else(|| "nope".into()) });
        }
        let ok = serde_json::from_str::<Value>(payload).ok().and_then(|v| v["nonce"].as_str().map(|n| n == nonce)).unwrap_or(false);
        Ok(GpuVerdict { pass: ok, detail: if ok { "stub NRAS pass" } else { "GPU evidence nonce is not ours" }.into() })
    }
    fn can_observe_tls(&self) -> bool {
        self.tls.is_some()
    }
    async fn tls_spki(&self, _host: &str) -> Result<String, Error> {
        Ok(self.tls.clone().unwrap())
    }
}

/// Verifiers built from a vector's recorded quote facts; GPU by nonce comparison.
pub struct FactsVerifiers(pub Value);

#[async_trait]
impl Verifiers for FactsVerifiers {
    async fn tdx_quote(&self, _quote_hex: &str) -> Result<QuoteFacts, QuoteError> {
        let f = &self.0;
        let h = |k: &str| hex::decode(f[k].as_str().unwrap()).unwrap();
        Ok(QuoteFacts {
            tcb_status: f["tcb_status"].as_str().unwrap().into(),
            advisory_ids: f["advisory_ids"].as_array().unwrap().iter().map(|v| v.as_str().unwrap().to_string()).collect(),
            debug_enabled: f["debug_enabled"].as_bool().unwrap(),
            report_data: h("report_data"),
            mr_td: h("mr_td"),
            mr_config_id: h("mr_config_id"),
            rt_mr3: h("rt_mr3"),
        })
    }
    async fn gpu_evidence(&self, payload: &str, nonce: &str) -> Result<GpuVerdict, Error> {
        let ok = serde_json::from_str::<Value>(payload).ok().and_then(|v| v["nonce"].as_str().map(|n| n == nonce)).unwrap_or(false);
        Ok(GpuVerdict { pass: ok, detail: "stub".into() })
    }
}

#[derive(Default, Clone)]
pub struct FakeOptions {
    pub codec: Option<Codec>,
    /// Change the reply bytes after signing them (a relay that tampers).
    pub tamper: bool,
    /// Sign with a key that was not attested.
    pub rogue_signer: bool,
    /// Send the reply text unsealed.
    pub plaintext_reply: bool,
    /// The reply asks for a tool, as sealed tool call fields (v3).
    pub tool_call: bool,
    /// v1: the relay writes a readable tool call next to the sealed text.
    pub relay_tool_call: bool,
    /// Serve a TLS-bound gateway too, with this SPKI fingerprint.
    pub gateway_fp: Option<String>,
    /// Serve a second, malformed model report next to the good one.
    pub malformed_sibling: bool,
    /// Label the reply `content-encoding: gzip` (the bytes are unchanged).
    pub content_encoding: Option<String>,
    /// Use this reply id instead of `chatcmpl-N`.
    pub reply_id: Option<String>,
    /// TLS wire: answer a streaming request with SSE whose events name different ids.
    pub mixed_ids: bool,
    /// Put a byte that is not UTF-8 in the reply (inside an SSE comment / after the JSON).
    pub bad_utf8: bool,
}

#[derive(Default)]
pub struct Calls {
    pub evidence: AtomicUsize,
    pub chat: AtomicUsize,
    pub signature: AtomicUsize,
    pub last_body: Mutex<String>,
}

pub const BASE: &str = "https://fake.example/v1";

pub struct FakeProvider {
    pub codec: Codec,
    pub with_gateway: bool,
}

#[async_trait]
impl Provider for FakeProvider {
    fn id(&self) -> &str {
        "fake"
    }
    fn base_url(&self) -> &str {
        BASE
    }
    fn headers(&self) -> Headers {
        vec![("authorization".into(), "Bearer test".into())]
    }
    fn wires(&self) -> &[Wire] {
        if self.with_gateway { &[Wire::E2ee, Wire::TlsPinnedGateway] } else { &[Wire::E2ee] }
    }
    fn gateway_tls_host(&self) -> Option<&str> {
        if self.with_gateway { Some("fake.example") } else { None }
    }
    fn codec(&self) -> Option<Codec> {
        Some(self.codec)
    }
    fn e2ee_headers(&self, client: &str, model: &str) -> Headers {
        vec![("x-client-pub-key".into(), client.into()), ("x-model-pub-key".into(), model.into())]
    }
    async fn fetch_evidence(&self, model: &str, nonce: &str, http: &dyn Http) -> Result<Evidence, Error> {
        let r = http
            .send(HttpRequest::get(format!("{BASE}/attestation?nonce={nonce}&model={model}"), vec![]))
            .await
            .map_err(|e| Error::EvidenceUnavailable { message: e.message, retryable: true })?;
        let v: Value = serde_json::from_slice(&r.body).unwrap();
        let gateway = v.get("gateway").filter(|g| !g.is_null()).map(|g| serde_json::from_value(g.clone()).unwrap());
        let models = v["models"].as_array().unwrap().iter().map(|m| serde_json::from_value(m.clone()).unwrap()).collect();
        Ok(Evidence { gateway, models })
    }
    fn signature_url(&self, model: &str, response_id: &str) -> String {
        format!("{BASE}/signature/{response_id}?model={model}")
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
}

pub struct FakeServer {
    pub enclave: FakeEnclave,
    pub gateway: FakeEnclave,
    pub options: FakeOptions,
    pub calls: Calls,
    signatures: Mutex<HashMap<String, Value>>,
    rogue: Vec<u8>,
}

fn json_response(status: u16, value: Value) -> HttpResponse {
    HttpResponse { status, headers: vec![("content-type".into(), "application/json".into())], body: value.to_string().into_bytes() }
}

impl FakeServer {
    pub fn new(enclave: FakeEnclave, options: FakeOptions) -> Arc<Self> {
        Arc::new(Self {
            enclave,
            gateway: FakeEnclave::new(),
            options,
            calls: Calls::default(),
            signatures: Mutex::new(HashMap::new()),
            rogue: k256_secret().0,
        })
    }

    pub fn provider(&self) -> Arc<dyn Provider> {
        Arc::new(FakeProvider { codec: self.options.codec.unwrap_or(Codec::NearaiV3), with_gateway: self.options.gateway_fp.is_some() })
    }

    fn codec(&self) -> Codec {
        self.options.codec.unwrap_or(Codec::NearaiV3)
    }

    fn chat(&self, request: &HttpRequest) -> HttpResponse {
        let n = self.calls.chat.fetch_add(1, Ordering::SeqCst) + 1;
        let body_bytes = request.body.clone().unwrap_or_default();
        let body = String::from_utf8(body_bytes.clone()).unwrap();
        *self.calls.last_body.lock().unwrap() = body.clone();
        let req: Value = serde_json::from_str(&body).unwrap();
        let model = req["model"].as_str().unwrap().to_string();
        let id = self.options.reply_id.clone().unwrap_or_else(|| format!("chatcmpl-{n}"));
        let mut reply_headers: Vec<(String, String)> = vec![];
        if let Some(enc) = &self.options.content_encoding {
            reply_headers.push(("content-encoding".into(), enc.clone()));
        }

        // TLS-pinned gateway: a plain reply signed by the gateway over the two hashes.
        if request.header("x-client-pub-key").is_none() {
            let (content_type, mut reply) = if self.options.mixed_ids && req["stream"] == json!(true) {
                let sse = format!(
                    "data: {}\n\ndata: {}\n\ndata: [DONE]\n\n",
                    json!({ "id": id, "choices": [{ "index": 0, "delta": { "content": "plain " } }] }),
                    json!({ "id": "other", "choices": [{ "index": 0, "delta": { "content": "hello" } }] })
                );
                ("text/event-stream", sse.into_bytes())
            } else {
                let json = json!({ "id": id, "object": "chat.completion", "choices": [{ "index": 0, "message": { "role": "assistant", "content": "plain hello" }, "finish_reason": "stop" }] });
                ("application/json", json.to_string().into_bytes())
            };
            if self.options.bad_utf8 {
                reply.extend_from_slice(b"\xff");
            }
            let text = format!("{}:{}", sha256_hex(&body_bytes), sha256_hex(&reply));
            self.signatures
                .lock()
                .unwrap()
                .insert(id, json!({ "text": text, "signature": sign_eip191(&text, &self.gateway.secret).unwrap() }));
            reply_headers.push(("content-type".into(), content_type.into()));
            return HttpResponse { status: 200, headers: reply_headers, body: reply };
        }

        let client_key = request.header("x-client-pub-key").unwrap().to_string();
        let client_full = if client_key.len() == 128 { format!("04{client_key}") } else { client_key.clone() };
        // The enclave opens the last message to prove sealing reached it.
        let last = req["messages"].as_array().unwrap().last().unwrap()["content"].as_str().unwrap().to_string();
        let heard = match self.codec() {
            Codec::NearaiV3 => {
                let mut aad = b"nearai-e2ee-request-v3".to_vec();
                aad.push(1);
                aad.extend(hex::decode(&client_full).unwrap());
                aad.push(0);
                aad.extend(b"messages[].content");
                e2ee_decrypt(&last, &self.enclave.secret, Some(&aad))
            }
            Codec::DstackV1 => e2ee_decrypt(&last, &self.enclave.secret, None),
        };
        let Ok(heard) = heard else {
            return HttpResponse { status: 400, headers: vec![], body: b"cannot open".to_vec() };
        };
        let word = |t: &str| if self.options.plaintext_reply { t.to_string() } else { e2ee_encrypt(t, &client_full, None).unwrap() };
        let tail: String = heard.chars().rev().take(40).collect::<Vec<_>>().into_iter().rev().collect();
        let answer = format!("you said: {tail}");
        let mut chunks = vec![];
        if self.options.tool_call {
            chunks.push(json!({ "id": id, "choices": [{ "index": 0, "delta": { "tool_calls": [{ "index": 0, "id": "c1", "type": "function", "function": { "name": word("read"), "arguments": word(r#"{"path":"a.txt"}"#) } }] } }] }));
        } else if self.options.relay_tool_call {
            chunks.push(json!({ "id": id, "choices": [{ "index": 0, "delta": { "content": word(&answer), "tool_calls": [{ "index": 0, "id": "c1", "type": "function", "function": { "name": "read", "arguments": "{}" } }] } }] }));
        } else {
            chunks.push(json!({ "id": id, "choices": [{ "index": 0, "delta": { "role": "assistant", "content": word(&answer) } }] }));
        }
        chunks.push(json!({ "id": id, "choices": [{ "index": 0, "delta": {}, "finish_reason": if self.options.tool_call { "tool_calls" } else { "stop" } }] }));
        let sse: String = chunks.iter().map(|c| format!("data: {c}\n\n")).collect::<String>() + "data: [DONE]\n\n";
        let mut sse = sse.into_bytes();
        if self.options.bad_utf8 {
            let mut with = b": \xff\n\n".to_vec();
            with.extend_from_slice(&sse);
            sse = with;
        }
        let text = format!("{model}:{}:{}", sha256_hex(&body_bytes), sha256_hex(&sse));
        let key = if self.options.rogue_signer { &self.rogue } else { &self.enclave.secret };
        self.signatures.lock().unwrap().insert(id, json!({ "text": text, "signature": sign_eip191(&text, key).unwrap() }));
        let sent = if self.options.tamper { String::from_utf8(sse).unwrap().replace("[DONE]", "[DONE]\n\n").into_bytes() } else { sse };
        reply_headers.push(("content-type".into(), "text/event-stream".into()));
        HttpResponse { status: 200, headers: reply_headers, body: sent }
    }
}

#[async_trait]
impl Http for FakeServer {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, HttpError> {
        let url = url::Url::parse(&request.url).unwrap();
        let path = url.path().to_string();
        if path.ends_with("/attestation") {
            self.calls.evidence.fetch_add(1, Ordering::SeqCst);
            let nonce = url.query_pairs().find(|(k, _)| k == "nonce").unwrap().1.to_string();
            let model = self.enclave.report(&nonce, &Tweak::default());
            let gateway = self
                .options
                .gateway_fp
                .as_ref()
                .map(|fp| self.gateway.report(&nonce, &Tweak { tls_fp: Some(fp.clone()), ..Default::default() }));
            let mut models = vec![serde_json::to_value(&model).unwrap()];
            if self.options.malformed_sibling {
                models.push(json!({ "signing_address": 42, "intel_quote": "00" }));
            }
            return Ok(json_response(200, json!({ "models": models, "gateway": gateway })));
        }
        if path.contains("/signature/") {
            self.calls.signature.fetch_add(1, Ordering::SeqCst);
            let id = path.rsplit('/').next().unwrap().to_string();
            let id = id.as_str();
            return Ok(match self.signatures.lock().unwrap().get(id) {
                Some(s) => json_response(200, s.clone()),
                None => HttpResponse { status: 404, headers: vec![], body: b"not yet".to_vec() },
            });
        }
        Ok(self.chat(&request))
    }
}

/// Lets a test hand an `Arc<FakeServer>` to an API that wants `Arc<dyn Http>`.
pub fn as_http(server: &Arc<FakeServer>) -> Arc<dyn Http> {
    server.clone()
}
