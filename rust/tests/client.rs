//! The attested client against a fake enclave and provider (mirrors js/test/transport.test.ts).

mod common;

use common::{BASE, FakeEnclave, FakeOptions, FakeServer, StubVerifiers, as_http};
use serde_json::{Value, json};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tee_attest::http::Http;
use tee_attest::pins::{MeasurementPolicy, PinsSetting};
use tee_attest::{
    AllowRule, AttestMode, AttestedClient, Attestor, AttestorOptions, Binding, ClientOptions, Codec, MemoryPins, OnUnverified, Receipt,
    RequiredBinding, SignatureMode, Wire,
};

fn chat(content: &str) -> Value {
    json!({ "model": "m", "messages": [{ "role": "system", "content": "be brief" }, { "role": "user", "content": content }] })
}

struct Setup {
    server: Arc<FakeServer>,
    attestor: Attestor,
    receipts: Arc<Mutex<Vec<Receipt>>>,
}

fn setup_with(server: Arc<FakeServer>, verifiers: StubVerifiers, measurements: MeasurementPolicy) -> Setup {
    let receipts = Arc::new(Mutex::new(Vec::new()));
    let sink = receipts.clone();
    let mut options = AttestorOptions::new(Arc::new(verifiers));
    options.http = as_http(&server);
    options.measurements = measurements;
    options.on_receipt = Some(Arc::new(move |r: &Receipt| sink.lock().unwrap().push(r.clone())));
    Setup { server, attestor: Attestor::new(options).unwrap(), receipts }
}

fn setup(options: FakeOptions) -> Setup {
    setup_with(FakeServer::new(FakeEnclave::new(), options), StubVerifiers::new(), MeasurementPolicy::default())
}

fn fast() -> ClientOptions {
    ClientOptions { signature_waits: vec![Duration::from_millis(1), Duration::from_millis(1)], ..Default::default() }
}

fn client(s: &Setup, options: ClientOptions) -> AttestedClient {
    AttestedClient::new(s.attestor.clone(), s.server.provider(), options).unwrap()
}

fn codec_options(codec: Codec) -> FakeOptions {
    FakeOptions { codec: Some(codec), ..Default::default() }
}

const CODECS: [Codec; 2] = [Codec::NearaiV3, Codec::DstackV1];

#[tokio::test]
async fn seals_the_prompt_opens_the_reply_and_binds_it_by_signature() {
    for codec in CODECS {
        let s = setup(codec_options(codec));
        let c = client(&s, fast());
        let reply = c.chat_completions(chat("the secret is 42")).await.unwrap();
        let body = reply.json().unwrap();
        assert_eq!(body["object"], "chat.completion");
        assert!(body["choices"][0]["message"]["content"].as_str().unwrap().contains("the secret is 42"), "{codec:?}");
        assert!(!s.server.calls.last_body.lock().unwrap().contains("secret"), "{codec:?}: the prompt travelled readable");
        assert!(!s.server.calls.last_body.lock().unwrap().contains("be brief"));
        assert_eq!(reply.proof.as_ref().unwrap().binding, Binding::Exact, "{codec:?}");
        assert_eq!(c.last().unwrap().binding, Binding::Exact);
        assert_eq!(c.stats().exact, 1);
    }
}

#[tokio::test]
async fn a_streaming_caller_gets_opened_sse() {
    for codec in CODECS {
        let s = setup(codec_options(codec));
        let c = client(&s, fast());
        let reply = c.chat_completions_stream(chat("stream me")).await.unwrap();
        assert!(reply.body.starts_with("data: {"));
        assert!(reply.body.ends_with("data: [DONE]\n\n"));
        assert!(reply.body.contains("you said: stream me"));
        assert_eq!(reply.proof.unwrap().binding, Binding::Exact);
    }
}

#[tokio::test]
async fn refuses_a_reply_whose_bytes_were_changed_after_signing() {
    for codec in CODECS {
        let s = setup(FakeOptions { tamper: true, ..codec_options(codec) });
        let err = client(&s, fast()).chat_completions(chat("hi")).await.unwrap_err();
        assert_eq!(err.code(), "signature_mismatch", "{codec:?}: {err}");
    }
}

#[tokio::test]
async fn refuses_a_reply_signed_by_a_key_that_was_not_attested() {
    for codec in CODECS {
        let s = setup(FakeOptions { rogue_signer: true, ..codec_options(codec) });
        let err = client(&s, fast()).chat_completions(chat("hi")).await.unwrap_err();
        assert_eq!(err.code(), "signature_unavailable", "{codec:?}: {err}");
    }
}

#[tokio::test]
async fn refuses_unsealed_reply_text() {
    for codec in CODECS {
        let s = setup(FakeOptions { plaintext_reply: true, ..codec_options(codec) });
        let err = client(&s, fast()).chat_completions(chat("hi")).await.unwrap_err();
        assert_eq!(err.code(), "reply_unsealed", "{codec:?}: {err}");
    }
}

#[tokio::test]
async fn returns_tool_calls_the_model_made_inside_the_sealed_reply_over_v3() {
    let s = setup(FakeOptions { tool_call: true, ..codec_options(Codec::NearaiV3) });
    let c = client(&s, fast());
    let mut body = chat("read a.txt");
    body["tools"] =
        json!([{ "type": "function", "function": { "name": "read", "description": "read a file", "parameters": { "type": "object" } } }]);
    body["tool_choice"] = json!({ "type": "function", "function": { "name": "read" } });
    let reply = c.chat_completions(body).await.unwrap();
    let v = reply.json().unwrap();
    let call = &v["choices"][0]["message"]["tool_calls"][0];
    assert_eq!(call["function"]["name"], "read");
    assert_eq!(serde_json::from_str::<Value>(call["function"]["arguments"].as_str().unwrap()).unwrap(), json!({ "path": "a.txt" }));
    assert_eq!(v["choices"][0]["finish_reason"], "tool_calls");
    let sent = s.server.calls.last_body.lock().unwrap().clone();
    assert!(!sent.contains("read a file") && !sent.contains("\"read\""), "tool definitions travelled readable: {sent}");
    assert_eq!(reply.proof.unwrap().binding, Binding::Exact);
}

#[tokio::test]
async fn dstack_v1_refuses_requests_carrying_tools_and_sends_nothing() {
    let s = setup(codec_options(Codec::DstackV1));
    let c = client(&s, fast());
    let mut body = chat("read a.txt");
    body["tools"] = json!([{ "type": "function", "function": { "name": "read" } }]);
    assert_eq!(c.chat_completions(body).await.unwrap_err().code(), "unsupported_request");
    let mut body = chat("x");
    body["messages"] = json!([{ "role": "assistant", "content": null, "tool_calls": [{ "id": "1", "type": "function", "function": { "name": "read", "arguments": "{}" } }] }]);
    assert_eq!(c.chat_completions(body).await.unwrap_err().code(), "unsupported_request");
    assert_eq!(s.server.calls.chat.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn dstack_v1_refuses_a_tool_call_the_relay_wrote() {
    let s = setup(FakeOptions { relay_tool_call: true, ..codec_options(Codec::DstackV1) });
    let err = client(&s, fast()).chat_completions(chat("hi")).await.unwrap_err();
    assert_eq!(err.code(), "reply_unsealed");
}

#[tokio::test]
async fn attests_on_every_call_with_per_call_and_once_per_ttl_otherwise() {
    let s = setup(FakeOptions::default());
    let per_call = client(&s, ClientOptions { attest: AttestMode::PerCall, ..fast() });
    per_call.chat_completions(chat("one")).await.unwrap();
    per_call.chat_completions(chat("two")).await.unwrap();
    assert_eq!(s.server.calls.evidence.load(Ordering::SeqCst), 2);
    let cached = client(&s, ClientOptions { attest: AttestMode::Ttl(Duration::from_secs(60)), ..fast() });
    let (a, b) = tokio::join!(cached.chat_completions(chat("a")), cached.chat_completions(chat("b")));
    a.unwrap();
    b.unwrap();
    cached.chat_completions(chat("c")).await.unwrap();
    assert_eq!(s.server.calls.evidence.load(Ordering::SeqCst), 3, "concurrent callers share one attestation; the TTL reuses it");
    let attestations = s.receipts.lock().unwrap().iter().filter(|r| matches!(r, Receipt::Attestation { .. })).count();
    assert_eq!(attestations, 3);
}

#[tokio::test]
async fn pins_on_first_use_and_refuses_a_changed_deployment_until_accepted() {
    let pins = Arc::new(MemoryPins::new());
    let store = || MeasurementPolicy { pins: PinsSetting::Store(pins.clone()), ..Default::default() };
    let first = setup_with(FakeServer::new(FakeEnclave::new(), FakeOptions::default()), StubVerifiers::new(), store());
    first.attestor.attest(first.server.provider(), "m").await.unwrap();

    let changed = FakeServer::new(FakeEnclave::with_compose(r#"{"services":{"evil":{}}}"#), FakeOptions::default());
    let strict = setup_with(changed.clone(), StubVerifiers::new(), store());
    let err = strict.attestor.attest(changed.provider(), "m").await.unwrap_err();
    assert_eq!(err.code(), "measurements_changed", "{err}");
    assert!(err.failures().iter().all(|f| f.contains(": measurements: ")));

    let accepting = setup_with(changed.clone(), StubVerifiers::new(), MeasurementPolicy { accept_new: true, ..store() });
    accepting.attestor.attest(changed.provider(), "m").await.unwrap();
    strict.attestor.attest(changed.provider(), "m").await.unwrap();
    assert_eq!(pins.snapshot()["fake:model:m"].len(), 2);
}

#[tokio::test]
async fn enforces_an_allowlist() {
    let server = FakeServer::new(FakeEnclave::new(), FakeOptions::default());
    let allow = |mr_td: &str| MeasurementPolicy {
        pins: PinsSetting::Off,
        allow: Some(vec![AllowRule { mr_td: Some(mr_td.into()), ..Default::default() }]),
        ..Default::default()
    };
    let ok = setup_with(server.clone(), StubVerifiers::new(), allow(&"11".repeat(48)));
    ok.attestor.attest(server.provider(), "m").await.unwrap();
    let no = setup_with(server.clone(), StubVerifiers::new(), allow(&"22".repeat(48)));
    let err = no.attestor.attest(server.provider(), "m").await.unwrap_err();
    assert!(err.to_string().contains("allowlist"), "{err}");
}

#[tokio::test]
async fn sends_nothing_when_attestation_fails() {
    let server = FakeServer::new(FakeEnclave::new(), FakeOptions::default());
    let s = setup_with(server, StubVerifiers { gpu_fail: true, ..StubVerifiers::new() }, MeasurementPolicy::default());
    let err = client(&s, fast()).chat_completions(chat("the secret")).await.unwrap_err();
    assert_eq!(err.code(), "attestation_rejected");
    assert!(err.report().unwrap().contains("FAIL  gpu"));
    assert_eq!(s.server.calls.chat.load(Ordering::SeqCst), 0);
    let failed = s.receipts.lock().unwrap().iter().any(|r| matches!(r, Receipt::Attestation { ok: false, .. }));
    assert!(failed);
}

#[tokio::test]
async fn rejections_are_never_cached() {
    let server = FakeServer::new(FakeEnclave::new(), FakeOptions::default());
    let s = setup_with(server, StubVerifiers { gpu_fail: true, ..StubVerifiers::new() }, MeasurementPolicy::default());
    let c = client(&s, ClientOptions { attest: AttestMode::Ttl(Duration::from_secs(60)), ..fast() });
    assert!(c.chat_completions(chat("a")).await.is_err());
    assert!(c.chat_completions(chat("b")).await.is_err());
    assert_eq!(s.server.calls.evidence.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn background_mode_hands_the_reply_over_then_latches_shut_on_a_bad_signature() {
    let s = setup(FakeOptions { tamper: true, ..Default::default() });
    let c = client(&s, ClientOptions { signatures: SignatureMode::Background, ..fast() });
    let reply = c.chat_completions(chat("hi")).await.unwrap();
    assert!(reply.is_success());
    assert!(reply.proof.is_none());
    let stats = c.settle().await;
    assert_eq!(stats.signer, 1);
    assert!(s.receipts.lock().unwrap().iter().any(|r| matches!(r, Receipt::Reply { ok: false, .. })));
    assert_eq!(c.chat_completions(chat("again")).await.unwrap_err().code(), "transport_stopped");
}

#[tokio::test]
async fn signatures_off_skips_the_check() {
    let s = setup(FakeOptions { tamper: true, ..Default::default() });
    let c = client(&s, ClientOptions { signatures: SignatureMode::Off, ..fast() });
    c.chat_completions(chat("hi")).await.unwrap();
    assert_eq!(s.server.calls.signature.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn require_signer_accepts_a_reserialized_reply() {
    let s = setup(FakeOptions { tamper: true, ..Default::default() });
    let c = client(&s, ClientOptions { require: RequiredBinding::Signer, ..fast() });
    let reply = c.chat_completions(chat("hi")).await.unwrap();
    assert_eq!(reply.proof.unwrap().binding, Binding::Signer);
}

#[tokio::test]
async fn only_carries_chat_completions_to_the_attested_origin() {
    let s = setup(FakeOptions::default());
    let c = client(&s, fast());
    assert_eq!(c.post("https://elsewhere.example/v1/chat/completions", chat("x")).await.unwrap_err().code(), "unsupported_request");
    assert_eq!(c.post(&format!("{BASE}/embeddings"), chat("x")).await.unwrap_err().code(), "unsupported_request");
    assert_eq!(c.chat_completions(json!({ "messages": [] })).await.unwrap_err().code(), "unsupported_request");
    assert_eq!(s.server.calls.evidence.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn tls_pinned_gateway_pins_to_the_observed_key_and_checks_the_gateway_signature() {
    let fp = "cd".repeat(32);
    let server = FakeServer::new(FakeEnclave::new(), FakeOptions { gateway_fp: Some(fp.clone()), ..Default::default() });
    let s = setup_with(server.clone(), StubVerifiers { tls: Some(fp.clone()), ..StubVerifiers::new() }, MeasurementPolicy::default());
    let pinned_to = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen = pinned_to.clone();
    let transport = as_http(&server);
    let options = ClientOptions {
        wire: Some(Wire::TlsPinnedGateway),
        pinned_http: Some(Arc::new(move |spki: &str| {
            seen.lock().unwrap().push(spki.to_string());
            Ok::<Arc<dyn Http>, tee_attest::Error>(transport.clone())
        })),
        ..fast()
    };
    let c = client(&s, options);
    let reply = c.chat_completions(chat("plain over pinned TLS")).await.unwrap();
    assert_eq!(reply.json().unwrap()["choices"][0]["message"]["content"], "plain hello");
    let proof = reply.proof.unwrap();
    assert_eq!(proof.binding, Binding::Exact, "{}", proof.detail);
    assert!(proof.detail.contains("gateway"));
    assert_eq!(*pinned_to.lock().unwrap(), vec![fp.clone()]);
    // The prompt went as is (TLS protects it), with no E2EE headers.
    assert!(s.server.calls.last_body.lock().unwrap().contains("plain over pinned TLS"));
    let a = c.attestation().unwrap();
    assert_eq!(a.gateway.as_ref().unwrap().tls_spki_sha256.as_deref(), Some(fp.as_str()));
}

#[tokio::test]
async fn tls_pinned_gateway_is_refused_without_an_observed_key() {
    let fp = "cd".repeat(32);
    let server = FakeServer::new(FakeEnclave::new(), FakeOptions { gateway_fp: Some(fp), ..Default::default() });
    let s = setup_with(server, StubVerifiers::new(), MeasurementPolicy::default());
    let c = client(&s, ClientOptions { wire: Some(Wire::TlsPinnedGateway), ..fast() });
    assert_eq!(c.chat_completions(chat("x")).await.unwrap_err().code(), "unsupported_request");
    assert_eq!(s.server.calls.chat.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_provider_without_the_wire_is_refused_up_front() {
    let s = setup(FakeOptions::default());
    let err = AttestedClient::new(s.attestor.clone(), s.server.provider(), ClientOptions { wire: Some(Wire::TlsPinnedGateway), ..fast() })
        .err()
        .unwrap();
    assert_eq!(err.code(), "unsupported_request");
}

// ---- spec v2 ----

use std::sync::atomic::AtomicUsize;
use tee_attest::http::{HttpError, HttpRequest, HttpResponse};
use tokio::sync::{Semaphore, watch};

/// Holds the `hold` requests of one kind that come after the first `skip`, until released.
struct Gate {
    skip: AtomicUsize,
    hold: AtomicUsize,
    entered: watch::Sender<usize>,
    open: Semaphore,
}

/// Take one from the counter unless it is zero.
fn take_one(counter: &AtomicUsize) -> bool {
    let mut current = counter.load(Ordering::SeqCst);
    while current > 0 {
        match counter.compare_exchange(current, current - 1, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => return true,
            Err(seen) => current = seen,
        }
    }
    false
}

impl Gate {
    fn new(skip: usize, hold: usize) -> Arc<Self> {
        Arc::new(Self {
            skip: AtomicUsize::new(skip),
            hold: AtomicUsize::new(hold),
            entered: watch::Sender::new(0),
            open: Semaphore::new(0),
        })
    }
    async fn pass(&self) {
        if take_one(&self.skip) || !take_one(&self.hold) {
            return;
        }
        self.entered.send_modify(|n| *n += 1);
        self.open.acquire().await.unwrap().forget();
    }
    async fn wait_entered(&self, n: usize) {
        let _ = self.entered.subscribe().wait_for(|v| *v >= n).await;
    }
    fn release(&self) {
        self.open.add_permits(1);
    }
}

/// The fake server behind optional gates and failures.
#[derive(Default)]
struct Wrapped {
    inner: Option<Arc<FakeServer>>,
    evidence: Option<Arc<Gate>>,
    chat: Option<Arc<Gate>>,
    signature: Option<Arc<Gate>>,
    chat_error: Option<String>,
    evidence_error: bool,
}

#[async_trait::async_trait]
impl Http for Wrapped {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, HttpError> {
        let path = url::Url::parse(&request.url).unwrap().path().to_string();
        let (gate, is_chat, is_evidence) = if path.ends_with("/attestation") {
            (&self.evidence, false, true)
        } else if path.contains("/signature/") {
            (&self.signature, false, false)
        } else {
            (&self.chat, true, false)
        };
        if let Some(g) = gate {
            g.pass().await;
        }
        if is_evidence && self.evidence_error {
            return Err(HttpError::new("connection refused"));
        }
        if is_chat && let Some(e) = &self.chat_error {
            return Err(HttpError::new(e.clone()));
        }
        self.inner.as_ref().unwrap().send(request).await
    }
}

fn wrapped_setup(server: Arc<FakeServer>, wrapped: Wrapped, verifiers: StubVerifiers) -> (Setup, Arc<Wrapped>) {
    let wrapped = Arc::new(Wrapped { inner: Some(server.clone()), ..wrapped });
    let receipts = Arc::new(Mutex::new(Vec::new()));
    let sink = receipts.clone();
    let mut options = AttestorOptions::new(Arc::new(verifiers));
    options.http = wrapped.clone();
    options.on_receipt = Some(Arc::new(move |r: &Receipt| sink.lock().unwrap().push(r.clone())));
    (Setup { server, attestor: Attestor::new(options).unwrap(), receipts }, wrapped)
}

fn edited(edit: impl Fn(&mut Value)) -> Value {
    let mut body = chat("hello");
    edit(&mut body);
    body
}

#[tokio::test]
async fn request_shapes_a_codec_would_not_seal_are_refused_before_anything_is_sent() {
    let tool = json!([{ "type": "function", "function": { "name": "read" } }]);
    let common: Vec<Value> = vec![
        edited(|b| b["functions"] = tool.clone()),
        edited(|b| b["response_format"] = json!({ "type": "json_schema", "json_schema": { "schema": { "description": "secret" } } })),
        edited(|b| b["unknown"] = json!(1)),
        edited(|b| b["messages"][1]["content"] = json!(5)),
        edited(|b| b["messages"][1]["role"] = json!("robot")),
        edited(|b| b["messages"] = json!("not a list")),
    ];
    let v1_only: Vec<Value> = vec![
        edited(|b| b["tools"] = tool.clone()),
        edited(|b| b["tool_choice"] = json!("auto")),
        edited(|b| b["parallel_tool_calls"] = json!(true)),
        edited(|b| b["function_call"] = json!("auto")),
        edited(|b| b["messages"][1]["name"] = json!("bob")),
        edited(|b| b["messages"][1]["audio"] = json!({ "data": "x" })),
        edited(|b| b["messages"][1]["refusal"] = json!("x")),
        edited(|b| b["messages"] = json!([{ "role": "tool", "content": "x", "tool_call_id": "1" }])),
        edited(|b| b["messages"][1]["content"] = json!([{ "type": "image_url", "image_url": { "url": "x" } }])),
    ];
    let v3_only: Vec<Value> = vec![
        edited(|b| b["messages"][1]["reasoning_details"] = json!([])),
        edited(|b| b["messages"][1]["name"] = json!(5)),
        edited(|b| b["tools"] = json!([{ "type": "x", "function": { "name": "a" } }])),
        edited(|b| b["tools"] = json!([{ "type": "function", "function": { "name": "a", "examples": "secret" } }])),
        edited(|b| b["tool_choice"] = json!({ "type": "function" })),
        edited(|b| b["tool_choice"] = json!("sometimes")),
        edited(|b| b["function_call"] = json!({ "name": "a", "arguments": "secret" })),
        edited(|b| {
            b["messages"][1]["tool_calls"] =
                json!([{ "id": "1", "type": "function", "function": { "name": "a", "arguments": "{}", "x": "s" } }])
        }),
        edited(|b| b["messages"][1]["audio"] = json!({ "data": "x", "transcript": "secret" })),
    ];
    for (codec, only) in [(Codec::DstackV1, v1_only), (Codec::NearaiV3, v3_only)] {
        let s = setup(codec_options(codec));
        let c = client(&s, fast());
        for body in common.iter().chain(only.iter()) {
            let err = c.chat_completions(body.clone()).await.unwrap_err();
            assert_eq!(err.code(), "unsupported_request", "{codec:?}: {body}");
            assert!(err.to_string().contains('`'), "{codec:?}: the refusal names the field: {err}");
        }
        assert_eq!(s.server.calls.chat.load(Ordering::SeqCst), 0, "{codec:?}: a refused request reached the provider");
        assert_eq!(s.server.calls.evidence.load(Ordering::SeqCst), 0, "{codec:?}: a refused request still attested");
    }
    // The allowed shapes go through.
    let s = setup(codec_options(Codec::NearaiV3));
    let mut body = chat("x");
    body["response_format"] = json!({ "type": "json_object" });
    body["tool_choice"] = json!("required");
    body["tools"] = json!([{ "type": "function", "function": { "name": "a", "parameters": null, "strict": true } }]);
    client(&s, fast()).chat_completions(body).await.unwrap();
}

#[test]
fn nearai_v3_seals_a_present_null_parameters_as_json_text() {
    let (secret, public) = common::k256_secret();
    let body = json!({ "model": "m", "messages": [], "tools": [{ "type": "function", "function": { "name": "a", "parameters": null } }] });
    let sealed = Codec::NearaiV3.seal(&body, &public).unwrap();
    let parameters = sealed.body["tools"][0]["function"]["parameters"].as_str().unwrap().to_string();
    let mut aad = b"nearai-e2ee-request-v3".to_vec();
    aad.push(1);
    aad.extend(hex::decode(format!("04{}", sealed.client_public_key)).unwrap());
    aad.push(0);
    aad.extend(b"tools[].function.parameters");
    assert_eq!(tee_attest::crypto::e2ee_decrypt(&parameters, &secret, Some(&aad)).unwrap(), "null");
}

#[tokio::test]
async fn only_post_to_exactly_the_chat_completions_path_is_carried() {
    let s = setup(FakeOptions::default());
    let c = client(&s, fast());
    for url in [
        "https://fake.example/v10/chat/completions",
        "https://fake.example/v1/chat/completions/extra",
        "https://fake.example/v1/x/chat/completions",
        "https://fake.example/v1/chat/completions?x=1",
        "http://fake.example/v1/chat/completions",
        "https://fake.example:8443/v1/chat/completions",
    ] {
        assert_eq!(c.post(url, chat("x")).await.unwrap_err().code(), "unsupported_request", "{url}");
    }
    assert_eq!(s.server.calls.evidence.load(Ordering::SeqCst), 0);
    c.post(&format!("{BASE}/chat/completions"), chat("x")).await.unwrap();
}

#[tokio::test]
async fn the_tls_pinned_wire_needs_an_https_provider_url() {
    let s = setup(FakeOptions::default());
    let http_near: Arc<dyn tee_attest::Provider> = Arc::new(tee_attest::providers::near(None, Some("http://cloud-api.near.ai/v1".into())));
    let err =
        AttestedClient::new(s.attestor.clone(), http_near, ClientOptions { wire: Some(Wire::TlsPinnedGateway), ..fast() }).err().unwrap();
    assert_eq!(err.code(), "unsupported_request");
}

#[test]
fn options_are_validated_by_exact_value() {
    use std::str::FromStr;
    assert_eq!(SignatureMode::from_str("background").unwrap(), SignatureMode::Background);
    assert_eq!(RequiredBinding::from_str("signer").unwrap(), RequiredBinding::Signer);
    assert_eq!(OnUnverified::from_str("warn").unwrap(), OnUnverified::Warn);
    assert_eq!(Wire::from_str("tls-pinned-gateway").unwrap(), Wire::TlsPinnedGateway);
    for e in [
        SignatureMode::from_str("Await").err(),
        SignatureMode::from_str("none").err(),
        RequiredBinding::from_str("none").err(),
        RequiredBinding::from_str("Exact").err(),
        OnUnverified::from_str("Stop").err(),
        Wire::from_str("tls").err(),
    ] {
        assert_eq!(e.unwrap().code(), "unsupported_request");
    }
    assert_eq!(ClientOptions::default().require, RequiredBinding::Exact, "exact by default, for every provider");
}

#[tokio::test]
async fn an_unbound_observed_tls_key_rejects_the_attestation_and_writes_no_pins() {
    let pins = Arc::new(MemoryPins::new());
    let server = FakeServer::new(FakeEnclave::new(), FakeOptions { gateway_fp: Some("cd".repeat(32)), ..Default::default() });
    let s = setup_with(
        server.clone(),
        StubVerifiers { tls: Some("ef".repeat(32)), ..StubVerifiers::new() },
        MeasurementPolicy { pins: PinsSetting::Store(pins.clone()), ..Default::default() },
    );
    let err = s.attestor.attest(server.provider(), "m").await.unwrap_err();
    assert_eq!(err.code(), "attestation_rejected");
    assert!(err.failures().iter().any(|f| f.contains("tls-observed")), "{err}");
    assert!(pins.snapshot().is_empty(), "a rejected attestation wrote pins");
}

#[tokio::test]
async fn a_compressed_reply_gets_binding_none_without_a_signature_lookup() {
    for codec in [None, Some(Codec::NearaiV3)] {
        let fp = "cd".repeat(32);
        let tls = codec.is_none();
        let options =
            FakeOptions { codec, content_encoding: Some("gzip".into()), gateway_fp: tls.then(|| fp.clone()), ..Default::default() };
        let server = FakeServer::new(FakeEnclave::new(), options);
        let s = setup_with(
            server.clone(),
            StubVerifiers { tls: tls.then(|| fp.clone()), ..StubVerifiers::new() },
            MeasurementPolicy::default(),
        );
        let transport = as_http(&server);
        let wire = if tls { Wire::TlsPinnedGateway } else { Wire::E2ee };
        let pinned: tee_attest::client::PinnedFactory = Arc::new(move |_: &str| Ok(transport.clone()));
        let c = client(&s, ClientOptions { wire: Some(wire), pinned_http: Some(pinned), ..fast() });
        let err = c.chat_completions(chat("x")).await.unwrap_err();
        assert_eq!(err.code(), "signature_unavailable", "{wire:?}: {err}");
        assert!(c.last().unwrap().detail.contains("compressed"));
        assert_eq!(s.server.calls.signature.load(Ordering::SeqCst), 0);
    }
    let s = setup(FakeOptions { content_encoding: Some("gzip".into()), ..Default::default() });
    let err = client(&s, ClientOptions { signatures: SignatureMode::Off, ..fast() }).chat_completions(chat("x")).await.unwrap_err();
    assert_eq!(err.code(), "reply_unsealed");
}

#[tokio::test]
async fn an_empty_reply_id_gets_binding_none_without_polling() {
    let s = setup(FakeOptions { reply_id: Some(String::new()), ..Default::default() });
    let err = client(&s, fast()).chat_completions(chat("x")).await.unwrap_err();
    assert_eq!(err.code(), "signature_unavailable", "{err}");
    assert_eq!(s.server.calls.signature.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn the_tls_wire_refuses_mixed_sse_ids_and_invalid_utf8_whatever_the_signature_mode() {
    let fp = "cd".repeat(32);
    for (mixed, bad_utf8) in [(true, false), (false, true)] {
        let options = FakeOptions { gateway_fp: Some(fp.clone()), mixed_ids: mixed, bad_utf8, ..Default::default() };
        let server = FakeServer::new(FakeEnclave::new(), options);
        let s = setup_with(server.clone(), StubVerifiers { tls: Some(fp.clone()), ..StubVerifiers::new() }, MeasurementPolicy::default());
        let transport = as_http(&server);
        let pinned: tee_attest::client::PinnedFactory = Arc::new(move |_: &str| Ok(transport.clone()));
        for signatures in [SignatureMode::Off, SignatureMode::Await] {
            let c =
                client(&s, ClientOptions { wire: Some(Wire::TlsPinnedGateway), pinned_http: Some(pinned.clone()), signatures, ..fast() });
            let err = c.chat_completions_stream(chat("x")).await.unwrap_err();
            assert_eq!(err.code(), "reply_unsealed", "mixed {mixed} utf8 {bad_utf8} {signatures:?}: {err}");
        }
    }
    // And on the e2ee wire, a reply that is not UTF-8 is refused.
    let s = setup(FakeOptions { bad_utf8: true, ..Default::default() });
    assert_eq!(client(&s, fast()).chat_completions(chat("x")).await.unwrap_err().code(), "reply_unsealed");
}

#[tokio::test]
async fn inference_transport_failures_are_network_errors_and_a_pin_mismatch_is_terminal() {
    let server = FakeServer::new(FakeEnclave::new(), FakeOptions::default());
    let (s, _) = wrapped_setup(server, Wrapped { chat_error: Some("connection reset".into()), ..Default::default() }, StubVerifiers::new());
    let err = client(&s, fast()).chat_completions(chat("x")).await.unwrap_err();
    assert_eq!((err.code(), err.retryable()), ("network_error", true));
    assert_eq!(std::error::Error::source(&err).unwrap().to_string(), "connection reset");

    let fp = "cd".repeat(32);
    let server = FakeServer::new(FakeEnclave::new(), FakeOptions { gateway_fp: Some(fp.clone()), ..Default::default() });
    let s = setup_with(server.clone(), StubVerifiers { tls: Some(fp), ..StubVerifiers::new() }, MeasurementPolicy::default());
    let failing: Arc<dyn Http> = Arc::new(Wrapped {
        inner: Some(server),
        chat_error: Some("invalid peer certificate: TLS_PIN_MISMATCH: the key is not the attested one".into()),
        ..Default::default()
    });
    let pinned: tee_attest::client::PinnedFactory = Arc::new(move |_: &str| Ok(failing.clone()));
    let c = client(&s, ClientOptions { wire: Some(Wire::TlsPinnedGateway), pinned_http: Some(pinned), ..fast() });
    let err = c.chat_completions(chat("x")).await.unwrap_err();
    assert_eq!((err.code(), err.retryable()), ("network_error", false), "{err}");
    assert!(err.to_string().contains("TLS_PIN_MISMATCH"));
}

#[tokio::test]
async fn one_malformed_replica_does_not_abort_its_siblings() {
    let s = setup(FakeOptions { malformed_sibling: true, ..Default::default() });
    let a = s.attestor.attest(s.server.provider(), "m").await.unwrap();
    assert_eq!(a.models.len(), 2);
    assert_eq!(a.trusted.len(), 1);
    assert!(a.models[1].checks[0].detail.starts_with("evidence_malformed"), "{:?}", a.models[1].checks);
}

#[tokio::test]
async fn every_attempt_emits_one_receipt_including_errors() {
    let server = FakeServer::new(FakeEnclave::new(), FakeOptions::default());
    let (s, _) = wrapped_setup(server.clone(), Wrapped { evidence_error: true, ..Default::default() }, StubVerifiers::new());
    let err = s.attestor.attest(server.provider(), "m").await.unwrap_err();
    assert_eq!(err.code(), "evidence_unavailable");
    let receipts = s.receipts.lock().unwrap().clone();
    assert_eq!(receipts.len(), 1);
    let Receipt::Attestation { ok, failures, .. } = &receipts[0] else { panic!("not an attestation receipt") };
    assert!(!ok && failures[0].starts_with("evidence_unavailable: "), "{failures:?}");

    let s = setup_with(
        server.clone(),
        StubVerifiers { quote: common::QuoteBehaviour::Unavailable, ..StubVerifiers::new() },
        MeasurementPolicy::default(),
    );
    assert_eq!(s.attestor.attest(server.provider(), "m").await.unwrap_err().code(), "verifier_unavailable");
    let receipts = s.receipts.lock().unwrap().clone();
    assert!(
        matches!(&receipts[..], [Receipt::Attestation { ok: false, failures, .. }] if failures[0].starts_with("verifier_unavailable: "))
    );
}

#[tokio::test]
async fn measurements_changed_is_decided_from_check_names_not_text() {
    let server = FakeServer::new(FakeEnclave::new(), FakeOptions::default());
    let verifiers = StubVerifiers { gpu_fail: true, gpu_detail: Some("x: measurements: y".into()), ..StubVerifiers::new() };
    let s = setup_with(server.clone(), verifiers, MeasurementPolicy::default());
    assert_eq!(s.attestor.attest(server.provider(), "m").await.unwrap_err().code(), "attestation_rejected");
}

#[tokio::test]
async fn an_explicit_zero_ttl_never_reuses_a_finished_attestation() {
    let s = setup(FakeOptions::default());
    let c = client(&s, ClientOptions { attest: AttestMode::Ttl(Duration::ZERO), ..fast() });
    c.chat_completions(chat("a")).await.unwrap();
    c.chat_completions(chat("b")).await.unwrap();
    assert_eq!(s.server.calls.evidence.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn a_flight_finishes_and_is_cached_when_every_waiter_cancels() {
    let gate = Gate::new(0, 1);
    let server = FakeServer::new(FakeEnclave::new(), FakeOptions::default());
    let (s, _) = wrapped_setup(server.clone(), Wrapped { evidence: Some(gate.clone()), ..Default::default() }, StubVerifiers::new());
    let (attestor, provider) = (s.attestor.clone(), server.provider());
    let waiter = tokio::spawn(async move { attestor.attest_cached(provider, "m", Duration::from_secs(60)).await });
    gate.wait_entered(1).await;
    waiter.abort();
    gate.release();
    for _ in 0..200 {
        if !s.receipts.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(s.receipts.lock().unwrap().len(), 1, "the flight did not finish on its own");
    s.attestor.attest_cached(server.provider(), "m", Duration::from_secs(60)).await.unwrap();
    assert_eq!(server.calls.evidence.load(Ordering::SeqCst), 1, "the orphaned flight's result was not cached");
}

#[tokio::test]
async fn a_flight_started_before_invalidate_answers_but_is_not_cached() {
    let gate = Gate::new(0, 1);
    let server = FakeServer::new(FakeEnclave::new(), FakeOptions::default());
    let (s, _) = wrapped_setup(server.clone(), Wrapped { evidence: Some(gate.clone()), ..Default::default() }, StubVerifiers::new());
    let (attestor, provider) = (s.attestor.clone(), server.provider());
    let waiter = tokio::spawn(async move { attestor.attest_cached(provider, "m", Duration::from_secs(60)).await });
    gate.wait_entered(1).await;
    s.attestor.invalidate(None, None);
    gate.release();
    waiter.await.unwrap().unwrap();
    s.attestor.attest_cached(server.provider(), "m", Duration::from_secs(60)).await.unwrap();
    assert_eq!(server.calls.evidence.load(Ordering::SeqCst), 2, "an invalidated flight repopulated the cache");
}

#[tokio::test]
async fn the_latch_is_rechecked_right_before_dispatch() {
    let signature = Gate::new(0, 1);
    let evidence = Gate::new(1, 1);
    let server = FakeServer::new(FakeEnclave::new(), FakeOptions { tamper: true, ..Default::default() });
    let wrapped = Wrapped { signature: Some(signature.clone()), evidence: Some(evidence.clone()), ..Default::default() };
    let (s, _) = wrapped_setup(server.clone(), wrapped, StubVerifiers::new());
    let c = Arc::new(client(&s, ClientOptions { attest: AttestMode::PerCall, signatures: SignatureMode::Background, ..fast() }));
    c.chat_completions(chat("first")).await.unwrap();
    let second = {
        let c = c.clone();
        tokio::spawn(async move { c.chat_completions(chat("second")).await })
    };
    evidence.wait_entered(1).await; // admitted: past the first latch check, now attesting
    signature.release(); // the first reply's check fails and latches the client
    c.settle().await;
    evidence.release();
    assert_eq!(second.await.unwrap().unwrap_err().code(), "transport_stopped");
    assert_eq!(server.calls.chat.load(Ordering::SeqCst), 1, "a request went out after the latch closed");
}

#[tokio::test]
async fn settle_waits_for_a_check_tracked_from_dispatch() {
    let gate = Gate::new(0, 1);
    let server = FakeServer::new(FakeEnclave::new(), FakeOptions::default());
    let (s, _) = wrapped_setup(server, Wrapped { chat: Some(gate.clone()), ..Default::default() }, StubVerifiers::new());
    let c = Arc::new(client(&s, ClientOptions { signatures: SignatureMode::Background, ..fast() }));
    let call = {
        let c = c.clone();
        tokio::spawn(async move { c.chat_completions(chat("x")).await })
    };
    gate.wait_entered(1).await;
    let settle = {
        let c = c.clone();
        tokio::spawn(async move { c.settle().await })
    };
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!settle.is_finished(), "settle returned while a dispatched request was unread");
    gate.release();
    call.await.unwrap().unwrap();
    assert_eq!(settle.await.unwrap().exact, 1);
}

#[tokio::test]
async fn a_reply_not_read_by_the_deadline_ends_its_check_as_incomplete() {
    let gate = Gate::new(0, 1);
    let server = FakeServer::new(FakeEnclave::new(), FakeOptions::default());
    let (s, _) = wrapped_setup(server, Wrapped { chat: Some(gate.clone()), ..Default::default() }, StubVerifiers::new());
    let c = client(&s, ClientOptions { signatures: SignatureMode::Background, read_deadline: Duration::from_millis(50), ..fast() });
    let err = c.chat_completions(chat("x")).await.unwrap_err();
    assert_eq!(err.code(), "network_error");
    let stats = c.settle().await;
    assert_eq!(stats.none, 1);
    assert!(c.last().unwrap().detail.contains("incomplete"));
    assert_eq!(c.chat_completions(chat("again")).await.unwrap_err().code(), "transport_stopped");
    gate.release();
}

#[tokio::test]
async fn on_unverified_warn_keeps_the_client_open() {
    let s = setup(FakeOptions { tamper: true, ..Default::default() });
    let c = client(&s, ClientOptions { signatures: SignatureMode::Background, on_unverified: OnUnverified::Warn, ..fast() });
    c.chat_completions(chat("hi")).await.unwrap();
    assert_eq!(c.settle().await.signer, 1);
    c.chat_completions(chat("again")).await.unwrap();
}
