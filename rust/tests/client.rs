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
    AllowRule, AttestMode, AttestedClient, Attestor, AttestorOptions, Binding, ClientOptions, Codec, MemoryPins, Receipt, SignatureMode,
    Wire,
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
    Setup { server, attestor: Attestor::new(options), receipts }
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
    let c = client(&s, ClientOptions { require: Some(Binding::Signer), ..fast() });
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
