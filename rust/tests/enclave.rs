//! Checks on a fake enclave (mirrors js/test/enclave.test.ts), SSE helpers, pins and error codes.

mod common;

use common::{FakeEnclave, QuoteBehaviour, StubVerifiers, Tweak};
use serde_json::json;
use tee_attest::pins::{AllowRule, FilePins, MeasurementPolicy, PinStore, judge_measurements};
use tee_attest::sse::{aggregate_sse, asks_for_tool, read_reply};
use tee_attest::{CheckName, EnclaveContext, Error, Measurements, Policy, Role, verify_enclave};

fn nonce() -> String {
    "ab".repeat(32)
}

fn ctx() -> EnclaveContext {
    EnclaveContext { role: Role::Model, nonce: nonce(), tls_host: None }
}

#[tokio::test]
async fn a_good_enclave_passes_every_check() {
    let enclave = FakeEnclave::new();
    let e = verify_enclave(&enclave.report(&nonce(), &Tweak::default()), &ctx(), &StubVerifiers::new(), &Policy::default()).await.unwrap();
    assert!(e.checks.iter().all(|c| c.ok), "{:?}", e.checks);
    assert!(e.ok);
    assert_eq!(e.signing_public_key.as_deref(), Some(enclave.public_key.as_str()));
    assert_eq!(e.measurements.compose_hash, enclave.compose_hash());
    assert_eq!(e.measurements.app_id, "aa".repeat(20));
}

#[tokio::test]
async fn a_swapped_encryption_key_fails_key_binding() {
    let mut report = FakeEnclave::new().report(&nonce(), &Tweak::default());
    report.signing_public_key = Some(FakeEnclave::new().public_key);
    let e = verify_enclave(&report, &ctx(), &StubVerifiers::new(), &Policy::default()).await.unwrap();
    assert!(!e.check(CheckName::KeyBinding).unwrap().ok);
    assert!(!e.ok);
}

#[tokio::test]
async fn debug_enclaves_and_stale_tcb_are_refused() {
    let enclave = FakeEnclave::new();
    let v = StubVerifiers::new();
    let debug = verify_enclave(&enclave.report(&nonce(), &Tweak { debug: true, ..Default::default() }), &ctx(), &v, &Policy::default())
        .await
        .unwrap();
    assert!(!debug.check(CheckName::NoDebug).unwrap().ok);
    let old_report = enclave.report(&nonce(), &Tweak { tcb_status: Some("OutOfDate".into()), ..Default::default() });
    let old = verify_enclave(&old_report, &ctx(), &v, &Policy::default()).await.unwrap();
    assert!(!old.ok);
    let policy = Policy { allowed_tcb_statuses: vec!["UpToDate".into(), "OutOfDate".into()], ..Default::default() };
    assert!(verify_enclave(&old_report, &ctx(), &v, &policy).await.unwrap().ok);
}

#[tokio::test]
async fn gpu_evidence_is_required_unless_policy_says_otherwise() {
    let mut report = FakeEnclave::new().report(&nonce(), &Tweak::default());
    report.nvidia_payload = None;
    let v = StubVerifiers::new();
    assert!(!verify_enclave(&report, &ctx(), &v, &Policy::default()).await.unwrap().ok);
    assert!(verify_enclave(&report, &ctx(), &v, &Policy { require_gpu: false, ..Default::default() }).await.unwrap().ok);
    let optional =
        verify_enclave(&report, &ctx(), &v, &Policy { optional_checks: vec![CheckName::Gpu], ..Default::default() }).await.unwrap();
    assert!(optional.ok);
    let gpu = optional.check(CheckName::Gpu).unwrap();
    assert!(!gpu.ok && gpu.optional);
}

#[tokio::test]
async fn a_bad_quote_is_a_failed_check_and_unreachable_collateral_an_error() {
    let report = FakeEnclave::new().report(&nonce(), &Tweak::default());
    let bad = verify_enclave(&report, &ctx(), &StubVerifiers { quote: QuoteBehaviour::Bad, ..StubVerifiers::new() }, &Policy::default())
        .await
        .unwrap();
    assert_eq!(bad.checks.len(), 1);
    assert_eq!(bad.checks[0].name, CheckName::Quote);
    assert!(!bad.checks[0].ok);
    let err =
        verify_enclave(&report, &ctx(), &StubVerifiers { quote: QuoteBehaviour::Unavailable, ..StubVerifiers::new() }, &Policy::default())
            .await
            .unwrap_err();
    assert_eq!(err.code(), "verifier_unavailable");
    assert!(err.retryable());
}

#[tokio::test]
async fn a_replayed_report_under_another_nonce_fails() {
    let report = FakeEnclave::new().report(&"cd".repeat(32), &Tweak::default());
    let e = verify_enclave(&report, &ctx(), &StubVerifiers::new(), &Policy::default()).await.unwrap();
    assert!(!e.check(CheckName::Nonce).unwrap().ok);
    assert!(!e.check(CheckName::Gpu).unwrap().ok);
}

#[tokio::test]
async fn a_tls_bound_gateway_needs_the_observed_key() {
    let gw = FakeEnclave::new();
    let fp = "cd".repeat(32);
    let report = gw.report(&nonce(), &Tweak { tls_fp: Some(fp.clone()), ..Default::default() });
    let gctx = EnclaveContext { role: Role::Gateway, nonce: nonce(), tls_host: Some("gw.example".into()) };
    let seen =
        verify_enclave(&report, &gctx, &StubVerifiers { tls: Some(fp.clone()), ..StubVerifiers::new() }, &Policy::default()).await.unwrap();
    assert!(seen.ok, "{:?}", seen.checks);
    assert_eq!(seen.tls_spki_sha256.as_deref(), Some(fp.as_str()));
    assert!(seen.check(CheckName::KeyBinding).is_none());
    // Without observation (a page): binding falls back to the claim, tls-observed fails.
    let unseen = verify_enclave(&report, &gctx, &StubVerifiers::new(), &Policy::default()).await.unwrap();
    assert!(unseen.check(CheckName::SignerBinding).unwrap().ok);
    assert!(!unseen.check(CheckName::TlsObserved).unwrap().ok);
    // An E2EE caller does not ask for tls-observed.
    let e2ee = EnclaveContext { role: Role::Gateway, nonce: nonce(), tls_host: None };
    let plain = verify_enclave(&report, &e2ee, &StubVerifiers::new(), &Policy::default()).await.unwrap();
    assert!(plain.ok && plain.check(CheckName::TlsObserved).is_none());
}

#[test]
fn sse_reader_refuses_mixed_ids_and_data_after_done() {
    let ok = read_reply("data: {\"id\":\"a\"}\n\ndata: {\"id\":\"a\"}\n\ndata: [DONE]\n\n").unwrap();
    assert_eq!(ok.id.as_deref(), Some("a"));
    assert_eq!(ok.events.len(), 3);
    assert_eq!(read_reply("data: {\"id\":\"a\"}\n\ndata: {\"id\":\"b\"}\n\n").unwrap_err().code(), "reply_unsealed");
    assert_eq!(read_reply("data: [DONE]\n\ndata: {}\n\n").unwrap_err().code(), "reply_unsealed");
    assert_eq!(read_reply("data: nope\n\n").unwrap_err().code(), "reply_unsealed");
    // CRLF, comments and multi-line data.
    let r = read_reply(": hi\r\ndata: {\"id\":\r\ndata: \"x\"}\r\n\r\n").unwrap();
    assert_eq!(r.id.as_deref(), Some("x"));
}

#[test]
fn sse_aggregates_into_one_completion() {
    let sse = concat!(
        "data: {\"id\":\"c\",\"model\":\"m\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"he\"}}]}\n\n",
        "data: {\"id\":\"c\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"llo\",\"tool_calls\":[{\"index\":0,\"id\":\"t\",\"function\":{\"name\":\"re\",\"arguments\":\"{\"}}]}}]}\n\n",
        "data: {\"id\":\"c\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"name\":\"ad\",\"arguments\":\"}\"}}]},\"finish_reason\":\"tool_calls\"}],\"usage\":{\"total_tokens\":3}}\n\n",
        "data: [DONE]\n\n"
    );
    let v = aggregate_sse(sse).unwrap();
    assert_eq!(v["object"], "chat.completion");
    assert_eq!(v["id"], "c");
    assert_eq!(v["model"], "m");
    assert_eq!(v["choices"][0]["message"]["content"], "hello");
    assert_eq!(
        v["choices"][0]["message"]["tool_calls"][0],
        json!({ "id": "t", "type": "function", "function": { "name": "read", "arguments": "{}" } })
    );
    assert_eq!(v["choices"][0]["finish_reason"], "tool_calls");
    assert_eq!(v["usage"]["total_tokens"], 3);
}

#[test]
fn asks_for_tool_finds_nested_calls() {
    assert!(!asks_for_tool(&json!({ "choices": [{ "delta": { "content": "x", "tool_calls": [] } }] })));
    assert!(asks_for_tool(&json!({ "choices": [{ "delta": { "tool_calls": [{}] } }] })));
    assert!(asks_for_tool(&json!({ "a": { "function_call": { "name": "x" } } })));
}

fn m(compose: &str) -> Measurements {
    Measurements { mr_td: "11".repeat(48), compose_hash: compose.into(), os_image_hash: "bb".into(), app_id: String::new() }
}

#[tokio::test]
async fn file_pins_persist_and_refuse_a_corrupt_file() {
    let dir = std::env::temp_dir().join(format!("tee-attest-test-{}", tee_attest::crypto::fresh_nonce()));
    let path = dir.join("pins.json");
    let store = FilePins::new(&path);
    let policy = MeasurementPolicy::default();
    let first = judge_measurements(&policy, Some(&store), "p", "m", &[(Role::Model, m("aa"))]).await.unwrap();
    assert!(first[0].ok && first[0].detail.contains("first use"));
    let again = FilePins::new(&path);
    let pinned = again.get("p:model:m").await.unwrap().unwrap();
    assert_eq!(pinned[0].compose_hash, "aa");
    let changed = judge_measurements(&policy, Some(&again), "p", "m", &[(Role::Model, m("bb"))]).await.unwrap();
    assert!(!changed[0].ok);
    // The file uses SPEC §6 snake_case.
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains("\"compose_hash\": \"aa\"") && text.contains("pinned_at"));
    std::fs::write(&path, "{ not json").unwrap();
    assert!(FilePins::new(&path).get("p:model:m").await.is_err());
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn pins_are_written_only_when_every_enclave_passes_and_decide_has_the_final_say() {
    let store = tee_attest::MemoryPins::new();
    let allow =
        MeasurementPolicy { allow: Some(vec![AllowRule { compose_hash: Some("aa".into()), ..Default::default() }]), ..Default::default() };
    let v = judge_measurements(&allow, Some(&store), "p", "m", &[(Role::Model, m("aa")), (Role::Model, m("zz"))]).await.unwrap();
    assert!(v[0].ok && !v[1].ok);
    assert!(store.snapshot().is_empty(), "no pins written when one enclave failed");
    let refusing = MeasurementPolicy::default().decide_with(|input| input.role == Role::Gateway);
    let v = judge_measurements(&refusing, None, "p", "m", &[(Role::Model, m("aa"))]).await.unwrap();
    assert!(!v[0].ok && v[0].detail.contains("callback"));
}

#[test]
fn error_codes_are_the_spec_strings() {
    let cases: Vec<(Error, &str, bool)> = vec![
        (Error::EvidenceUnavailable { message: "x".into(), retryable: true }, "evidence_unavailable", true),
        (Error::EvidenceMalformed("x".into()), "evidence_malformed", false),
        (Error::VerifierUnavailable("x".into()), "verifier_unavailable", true),
        (
            Error::AttestationRejected { provider: "p".into(), model: "m".into(), failures: vec![], report: String::new() },
            "attestation_rejected",
            false,
        ),
        (
            Error::MeasurementsChanged { provider: "p".into(), model: "m".into(), failures: vec![], report: String::new() },
            "measurements_changed",
            false,
        ),
        (Error::SignatureUnavailable("x".into()), "signature_unavailable", false),
        (Error::SignatureMismatch("x".into()), "signature_mismatch", false),
        (Error::E2eeFailed("x".into()), "e2ee_failed", false),
        (Error::ReplyUnsealed("x".into()), "reply_unsealed", false),
        (Error::TransportStopped("x".into()), "transport_stopped", false),
        (Error::UnsupportedRequest("x".into()), "unsupported_request", false),
    ];
    for (e, code, retryable) in cases {
        assert_eq!(e.code(), code);
        assert_eq!(e.retryable(), retryable, "{code}");
    }
}
