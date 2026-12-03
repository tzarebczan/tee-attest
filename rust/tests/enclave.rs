//! Checks on a fake enclave (mirrors js/test/enclave.test.ts), SSE helpers, pins and error codes.

mod common;

use common::{FakeEnclave, QuoteBehaviour, StubVerifiers, Tweak};
use serde_json::json;
use tee_attest::http::HttpError;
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
        (Error::Network { message: "x".into(), cause: HttpError::new("connection reset") }, "network_error", true),
        (
            Error::Network { message: "x".into(), cause: HttpError::new("invalid peer certificate: TLS_PIN_MISMATCH: the key is not") },
            "network_error",
            false,
        ),
    ];
    for (e, code, retryable) in cases {
        assert_eq!(e.code(), code);
        assert_eq!(e.retryable(), retryable, "{code}");
    }
    let e = Error::Network { message: "the request could not be carried".into(), cause: HttpError::new("dns failed") };
    assert_eq!(std::error::Error::source(&e).unwrap().to_string(), "dns failed", "the transport error is kept as the cause");
}

// ---- spec v2 ----

#[tokio::test]
async fn trust_anchors_cannot_be_optional() {
    let report = FakeEnclave::new().report(&nonce(), &Tweak::default());
    let anchors = [
        CheckName::Quote,
        CheckName::NoDebug,
        CheckName::Nonce,
        CheckName::SignerBinding,
        CheckName::KeyBinding,
        CheckName::TlsObserved,
        CheckName::Measurements,
    ];
    for name in anchors {
        let policy = Policy { optional_checks: vec![name], ..Default::default() };
        assert_eq!(policy.validate().unwrap_err().code(), "unsupported_request", "{name}");
        let err = verify_enclave(&report, &ctx(), &StubVerifiers::new(), &policy).await.unwrap_err();
        assert_eq!(err.code(), "unsupported_request", "{name}");
        let mut options = tee_attest::AttestorOptions::new(std::sync::Arc::new(StubVerifiers::new()));
        options.policy = policy;
        assert_eq!(tee_attest::Attestor::new(options).err().unwrap().code(), "unsupported_request", "{name}");
    }
    for name in [CheckName::Tcb, CheckName::Rtmr3, CheckName::Compose, CheckName::Gpu] {
        assert!(Policy { optional_checks: vec![name], ..Default::default() }.validate().is_ok(), "{name}");
    }
    assert!(Policy { allowed_tcb_statuses: vec![], ..Default::default() }.validate().is_err());
}

#[tokio::test]
async fn tls_observed_passes_only_for_the_bound_key_and_only_then_is_the_pin() {
    let gw = FakeEnclave::new();
    let fp = "cd".repeat(32);
    let report = gw.report(&nonce(), &Tweak { tls_fp: Some(fp.clone()), ..Default::default() });
    let gctx = EnclaveContext { role: Role::Gateway, nonce: nonce(), tls_host: Some("gw.example".into()) };
    // Observed and bound.
    let bound = verify_enclave(&report, &gctx, &StubVerifiers { tls: Some(fp.to_uppercase()), ..StubVerifiers::new() }, &Policy::default())
        .await
        .unwrap();
    assert!(bound.check(CheckName::TlsObserved).unwrap().ok);
    assert_eq!(bound.tls_spki_sha256.as_deref(), Some(fp.as_str()));
    // Observed but not the key the quote binds: no pass, no pin.
    let other = "ef".repeat(32);
    let unbound =
        verify_enclave(&report, &gctx, &StubVerifiers { tls: Some(other), ..StubVerifiers::new() }, &Policy::default()).await.unwrap();
    let check = unbound.check(CheckName::TlsObserved).unwrap();
    assert!(!check.ok && check.detail.contains("does not bind"), "{}", check.detail);
    assert!(unbound.tls_spki_sha256.is_none());
    assert!(!unbound.ok);
}

#[tokio::test]
async fn measurements_are_measured_values_only() {
    let v = StubVerifiers::new();
    // The log has no os-image-hash event: the report's info.os_image_hash claim never fills it.
    let no_os = FakeEnclave::without_os_image();
    let e = verify_enclave(&no_os.report(&nonce(), &Tweak::default()), &ctx(), &v, &Policy::default()).await.unwrap();
    assert!(e.ok, "{:?}", e.checks);
    assert_eq!(e.measurements.os_image_hash, "");
    assert_eq!(e.measurements.app_id, "aa".repeat(20));
    // An allowlist naming only the OS image cannot be satisfied by the claim.
    let allow = MeasurementPolicy {
        allow: Some(vec![AllowRule { os_image_hash: Some("bb".repeat(32)), ..Default::default() }]),
        pins: tee_attest::PinsSetting::Off,
        ..Default::default()
    };
    let verdict = judge_measurements(&allow, None, "p", "m", &[(Role::Model, e.measurements.clone())]).await.unwrap();
    assert!(!verdict[0].ok, "an unmeasured value matched an allowlist rule");
    // With the event present and replayed, the rule matches.
    let with_os = verify_enclave(&FakeEnclave::new().report(&nonce(), &Tweak::default()), &ctx(), &v, &Policy::default()).await.unwrap();
    assert_eq!(with_os.measurements.os_image_hash, "bb".repeat(32));
    assert!(judge_measurements(&allow, None, "p", "m", &[(Role::Model, with_os.measurements)]).await.unwrap()[0].ok);

    // compose fails (the compose text is not the measured one): no compose hash, the claim only shown.
    let mut report = FakeEnclave::new().report(&nonce(), &Tweak::default());
    report.info.as_mut().unwrap()["tcb_info"]["app_compose"] = json!("something else");
    let e = verify_enclave(&report, &ctx(), &v, &Policy::default()).await.unwrap();
    let compose = e.check(CheckName::Compose).unwrap();
    assert!(!compose.ok && compose.detail.contains("claims"), "{}", compose.detail);
    assert_eq!(e.measurements.compose_hash, "");

    // rtmr3 fails (an edited log): nothing from the log is measured.
    let mut report = FakeEnclave::new().report(&nonce(), &Tweak::default());
    report.event_log.as_mut().unwrap()[0]["event_payload"] = json!("00");
    report.event_log.as_mut().unwrap()[0]["digest"] = json!("");
    let e = verify_enclave(&report, &ctx(), &v, &Policy::default()).await.unwrap();
    assert!(!e.check(CheckName::Rtmr3).unwrap().ok);
    assert_eq!((e.measurements.os_image_hash.as_str(), e.measurements.app_id.as_str(), e.measurements.compose_hash.as_str()), ("", "", ""));
}

#[tokio::test]
async fn an_empty_compose_text_is_hashed_like_any_other() {
    let e = verify_enclave(
        &FakeEnclave::with_compose("").report(&nonce(), &Tweak::default()),
        &ctx(),
        &StubVerifiers::new(),
        &Policy::default(),
    )
    .await
    .unwrap();
    assert!(e.check(CheckName::Compose).unwrap().ok, "{:?}", e.checks);
}

#[tokio::test]
async fn malformed_reports_fail_as_evidence_malformed_without_panicking() {
    let good = serde_json::to_value(FakeEnclave::new().report(&nonce(), &Tweak::default())).unwrap();
    type Edit = Box<dyn Fn(&mut serde_json::Value)>;
    let edits: Vec<(&str, Edit)> = vec![
        ("address of another type", Box::new(|r| r["signing_address"] = json!(42))),
        ("address not hex", Box::new(|r| r["signing_address"] = json!("0xé".repeat(10)))),
        ("no quote", Box::new(|r| r["intel_quote"] = json!(""))),
        ("payload object", Box::new(|r| r["nvidia_payload"] = json!({ "nonce": "x" }))),
        ("nonce number", Box::new(|r| r["request_nonce"] = json!(7))),
        (
            "primary nonce empty",
            Box::new(|r| {
                r["request_nonce"] = json!("");
                r["nonce"] = json!("ab".repeat(32));
            }),
        ),
        ("fingerprint of another type", Box::new(|r| r["tls_cert_fingerprint"] = json!([1]))),
    ];
    for (why, edit) in edits {
        let mut value = good.clone();
        edit(&mut value);
        let report: tee_attest::RawReport = serde_json::from_value(value).unwrap();
        let e = verify_enclave(&report, &ctx(), &StubVerifiers::new(), &Policy::default()).await.unwrap();
        assert!(!e.ok, "{why}");
        assert_eq!(e.checks.len(), 1, "{why}");
        assert!(e.checks[0].detail.starts_with("evidence_malformed"), "{why}: {}", e.checks[0].detail);
    }
    // A multibyte fingerprint claim on a gateway is shown as "(not hex)", never sliced.
    let mut report = FakeEnclave::new().report(&nonce(), &Tweak { tls_fp: Some("cd".repeat(32)), ..Default::default() });
    report.tls_cert_fingerprint = Some(format!("{}é{}", "a".repeat(15), "b".repeat(48)));
    let gctx = EnclaveContext { role: Role::Gateway, nonce: nonce(), tls_host: None };
    let e = verify_enclave(&report, &gctx, &StubVerifiers::new(), &Policy::default()).await.unwrap();
    assert!(e.check(CheckName::SignerBinding).unwrap().detail.contains("(not hex)"));
}

#[test]
fn format_attestation_never_slices_inside_a_character() {
    let e = tee_attest::VerifiedEnclave {
        role: Role::Model,
        signing_address: "0x?".into(),
        signing_public_key: None,
        tls_spki_sha256: None,
        tcb_status: "x".into(),
        advisory_ids: vec![],
        measurements: Measurements { compose_hash: format!("{}é", "a".repeat(15)), ..Default::default() },
        checks: vec![],
        ok: false,
    };
    let text = tee_attest::format_attestation("p", "m", "ab", None, &[e], false);
    assert!(text.contains("(not hex)"));
}

#[test]
fn sse_aggregates_message_events_and_every_opened_field() {
    let sse = concat!(
        "data: {\"id\":\"c\",\"choices\":[{\"index\":0,\"message\":{\"role\":\"assistant\",\"content\":[{\"type\":\"text\",\"text\":\"he\"},{\"type\":\"text\",\"text\":\"l\"}]}}]}\n\n",
        "data: {\"id\":\"c\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"lo\",\"reasoning\":\"r1\",\"reasoning_content\":\"rc\",\"refusal\":\"no\",",
        "\"function_call\":{\"name\":\"f\",\"arguments\":\"{\"},\"audio\":{\"id\":\"a1\",\"data\":\"AA\"},\"nearai_tool_result\":{\"output\":\"x\"}}}]}\n\n",
        "data: {\"id\":\"c\",\"choices\":[{\"index\":1.0,\"delta\":{\"content\":\"second\"}},{\"index\":0,\"delta\":{\"reasoning\":\"r2\",",
        "\"function_call\":{\"arguments\":\"}\"},\"audio\":{\"id\":\"a2\",\"data\":\"BB\"},\"nearai_tool_result\":{\"output\":\"y\"}},\"finish_reason\":\"stop\"}]}\n\n",
        "data: [DONE]\n\n"
    );
    let v = aggregate_sse(sse).unwrap();
    let m = &v["choices"][0]["message"];
    assert_eq!(m["content"], "hello");
    assert_eq!(m["reasoning"], "r1r2");
    assert_eq!(m["reasoning_content"], "rc");
    assert_eq!(m["refusal"], "no");
    assert_eq!(m["function_call"], json!({ "name": "f", "arguments": "{}" }));
    assert_eq!(m["audio"], json!({ "id": "a2", "data": "AABB" }));
    assert_eq!(m["nearai_tool_result"], json!({ "output": "y" }));
    assert_eq!(v["choices"][0]["finish_reason"], "stop");
    assert_eq!(v["choices"][1]["index"], 1);
    assert_eq!(v["choices"][1]["message"]["content"], "second");
    for bad in ["-1", "0.5", "\"0\""] {
        let sse = format!("data: {{\"choices\":[{{\"index\":{bad},\"delta\":{{}}}}]}}\n\n");
        assert_eq!(aggregate_sse(&sse).unwrap_err().code(), "reply_unsealed", "index {bad}");
        let sse = format!("data: {{\"choices\":[{{\"delta\":{{\"tool_calls\":[{{\"index\":{bad}}}]}}}}]}}\n\n");
        assert_eq!(aggregate_sse(&sse).unwrap_err().code(), "reply_unsealed", "tool call index {bad}");
    }
}

#[test]
fn sse_reader_treats_an_empty_id_as_different() {
    assert_eq!(read_reply("data: {\"id\":\"a\"}\n\ndata: {\"id\":\"\"}\n\n").unwrap_err().code(), "reply_unsealed");
    assert_eq!(read_reply("data: {\"id\":\"\"}\n\ndata: {\"id\":\"a\"}\n\n").unwrap_err().code(), "reply_unsealed");
}

#[tokio::test]
async fn first_use_is_decided_per_pin_key() {
    let store = tee_attest::MemoryPins::new();
    store
        .set(
            "p:model:m",
            vec![tee_attest::Pin { mr_td: "11".repeat(48), compose_hash: "aa".into(), os_image_hash: "bb".into(), pinned_at: "t".into() }],
        )
        .await
        .unwrap();
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let record = seen.clone();
    let policy = MeasurementPolicy::default().decide_with(move |input| {
        record.lock().unwrap().push((input.role, input.first_use));
        true
    });
    let v = judge_measurements(&policy, Some(&store), "p", "m", &[(Role::Gateway, m("gg")), (Role::Model, m("aa"))]).await.unwrap();
    assert!(v.iter().all(|v| v.ok));
    assert_eq!(*seen.lock().unwrap(), vec![(Role::Gateway, true), (Role::Model, false)]);
}

#[tokio::test]
async fn allow_rules_never_match_unmeasured_values_and_an_empty_rule_is_refused() {
    let empty = Measurements { mr_td: "11".repeat(48), ..Default::default() };
    let rule = |r: AllowRule| MeasurementPolicy { allow: Some(vec![r]), pins: tee_attest::PinsSetting::Off, ..Default::default() };
    let on_compose = rule(AllowRule { compose_hash: Some(String::new()), ..Default::default() });
    assert!(!judge_measurements(&on_compose, None, "p", "m", &[(Role::Model, empty.clone())]).await.unwrap()[0].ok);
    let on_mrtd = rule(AllowRule { mr_td: Some(format!("0x{}", "11".repeat(48).to_uppercase())), ..Default::default() });
    assert!(judge_measurements(&on_mrtd, None, "p", "m", &[(Role::Model, empty.clone())]).await.unwrap()[0].ok);
    let any = rule(AllowRule::default());
    assert_eq!(any.validate().unwrap_err().code(), "unsupported_request");
    assert!(!judge_measurements(&any, None, "p", "m", &[(Role::Model, empty)]).await.unwrap()[0].ok);
    let mut options = tee_attest::AttestorOptions::new(std::sync::Arc::new(StubVerifiers::new()));
    options.measurements = rule(AllowRule::default());
    assert_eq!(tee_attest::Attestor::new(options).err().unwrap().code(), "unsupported_request");
}

#[tokio::test]
async fn file_pins_read_camel_case_and_write_through_a_unique_temp_file() {
    let dir = std::env::temp_dir().join(format!("tee-attest-test-{}", tee_attest::crypto::fresh_nonce()));
    std::fs::create_dir_all(&dir).unwrap();
    // camelCase written by early versions is read.
    let camel = dir.join("camel.json");
    std::fs::write(&camel, r#"{"p:model:m":[{"mrTd":"11","composeHash":"aa","osImageHash":"bb","pinnedAt":"t"}]}"#).unwrap();
    let pins = FilePins::new(&camel).get("p:model:m").await.unwrap().unwrap();
    assert_eq!((pins[0].mr_td.as_str(), pins[0].compose_hash.as_str(), pins[0].os_image_hash.as_str()), ("11", "aa", "bb"));
    // A target that itself ends in .tmp, and two targets with one stem, do not collide.
    let a = FilePins::new(dir.join("pins.tmp"));
    let b = FilePins::new(dir.join("pins.json"));
    a.set("k", vec![]).await.unwrap();
    b.set("k", vec![]).await.unwrap();
    a.set("k2", vec![]).await.unwrap();
    assert!(a.get("k").await.unwrap().is_some() && a.get("k2").await.unwrap().is_some());
    assert!(b.get("k").await.unwrap().is_some() && b.get("k2").await.unwrap().is_none());
    let leftovers: Vec<_> =
        std::fs::read_dir(&dir).unwrap().filter_map(|e| e.ok()).filter(|e| e.file_name().to_string_lossy().starts_with('.')).collect();
    assert!(leftovers.is_empty(), "temp files left behind");
    let _ = std::fs::remove_dir_all(dir);
}
