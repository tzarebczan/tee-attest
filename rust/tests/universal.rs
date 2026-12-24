//! The universal engine as this crate re-exports it (`tee_attest::universal`). Its own tests
//! and the shared vectors live in `rust/core`.

use serde_json::json;
use tee_attest::universal::{Host, Request, verify};

fn vector(file: &str, name: &str) -> serde_json::Value {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../spec/vectors/universal").join(file);
    let parsed: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    parsed["vectors"].as_array().unwrap().iter().find(|v| v["name"] == name).unwrap().clone()
}

#[test]
fn a_genuine_amd_report_verifies_through_the_reexport() {
    let vector = vector("snp.json", "real-milan-vcek");
    let request: Request = serde_json::from_value(vector["request"].clone()).unwrap();
    let verdict = verify(&request, &Host::at(vector["host"]["now"].as_u64().unwrap()));
    assert!(verdict.ok, "{:?}", verdict.checks);
    assert_eq!(verdict.result, "ok");
    assert_eq!(verdict.trust_anchors, "production");
}

#[test]
fn a_request_without_a_measurement_policy_is_not_ok() {
    let vector = vector("snp.json", "real-milan-vcek");
    let mut request = vector["request"].clone();
    request.as_object_mut().unwrap().remove("policy");
    let request: Request = serde_json::from_value(request).unwrap();
    let verdict = verify(&request, &Host::at(vector["host"]["now"].as_u64().unwrap()));
    assert!(!verdict.ok);
    assert_eq!(verdict.result, "measurements_changed");
}

#[test]
fn bad_evidence_is_a_verdict_not_a_panic() {
    let request: Request = serde_json::from_value(
        json!({ "provider": "aws-nitro", "evidence": { "document": "base64:hEShATgioFg=" }, "expect": { "nonce": "00".repeat(16) } }),
    )
    .unwrap();
    let verdict = verify(&request, &Host::at(1));
    assert!(!verdict.ok);
    assert_eq!(verdict.result, "evidence_malformed");
}
