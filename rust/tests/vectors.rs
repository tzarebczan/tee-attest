//! SPEC §12 conformance vectors: crypto.json, live-near.json, live-venice.json.

mod common;

use common::{FactsVerifiers, load_vector};
use serde_json::Value;
use tee_attest::crypto::{
    E2eeSession, e2ee_decrypt, e2ee_encrypt, eth_address, from_hex, looks_encrypted, normalise_public_key, recover_eip191_signer,
    sign_eip191,
};
use tee_attest::dstack::{decode_event_log, replay_rtmr3};
use tee_attest::{CheckName, EnclaveContext, Policy, RawReport, Role, verify_enclave};

#[test]
fn crypto_derives_addresses() {
    let v = load_vector("crypto.json");
    for case in v["eth_address"].as_array().unwrap() {
        let key = normalise_public_key(case["public_key"].as_str()).unwrap();
        assert_eq!(eth_address(&hex::decode(key).unwrap()).unwrap(), case["address"].as_str().unwrap());
    }
}

#[test]
fn crypto_recovers_eip191_signers() {
    let v = load_vector("crypto.json");
    for case in v["eip191"].as_array().unwrap() {
        let signer = recover_eip191_signer(case["text"].as_str().unwrap(), case["signature"].as_str().unwrap()).unwrap();
        assert_eq!(signer, case["signer"].as_str().unwrap());
    }
}

fn aad_of(case: &Value) -> Option<Vec<u8>> {
    case["aad_hex"].as_str().filter(|s| !s.is_empty()).map(|s| from_hex(s).unwrap())
}

#[test]
fn crypto_opens_sealed_messages() {
    let v = load_vector("crypto.json");
    let cases = v["e2ee"].as_array().unwrap();
    assert!(!cases.is_empty());
    for case in cases {
        let secret = from_hex(case["recipient_secret"].as_str().unwrap()).unwrap();
        let plain = e2ee_decrypt(case["ciphertext"].as_str().unwrap(), &secret, aad_of(case).as_deref()).unwrap();
        assert_eq!(plain, case["plaintext"].as_str().unwrap(), "codec {}", case["codec"]);
    }
}

#[test]
fn crypto_refuses_wrong_associated_data() {
    let v = load_vector("crypto.json");
    for case in v["e2ee_must_fail"].as_array().unwrap() {
        let secret = from_hex(case["recipient_secret"].as_str().unwrap()).unwrap();
        let aad = from_hex(case["aad_hex"].as_str().unwrap()).unwrap();
        assert!(e2ee_decrypt(case["ciphertext"].as_str().unwrap(), &secret, Some(&aad)).is_err(), "{}", case["why"]);
    }
}

#[test]
fn e2ee_round_trips_and_detects_tampering() {
    let s = E2eeSession::new();
    let sealed = e2ee_encrypt("secret prompt", &s.public_key_hex, None).unwrap();
    assert!(looks_encrypted(&sealed));
    assert_eq!(s.decrypt(&sealed, None).unwrap(), "secret prompt");
    // 128-hex keys (no 04) are accepted too.
    let sealed2 = e2ee_encrypt("x", &s.public_key_hex[2..], Some(b"aad")).unwrap();
    assert_eq!(s.decrypt(&sealed2, Some(b"aad")).unwrap(), "x");
    assert!(s.decrypt(&sealed2, Some(b"other")).is_err());
    let flipped = format!("{}{}", &sealed[..sealed.len() - 2], if sealed.ends_with("00") { "01" } else { "00" });
    assert!(s.decrypt(&flipped, None).is_err());
}

#[test]
fn eip191_sign_and_recover_round_trip() {
    let (secret, public) = common::k256_secret();
    let sig = sign_eip191("model:aa:bb", &secret).unwrap();
    assert_eq!(recover_eip191_signer("model:aa:bb", &sig).unwrap(), eth_address(&hex::decode(public).unwrap()).unwrap());
    // v as 0/1 is accepted as well as 27/28.
    let mut raw = hex::decode(&sig).unwrap();
    raw[64] -= 27;
    assert!(recover_eip191_signer("model:aa:bb", &hex::encode(raw)).is_ok());
}

fn role_of(case: &Value) -> Role {
    match case["role"].as_str().unwrap() {
        "gateway" => Role::Gateway,
        _ => Role::Model,
    }
}

async fn run_vector(file: &str) {
    let vector = load_vector(file);
    let nonce = vector["nonce"].as_str().unwrap().to_string();
    for case in vector["cases"].as_array().unwrap() {
        let role = role_of(case);
        let report: RawReport = serde_json::from_value(case["report"].clone()).unwrap();
        let verifiers = FactsVerifiers(case["quote_facts"].clone());
        let ctx = EnclaveContext { role, nonce: nonce.clone(), tls_host: None };

        // Every check passes.
        let e = verify_enclave(&report, &ctx, &verifiers, &Policy::default()).await.unwrap();
        let failed: Vec<_> = e.checks.iter().filter(|c| !c.ok).collect();
        assert!(failed.is_empty(), "{file} {role}: {failed:?}");
        assert!(e.ok);
        assert_eq!(e.measurements.compose_hash, case["expected"]["compose_hash"].as_str().unwrap());
        let names: Vec<&str> = e.checks.iter().map(|c| c.name.as_str()).collect();
        match role {
            Role::Model => {
                assert_eq!(names, ["quote", "tcb", "no-debug", "nonce", "signer-binding", "key-binding", "rtmr3", "compose", "gpu"])
            }
            Role::Gateway => assert_eq!(names, ["quote", "tcb", "no-debug", "nonce", "signer-binding", "rtmr3", "compose"]),
        }
        // The replayed RTMR3 is the recorded one.
        let tcb_info = &report.info.as_ref().unwrap()["tcb_info"];
        let tcb_info: Value = match tcb_info {
            Value::String(s) => serde_json::from_str(s).unwrap(),
            v => v.clone(),
        };
        let log = report.event_log.clone().filter(|v| !v.is_null()).unwrap_or_else(|| tcb_info["event_log"].clone());
        assert_eq!(replay_rtmr3(&decode_event_log(Some(&log)).unwrap()).unwrap(), case["expected"]["rtmr3"].as_str().unwrap());

        // Under another nonce, `nonce` fails.
        let other = EnclaveContext { role, nonce: "00".repeat(32), tls_host: None };
        let e = verify_enclave(&report, &other, &verifiers, &Policy::default()).await.unwrap();
        assert!(!e.ok);
        assert!(!e.check(CheckName::Nonce).unwrap().ok);

        // With the compose-hash event's payload edited (digest cleared), `rtmr3` fails.
        let mut edited = case["report"].clone();
        let in_report = !edited["event_log"].is_null();
        let raw_log = if in_report { edited["event_log"].clone() } else { tcb_info["event_log"].clone() };
        let mut log: Vec<Value> = match &raw_log {
            Value::String(s) => serde_json::from_str(s).unwrap(),
            v => v.as_array().unwrap().clone(),
        };
        let target = log.iter_mut().find(|e| e["imr"] == 3 && e["event"] == "compose-hash").unwrap();
        target["event_payload"] = Value::String("00".repeat(32));
        target["digest"] = Value::String(String::new());
        if in_report {
            edited["event_log"] = Value::Array(log);
        } else {
            let mut t = tcb_info.clone();
            t["event_log"] = Value::Array(log);
            edited["info"]["tcb_info"] = t;
        }
        let edited: RawReport = serde_json::from_value(edited).unwrap();
        let e = verify_enclave(&edited, &ctx, &verifiers, &Policy::default()).await.unwrap();
        assert!(!e.check(CheckName::Rtmr3).unwrap().ok, "{file} {role}: rtmr3 must fail on an edited log");
        assert!(!e.ok);
    }
}

#[tokio::test]
async fn live_near_vector() {
    run_vector("live-near.json").await;
}

#[tokio::test]
async fn live_venice_vector() {
    run_vector("live-venice.json").await;
}

#[tokio::test]
async fn gateway_vector_fails_binding_under_a_different_observed_tls_key() {
    // The near gateway's report binds its claimed TLS fingerprint; an observed key that differs must fail.
    struct Observing(FactsVerifiers);
    #[async_trait::async_trait]
    impl tee_attest::Verifiers for Observing {
        async fn tdx_quote(&self, q: &str) -> Result<tee_attest::QuoteFacts, tee_attest::QuoteError> {
            self.0.tdx_quote(q).await
        }
        async fn gpu_evidence(&self, p: &str, n: &str) -> Result<tee_attest::GpuVerdict, tee_attest::Error> {
            self.0.gpu_evidence(p, n).await
        }
        fn can_observe_tls(&self) -> bool {
            true
        }
        async fn tls_spki(&self, _host: &str) -> Result<String, tee_attest::Error> {
            Ok("ab".repeat(32))
        }
    }
    let vector = load_vector("live-near.json");
    let case = vector["cases"].as_array().unwrap().iter().find(|c| c["role"] == "gateway").unwrap();
    let report: RawReport = serde_json::from_value(case["report"].clone()).unwrap();
    let ctx =
        EnclaveContext { role: Role::Gateway, nonce: vector["nonce"].as_str().unwrap().into(), tls_host: Some("cloud-api.near.ai".into()) };
    let e = verify_enclave(&report, &ctx, &Observing(FactsVerifiers(case["quote_facts"].clone())), &Policy::default()).await.unwrap();
    assert!(!e.check(CheckName::SignerBinding).unwrap().ok);
    // Observing a key is not enough: it must be the bound one, and an unbound key is never the pin.
    assert!(!e.check(CheckName::TlsObserved).unwrap().ok);
    assert!(e.tls_spki_sha256.is_none());
    assert!(!e.ok);
}

#[test]
fn eip191_accepts_only_v_0_1_27_28() {
    let (secret, public) = common::k256_secret();
    let sig = hex::decode(sign_eip191("t", &secret).unwrap()).unwrap();
    let parity = sig[64] - 27;
    for v in [parity, parity + 27] {
        let mut raw = sig.clone();
        raw[64] = v;
        assert_eq!(recover_eip191_signer("t", &hex::encode(&raw)).unwrap(), eth_address(&hex::decode(&public).unwrap()).unwrap(), "v {v}");
    }
    for v in [2u8, 3, 26, 29, 30, 255] {
        let mut raw = sig.clone();
        raw[64] = v;
        assert!(recover_eip191_signer("t", &hex::encode(&raw)).is_err(), "v {v} must be refused");
    }
}

#[test]
fn eip191_accepts_a_high_s_signature_with_its_parity_flipped() {
    use k256::ecdsa::Signature;
    let (secret, public) = common::k256_secret();
    let address = eth_address(&hex::decode(&public).unwrap()).unwrap();
    let sig = hex::decode(sign_eip191("high s", &secret).unwrap()).unwrap();
    let low = Signature::from_slice(&sig[..64]).unwrap();
    let (r, s) = low.split_scalars();
    let high = Signature::from_scalars(r.to_bytes(), (-*s).to_bytes()).unwrap();
    assert!(high.normalize_s().is_some(), "the test signature must be high-s");
    let mut raw = high.to_bytes().to_vec();
    raw.push(if sig[64] == 27 { 28 } else { 27 });
    assert_eq!(recover_eip191_signer("high s", &hex::encode(&raw)).unwrap(), address);
}

#[test]
fn event_log_rules() {
    let ev = |imr: Value, ty: Value, payload: &str| serde_json::json!([{ "imr": imr, "event_type": ty, "digest": "", "event": "x", "event_payload": payload }]);
    // Integral JSON numbers, 0x-prefixed hex and empty payloads are accepted.
    let ok = decode_event_log(Some(&ev(3.0.into(), 1.into(), "0xABcd"))).unwrap();
    assert_eq!((ok[0].imr, ok[0].event_payload.as_str()), (3, "abcd"));
    assert!(decode_event_log(Some(&ev(3.into(), (u32::MAX as u64).into(), ""))).is_ok());
    // Out of range or fractional numbers, non-hex payloads, and JSON text holding null are refused.
    for bad in [
        ev(4.into(), 1.into(), ""),
        ev((-1).into(), 1.into(), ""),
        ev((4294967299u64).into(), 1.into(), ""),
        ev(3.into(), (1u64 << 32).into(), ""),
        ev(3.into(), (-1).into(), ""),
        ev(2.5.into(), 1.into(), ""),
        ev(3.into(), 1.into(), "zz"),
        Value::String("null".into()),
        Value::Null,
    ] {
        assert!(decode_event_log(Some(&bad)).is_err(), "{bad}");
    }
}
