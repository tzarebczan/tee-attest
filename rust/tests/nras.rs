//! NVIDIA NRAS response handling (SPEC §4) with real ES384 tokens from a throwaway key.
#![cfg(feature = "nras")]

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair};
use jsonwebtoken::jwk::{Jwk, JwkSet};
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use serde_json::{Value, json};
use tee_attest::nras::{check_tokens, parse_response};

const NONCE: &str = "abababababababababababababababababababababababababababababababab";

struct Key {
    encoding: EncodingKey,
    jwk: Jwk,
}

fn key(kid: &str) -> Key {
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, &SystemRandom::new()).unwrap();
    let encoding = EncodingKey::from_ec_der(pkcs8.as_ref());
    let mut jwk = Jwk::from_encoding_key(&encoding, Algorithm::ES384).unwrap();
    jwk.common.key_id = Some(kid.into());
    Key { encoding, jwk }
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}

fn claims() -> Value {
    json!({ "iss": "https://nras.attestation.nvidia.com", "exp": now() + 600, "x-nvidia-overall-att-result": true, "eat_nonce": NONCE })
}

fn token(key: &Key, kid: Option<&str>, claims: &Value) -> String {
    let mut header = Header::new(Algorithm::ES384);
    header.kid = kid.map(str::to_string);
    encode(&header, claims, &key.encoding).unwrap()
}

fn set(keys: &[&Key]) -> JwkSet {
    JwkSet { keys: keys.iter().map(|k| k.jwk.clone()).collect() }
}

#[test]
fn parse_requires_the_exact_response_shape() {
    let ok = json!([["JWT", "o"], { "GPU-0": "a", "GPU-1": "b" }]).to_string();
    assert_eq!(parse_response(&ok).unwrap(), ["o", "a", "b"]);
    for bad in [
        json!([["JWT", "o"], { "GPU-0": "a", "GPU-1": 5 }]),
        json!([["JWT", "o"], { "GPU-0": null }]),
        json!([["JWT", "o"], {}]),
        json!([["JWT", "o"], ["a"]]),
        json!([["JWT", "o"]]),
        json!([["JWT", "o"], { "GPU-0": "a" }, {}]),
        json!([["JWS", "o"], { "GPU-0": "a" }]),
        json!([["JWT", 5], { "GPU-0": "a" }]),
        json!([["JWT", "o", "x"], { "GPU-0": "a" }]),
        json!({ "JWT": "o" }),
    ] {
        assert!(parse_response(&bad.to_string()).is_err(), "{bad}");
    }
}

#[test]
fn every_token_must_verify_under_the_key_its_kid_names() {
    let k1 = key("k1");
    let k2 = key("k2");
    let overall = token(&k1, Some("k1"), &claims());
    let detached = token(&k2, Some("k2"), &json!({ "iss": "https://nras.attestation.nvidia.com", "exp": now() + 600 }));
    let v = check_tokens(&[overall.clone(), detached.clone()], &set(&[&k1, &k2]), NONCE).unwrap();
    assert!(v.pass, "{}", v.detail);

    let fails = |tokens: &[String], keys: JwkSet, why: &str| {
        let v = check_tokens(tokens, &keys, NONCE).unwrap();
        assert!(!v.pass, "{why} passed");
    };
    // A detached token signed by a key that is not published.
    let rogue = key("k3");
    fails(&[overall.clone(), token(&rogue, Some("k3"), &claims())], set(&[&k1, &k2]), "unpublished key");
    // A detached token whose kid names another key than the one that signed it.
    fails(&[overall.clone(), token(&rogue, Some("k2"), &claims())], set(&[&k1, &k2]), "kid mismatch");
    // No kid, even with a single key published.
    fails(&[token(&k1, None, &claims())], set(&[&k1]), "missing kid");
    // A kid matching several keys.
    let twin = key("k1");
    fails(std::slice::from_ref(&overall), set(&[&k1, &twin]), "ambiguous kid");
}

#[test]
fn the_overall_token_needs_exp_issuer_result_and_our_nonce() {
    let k = key("k");
    let keys = || set(&[&k]);
    let with = |edit: &dyn Fn(&mut Value)| {
        let mut c = claims();
        edit(&mut c);
        token(&k, Some("k"), &c)
    };
    for (why, t) in [
        (
            "no exp",
            with(&|c| {
                c.as_object_mut().unwrap().remove("exp");
            }),
        ),
        ("expired", with(&|c| c["exp"] = json!(now() - 3600))),
        ("wrong issuer", with(&|c| c["iss"] = json!("https://example.com"))),
        ("result false", with(&|c| c["x-nvidia-overall-att-result"] = json!(false))),
        (
            "no nonce",
            with(&|c| {
                c.as_object_mut().unwrap().remove("eat_nonce");
            }),
        ),
        ("nonce not a string", with(&|c| c["eat_nonce"] = json!(5))),
        ("another nonce", with(&|c| c["eat_nonce"] = json!("cd".repeat(32)))),
    ] {
        let v = check_tokens(&[t], &keys(), NONCE).unwrap();
        assert!(!v.pass, "{why} passed");
    }
    assert!(check_tokens(&[with(&|c| c["eat_nonce"] = json!(NONCE.to_uppercase()))], &keys(), NONCE).unwrap().pass);
}

#[test]
fn a_key_that_cannot_be_parsed_is_verifier_unavailable() {
    let k = key("k");
    let mut broken = k.jwk.clone();
    if let jsonwebtoken::jwk::AlgorithmParameters::EllipticCurve(p) = &mut broken.algorithm {
        p.x = "not-base64!".into();
    }
    let err = check_tokens(&[token(&k, Some("k"), &claims())], &JwkSet { keys: vec![broken] }, NONCE).unwrap_err();
    assert_eq!(err.code(), "verifier_unavailable");
}
