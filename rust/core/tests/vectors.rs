//! Every shared vector of spec/vectors/universal/ through the engine's JSON interface
//! (UNIVERSAL §12). The same files are run by the WebAssembly build and by the JavaScript port.

use serde_json::{Value, json};
use std::path::PathBuf;

fn load(file: &str) -> Vec<Value> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors/universal").join(file);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let parsed: Value = serde_json::from_str(&text).expect("vector file is JSON");
    parsed["vectors"].as_array().expect("vectors").clone()
}

fn outcome(check: &Value) -> &'static str {
    match (check["ok"].as_bool(), check["optional"].as_bool()) {
        (Some(true), _) => "pass",
        (Some(false), Some(true)) => "optional",
        _ => "fail",
    }
}

/// What the answer got wrong, as text. Empty when it is what the vector demands.
fn disagreements(vector: &Value) -> Vec<String> {
    let op = vector["op"].as_str().unwrap_or("verify");
    let input = match vector.get("input") {
        Some(input) => input.clone(),
        None => json!({ "request": vector["request"], "host": vector["host"] }),
    };
    let answer: Value = serde_json::from_str(&tee_attest_core::call_json(op, &input.to_string())).expect("the engine answers JSON");
    let expect = &vector["expect"];
    let result = expect["result"].as_str().expect("expect.result");
    let mut wrong = Vec::new();
    let mut differ = |what: &str, got: &Value, want: &Value| {
        if got != want {
            wrong.push(format!("{what}: want {want}, got {got}"));
        }
    };
    let subset = |differ: &mut dyn FnMut(&str, &Value, &Value), name: &str, got: &Value| {
        for (key, value) in expect[name].as_object().into_iter().flatten() {
            differ(&format!("{name}.{key}"), &got[key], value);
        }
    };
    match op {
        "verify" => {
            differ("result", &answer["result"], &json!(result));
            differ("ok", &answer["ok"], &json!(result == "ok"));
            if let Some(checks) = expect.get("checks") {
                let got: Vec<Value> = answer["checks"].as_array().into_iter().flatten().map(|c| json!([c["name"], outcome(c)])).collect();
                differ("checks", &json!(got), checks);
            }
            for key in ["hardware", "binding", "trust_anchors", "workload_digest"] {
                if let Some(want) = expect.get(key) {
                    differ(key, &answer[key], want);
                }
            }
            if answer["ok"] != json!(true) {
                differ("workload_digest of a verdict that is not ok", &json!(answer.get("workload_digest")), &Value::Null);
                differ("workload_digest key of a verdict that is not ok", &json!(answer.get("workload_digest").is_some()), &json!(false));
            }
            subset(&mut differ, "facts", &answer["facts"]);
            subset(&mut differ, "measurements", &answer["measurements"]);
            if let Some(needs) = expect.get("needs") {
                differ("needs", &answer["error"]["needs"], needs);
            }
            if ["evidence_malformed", "unsupported_request", "verifier_unavailable"].contains(&result) {
                differ("error.code", &answer["error"]["code"], &json!(result));
                differ("checks of an error", &answer["checks"], &json!([]));
            } else {
                differ("error", &answer["error"], &Value::Null);
            }
        }
        "inspect" if result == "ok" => {
            differ("verified", &answer["verified"], &json!(false));
            for key in ["hardware", "binding"] {
                if let Some(want) = expect.get(key) {
                    differ(key, &answer[key], want);
                }
            }
            for (key, value) in expect["facts"].as_object().into_iter().flatten() {
                differ(&format!("summary.{key}"), &answer["summary"][key], value);
            }
            if let Some(needs) = expect.get("needs") {
                differ("needs", &answer["needs"], needs);
            }
        }
        _ if result == "ok" => differ("value", &answer, &expect["value"]),
        _ => differ("error.code", &answer["error"]["code"], &json!(result)),
    }
    wrong
}

fn run(file: &str, at_least: usize) {
    let vectors = load(file);
    assert!(vectors.len() >= at_least, "{file} has {} vectors, expected at least {at_least}", vectors.len());
    let mut failures = Vec::new();
    for vector in &vectors {
        let wrong = disagreements(vector);
        if !wrong.is_empty() {
            failures.push(format!("{}:\n    {}", vector["name"].as_str().unwrap_or("?"), wrong.join("\n    ")));
        }
    }
    assert!(failures.is_empty(), "{file}: {} of {} vectors disagree\n{}", failures.len(), vectors.len(), failures.join("\n"));
}

#[test]
fn snp_vectors() {
    run("snp.json", 74);
}

#[test]
fn nitro_vectors() {
    run("nitro.json", 58);
}

#[test]
fn tdx_vectors() {
    run("tdx.json", 31);
}

#[test]
fn binding_vectors() {
    run("bindings.json", 39);
}

#[test]
fn provider_vectors() {
    run("providers.json", 42);
}

#[test]
fn workload_vectors() {
    run("workload.json", 132);
}

/// The harness itself: a vector whose expectation is wrong must be reported, or a green run
/// would mean nothing.
#[test]
fn a_wrong_expectation_is_reported() {
    let mut vector = load("snp.json").into_iter().find(|v| v["name"] == "real-milan-vcek").expect("the genuine Milan vector");
    assert!(disagreements(&vector).is_empty());
    vector["expect"]["result"] = json!("attestation_rejected");
    assert!(disagreements(&vector).iter().any(|w| w.starts_with("result:")));
    let mut vector = load("snp.json").into_iter().find(|v| v["name"] == "real-milan-tampered-measurement").expect("the tampered vector");
    vector["expect"]["checks"] = json!([["quote", "pass"]]);
    assert!(disagreements(&vector).iter().any(|w| w.starts_with("checks:")));
}

/// The engine has no clock and no network: its answer depends on its input alone.
#[test]
fn the_same_call_gives_the_same_answer() {
    for vector in load("nitro.json").iter().take(5) {
        let input = json!({ "request": vector["request"], "host": vector["host"] }).to_string();
        assert_eq!(tee_attest_core::call_json("verify", &input), tee_attest_core::call_json("verify", &input));
    }
}

/// Garbage in every position gives an error answer, never a panic and never `ok`.
#[test]
fn garbage_never_panics_and_never_passes() {
    for op in ["verify", "inspect", "providers", "tls13_exporter", "version", "nothing"] {
        for input in [
            "",
            "{",
            "null",
            "[]",
            "{}",
            "{\"request\":1,\"host\":2}",
            "\u{0}",
            "{\"request\":{\"provider\":\"tank\",\"evidence\":null},\"host\":{\"now\":0}}",
        ] {
            let answer: Value = serde_json::from_str(&tee_attest_core::call_json(op, input)).expect("JSON");
            assert_ne!(answer["ok"], json!(true), "{op} {input}");
            assert_ne!(answer["result"], json!("ok"), "{op} {input}");
        }
    }
}
