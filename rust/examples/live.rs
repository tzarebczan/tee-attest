//! Live end-to-end run against the real providers, Intel PCS and NVIDIA NRAS.
//!
//!   NEAR_API_KEY=... VENICE_API_KEY=... cargo run --example live
//!
//! (or set TEE_ATTEST_ENV_FILE to a dotenv file holding them; no other file is read). Every
//! step prints PASS / FAIL / SKIP; exits 1 on any FAIL. Key values are never printed.

use serde_json::{Value, json};
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tee_attest::http::{Http, ReqwestHttp};
use tee_attest::providers::{self, Provider};
use tee_attest::{AttestMode, AttestedClient, Attestor, AttestorOptions, Binding, ClientOptions, Receipt, SignatureMode, Wire};

#[derive(PartialEq)]
enum Status {
    Pass,
    Fail,
    Skip,
}

struct Run {
    results: Vec<(String, Status)>,
}

impl Run {
    async fn step<F: Future<Output = Result<String, String>>>(&mut self, name: &str, f: F) {
        let t = Instant::now();
        let (status, detail) = match f.await {
            Ok(d) if d.starts_with("SKIP") => (Status::Skip, d),
            Ok(d) => (Status::Pass, d),
            Err(e) => (Status::Fail, e.chars().take(600).collect()),
        };
        let label = match status {
            Status::Pass => "PASS",
            Status::Fail => "FAIL",
            Status::Skip => "SKIP",
        };
        println!("{label} {name} ({} ms)\n     {detail}", t.elapsed().as_millis());
        self.results.push((name.into(), status));
    }
}

fn needs(ok: bool, what: impl Into<String>) -> Result<(), String> {
    if ok { Ok(()) } else { Err(what.into()) }
}

fn ask(model: &str, content: &str, extra: Value) -> Value {
    let mut body = json!({ "model": model, "messages": [{ "role": "user", "content": content }], "max_tokens": 800 });
    if let (Some(b), Some(e)) = (body.as_object_mut(), extra.as_object()) {
        for (k, v) in e {
            b.insert(k.clone(), v.clone());
        }
    }
    body
}

fn content_of(v: &Value) -> String {
    let s = v["choices"][0]["message"]["content"].to_string();
    s.chars().take(60).collect()
}

#[tokio::main]
async fn main() {
    if let Ok(path) = std::env::var("TEE_ATTEST_ENV_FILE") {
        let _ = dotenvy::from_path(path);
    }
    let near_model = std::env::var("NEAR_MODEL").unwrap_or_else(|_| "Qwen/Qwen3.8-27B".into());
    let venice_model = std::env::var("VENICE_MODEL").unwrap_or_else(|_| "e2ee-qwen3-8-27b".into());
    let near_key = std::env::var("NEAR_API_KEY").ok().filter(|k| !k.is_empty());
    let venice_key = std::env::var("VENICE_API_KEY").ok().filter(|k| !k.is_empty());
    println!("keys present: NEAR_API_KEY={} VENICE_API_KEY={}", near_key.is_some(), venice_key.is_some());

    let receipts: Arc<Mutex<Vec<Receipt>>> = Arc::new(Mutex::new(Vec::new()));
    let sink = receipts.clone();
    let options =
        AttestorOptions { on_receipt: Some(Arc::new(move |r: &Receipt| sink.lock().unwrap().push(r.clone()))), ..Default::default() };
    let attestor = match Attestor::new(options) {
        Ok(a) => a,
        Err(e) => {
            println!("FAIL attestor: {}: {e}", e.code());
            std::process::exit(1);
        }
    };
    let near: Arc<dyn Provider> = Arc::new(providers::near(near_key, None));
    let venice: Arc<dyn Provider> = Arc::new(providers::venice(venice_key, None));
    let attestations = |r: &Arc<Mutex<Vec<Receipt>>>| r.lock().unwrap().iter().filter(|x| matches!(x, Receipt::Attestation { .. })).count();
    let mut run = Run { results: vec![] };

    run.step("near: attest gateway + model enclaves (Intel DCAP from Intel PCS, NRAS JWT vs NVIDIA JWKS, TLS key observed)", async {
        let a = attestor.attest(near.clone(), &near_model).await.map_err(|e| format!("{} ({}): {e}", e.code(), e.retryable()))?;
        let gw = a.gateway.as_ref().ok_or("no gateway")?;
        needs(gw.ok && gw.tls_spki_sha256.is_some(), "gateway TLS binding not verified")?;
        println!("{}", a.report);
        let names: Vec<&str> = a.models[0].checks.iter().map(|c| c.name.as_str()).collect();
        Ok(format!(
            "{} enclaves trusted; model checks: {}; gateway checks: {}",
            a.trusted.len(),
            names.join(","),
            gw.checks.iter().map(|c| c.name.as_str()).collect::<Vec<_>>().join(",")
        ))
    })
    .await;

    run.step("near e2ee (nearai-v3): sealed chat, reply bound by enclave signature over exact bytes", async {
        let c = AttestedClient::new(attestor.clone(), near.clone(), ClientOptions::default()).map_err(|e| e.to_string())?;
        let r = c
            .chat_completions(ask(&near_model, "Reply with exactly the word: pong", json!({})))
            .await
            .map_err(|e| format!("{}: {e}", e.code()))?;
        needs(r.is_success(), format!("HTTP {}: {}", r.status, r.body.chars().take(200).collect::<String>()))?;
        let body = r.json().map_err(|e| e.to_string())?;
        let proof = r.proof.ok_or("no proof")?;
        needs(proof.binding == Binding::Exact, format!("binding {}: {}", proof.binding, proof.detail))?;
        Ok(format!("reply {}; binding exact: {}", content_of(&body), proof.detail))
    })
    .await;

    run.step("near e2ee: tool definitions sealed, model's tool call returned and signature-checked", async {
        let c = AttestedClient::new(attestor.clone(), near.clone(), ClientOptions::default()).map_err(|e| e.to_string())?;
        let tools = json!([{ "type": "function", "function": { "name": "get_weather", "description": "Weather for a city",
            "parameters": { "type": "object", "properties": { "city": { "type": "string" } }, "required": ["city"] } } }]);
        let r = c
            .chat_completions(ask(
                &near_model,
                "What's the weather in Paris? Use the tool.",
                json!({ "tools": tools, "tool_choice": "auto" }),
            ))
            .await
            .map_err(|e| format!("{}: {e}", e.code()))?;
        needs(r.is_success(), format!("HTTP {}", r.status))?;
        let body = r.json().map_err(|e| e.to_string())?;
        let call = &body["choices"][0]["message"]["tool_calls"][0];
        needs(
            call["function"]["name"] == "get_weather",
            format!("no tool call: {}", body["choices"][0]["message"].to_string().chars().take(200).collect::<String>()),
        )?;
        let proof = r.proof.ok_or("no proof")?;
        needs(proof.binding == Binding::Exact, format!("binding {}", proof.binding))?;
        Ok(format!(
            "tool call {}({}); exact",
            call["function"]["name"].as_str().unwrap_or(""),
            call["function"]["arguments"].as_str().unwrap_or("")
        ))
    })
    .await;

    run.step("near e2ee streaming, attest per-call (fresh nonce for this request)", async {
        let before = attestations(&receipts);
        let c = AttestedClient::new(attestor.clone(), near.clone(), ClientOptions { attest: AttestMode::PerCall, ..Default::default() })
            .map_err(|e| e.to_string())?;
        let r =
            c.chat_completions_stream(ask(&near_model, "Count to three.", json!({}))).await.map_err(|e| format!("{}: {e}", e.code()))?;
        needs(r.body.contains("data: [DONE]"), "not an SSE stream")?;
        needs(attestations(&receipts) == before + 1, "did not attest for this call")?;
        let proof = r.proof.ok_or("no proof")?;
        needs(proof.binding == Binding::Exact, format!("binding {}", proof.binding))?;
        Ok(format!("streamed {} bytes; fresh attestation + exact signature", r.body.len()))
    })
    .await;

    run.step("near tls-pinned-gateway: TLS pinned to the attested gateway key, background signature check", async {
        let c = AttestedClient::new(
            attestor.clone(),
            near.clone(),
            ClientOptions { wire: Some(Wire::TlsPinnedGateway), signatures: SignatureMode::Background, ..Default::default() },
        )
        .map_err(|e| e.to_string())?;
        let r =
            c.chat_completions(ask(&near_model, "Say hi.", json!({ "stream": false }))).await.map_err(|e| format!("{}: {e}", e.code()))?;
        needs(r.is_success(), format!("HTTP {}: {}", r.status, r.body.chars().take(200).collect::<String>()))?;
        let body = r.json().map_err(|e| e.to_string())?;
        let stats = c.settle().await;
        let last = c.last().map(|p| p.detail).unwrap_or_default();
        needs(stats.exact == 1, format!("stats {stats:?}: {last}"))?;
        Ok(format!("reply {}; stats {stats:?}; {last}", content_of(&body)))
    })
    .await;

    run.step("near tls-pinned-gateway: a wrong pin refuses to connect", async {
        let options = ClientOptions {
            wire: Some(Wire::TlsPinnedGateway),
            pinned_http: Some(Arc::new(|_spki: &str| {
                let client = tee_attest::tls::pinned_client(&"00".repeat(32))?;
                Ok(Arc::new(ReqwestHttp::from_client(client)) as Arc<dyn Http>)
            })),
            ..Default::default()
        };
        let c = AttestedClient::new(attestor.clone(), near.clone(), options).map_err(|e| e.to_string())?;
        match c.chat_completions(ask(&near_model, "Say hi.", json!({}))).await {
            Err(e) if e.code() == "network_error" && !e.retryable() && e.to_string().contains("TLS_PIN_MISMATCH") => {
                Ok(format!("refused ({}, retryable {}): TLS_PIN_MISMATCH", e.code(), e.retryable()))
            }
            Err(e) => Err(format!("refused, but not as a terminal pin mismatch: {} (retryable {}): {e}", e.code(), e.retryable())),
            Ok(_) => Err("connected despite a wrong pin".into()),
        }
    })
    .await;

    run.step("venice: attest model enclave", async {
        let a = attestor.attest(venice.clone(), &venice_model).await.map_err(|e| format!("{}: {e}", e.code()))?;
        println!("{}", a.report);
        Ok(format!("{} enclave trusted, signer {}", a.trusted.len(), a.trusted[0].signing_address))
    })
    .await;

    run.step("venice e2ee (dstack-v1): sealed text chat, exact signature required (the default)", async {
        let c = AttestedClient::new(attestor.clone(), venice.clone(), ClientOptions::default()).map_err(|e| e.to_string())?;
        let r = c
            .chat_completions(ask(&venice_model, "Reply with exactly the word: pong", json!({})))
            .await
            .map_err(|e| format!("{}: {e}", e.code()))?;
        if r.status == 402 {
            return Ok("SKIP: Venice account has no credit (HTTP 402); attestation above still ran".into());
        }
        needs(r.is_success(), format!("HTTP {}: {}", r.status, r.body.chars().take(200).collect::<String>()))?;
        let body = r.json().map_err(|e| e.to_string())?;
        let proof = r.proof.ok_or("no proof")?;
        Ok(format!("reply {}; binding {}: {}", content_of(&body), proof.binding, proof.detail))
    })
    .await;

    let pass = run.results.iter().filter(|r| r.1 == Status::Pass).count();
    let fail = run.results.iter().filter(|r| r.1 == Status::Fail).count();
    let skip = run.results.iter().filter(|r| r.1 == Status::Skip).count();
    println!("\n{pass} passed, {fail} failed, {skip} skipped");
    std::process::exit(if fail > 0 { 1 } else { 0 });
}
