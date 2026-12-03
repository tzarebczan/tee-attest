//! Provider adapters, transport hardening and debug redaction.

use async_trait::async_trait;
use serde_json::{Value, json};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tee_attest::http::{Http, HttpError, HttpRequest, HttpResponse, ReqwestHttp};
use tee_attest::providers::{Provider, near, path_segment};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Answers every GET with the same JSON.
struct Fixed(Value);

#[async_trait]
impl Http for Fixed {
    async fn send(&self, _request: HttpRequest) -> Result<HttpResponse, HttpError> {
        Ok(HttpResponse { status: 200, headers: vec![], body: self.0.to_string().into_bytes() })
    }
}

fn report() -> Value {
    json!({ "signing_address": format!("0x{}", "11".repeat(20)), "intel_quote": "00", "request_nonce": "ab".repeat(32) })
}

#[tokio::test]
async fn near_requires_a_gateway_and_a_non_empty_model_list() {
    let n = near(None, None);
    for (body, ok) in [
        (json!({ "gateway_attestation": report(), "model_attestations": [report()] }), true),
        (json!({ "gateway_attestation": report(), "model_attestations": [report(), { "signing_address": 1 }] }), true),
        (json!({ "model_attestations": [report()] }), false),
        (json!({ "gateway_attestation": null, "model_attestations": [report()] }), false),
        (json!({ "gateway_attestation": report(), "model_attestations": [] }), false),
        (json!({ "gateway_attestation": report(), "model_attestations": {} }), false),
        (json!({ "gateway_attestation": report() }), false),
    ] {
        let result = n.fetch_evidence("m", &"ab".repeat(32), &Fixed(body.clone())).await;
        match (ok, result) {
            (true, Ok(e)) => assert!(e.gateway.is_some() && !e.models.is_empty()),
            (false, Err(e)) => assert_eq!(e.code(), "evidence_malformed", "{body}"),
            (ok, r) => panic!("{body}: expected ok={ok}, got {:?}", r.map(|_| ()).map_err(|e| e.to_string())),
        }
    }
    // A malformed replica is carried as such, for its own checks to fail.
    let body = json!({ "gateway_attestation": report(), "model_attestations": [report(), { "signing_address": 1 }] });
    let e = n.fetch_evidence("m", "n", &Fixed(body)).await.unwrap();
    assert!(e.models[0].malformed.is_none() && e.models[1].malformed.is_some());
}

#[test]
fn near_signature_ids_are_path_segment_encoded() {
    let url = near(None, None).signature_url("Qwen/Q", "chat cmpl/1?x#y+z");
    assert!(url.contains("/signature/chat%20cmpl%2F1%3Fx%23y%2Bz?"), "{url}");
    assert_eq!(path_segment("a-b.c_d~e"), "a-b.c_d~e");
}

#[test]
fn http_debug_output_hides_headers_and_bodies() {
    let request = HttpRequest::post(
        "https://x.example/v1/chat/completions",
        vec![("authorization".into(), "Bearer sk-secret".into())],
        b"the secret prompt".to_vec(),
    );
    let shown = format!("{request:?}");
    assert!(!shown.contains("sk-secret") && !shown.contains("secret prompt"), "{shown}");
    assert!(shown.contains("authorization"));
    let response = HttpResponse { status: 200, headers: vec![("set-cookie".into(), "s=1".into())], body: b"the secret answer".to_vec() };
    let shown = format!("{response:?}");
    assert!(!shown.contains("secret answer") && !shown.contains("s=1"), "{shown}");
}

/// A plain-HTTP server on localhost that answers every request with a redirect, counting requests.
async fn redirecting_server() -> (String, Arc<AtomicUsize>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let seen = Arc::new(AtomicUsize::new(0));
    let count = seen.clone();
    let location = format!("{base}/elsewhere");
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else { return };
            count.fetch_add(1, Ordering::SeqCst);
            let location = location.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let _ = socket.read(&mut buf).await;
                let reply =
                    format!("HTTP/1.1 307 Temporary Redirect\r\nlocation: {location}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
                let _ = socket.write_all(reply.as_bytes()).await;
            });
        }
    });
    (base, seen)
}

#[tokio::test]
async fn the_default_transport_never_follows_a_redirect() {
    let (base, seen) = redirecting_server().await;
    let response =
        ReqwestHttp::new().send(HttpRequest::post(format!("{base}/v1/chat/completions"), vec![], b"prompt".to_vec())).await.unwrap();
    assert_eq!(response.status, 307);
    assert_eq!(seen.load(Ordering::SeqCst), 1, "the redirect was followed");
}

#[tokio::test]
async fn the_pinned_transport_refuses_plain_http_before_connecting() {
    let (base, seen) = redirecting_server().await;
    let pinned = ReqwestHttp::from_client(tee_attest::tls::pinned_client(&"00".repeat(32)).unwrap());
    let err = pinned.send(HttpRequest::post(format!("{base}/v1/chat/completions"), vec![], b"prompt".to_vec())).await.unwrap_err();
    assert!(!err.pin_mismatch);
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert_eq!(seen.load(Ordering::SeqCst), 0, "the pinned client connected over plain HTTP");
}
