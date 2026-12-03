# tee-attest (Rust)

Verify confidential-inference enclaves yourself (Intel TDX + NVIDIA GPU, dstack) on every
call, pin what you saw, seal prompts to the attested key, and check the enclave's signature on
every reply. NEAR AI Cloud and Venice are built in; other providers plug in.

This is the Rust implementation of [`spec/SPEC.md`](../spec/SPEC.md). Check names, report-data
layouts, codecs, AAD labels, signature text and error codes follow it exactly; the conformance
vectors in `spec/vectors/` run as part of `cargo test`.

## Install

```toml
[dependencies]
tee-attest = { path = "path/to/tee-attest/rust" }
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
serde_json = "1"
```

Features (both on by default):

| feature | what it adds |
|---|---|
| `dcap` | Intel DCAP quote verification with Phala's `dcap-qvl`; collateral from Intel PCS (`https://api.trustedservices.intel.com`) |
| `nras` | NVIDIA NRAS GPU attestation; tokens verified locally against NVIDIA's JWKS (ES384, fixed issuer) |

Without them you supply your own `Verifiers` implementation.

## Quick start

```rust
use std::sync::Arc;
use serde_json::json;
use tee_attest::{providers, AttestedClient, Attestor, AttestorOptions, ClientOptions};

#[tokio::main]
async fn main() -> Result<(), tee_attest::Error> {
    let attestor = Attestor::new(AttestorOptions::default()); // Intel DCAP + NVIDIA NRAS + TLS observation
    let near: Arc<dyn providers::Provider> = Arc::new(providers::near(std::env::var("NEAR_API_KEY").ok(), None));
    let client = AttestedClient::new(attestor, near, ClientOptions::default())?; // e2ee (nearai-v3), await signatures

    let reply = client
        .chat_completions(json!({
            "model": "Qwen/Qwen3.8-27B",
            "messages": [{ "role": "user", "content": "Say hi" }]
        }))
        .await?;
    let body = reply.json().unwrap();
    println!("{}", body["choices"][0]["message"]["content"]);
    println!("binding: {}", reply.proof.unwrap().binding); // "exact" on NEAR
    Ok(())
}
```

Live end-to-end run (real DCAP, NRAS, TLS, NEAR and Venice):

```sh
NEAR_API_KEY=... VENICE_API_KEY=... cargo run --example live
# or: TEE_ATTEST_ENV_FILE=/path/to/.env cargo run --example live
```

## API

- `Attestor::new(AttestorOptions)`: `attest(provider, model)` (fresh nonce, every check on
  every enclave, measurement policy) and `attest_cached(provider, model, ttl)` (reuses a passing
  result, single flight, rejections never cached). `AttestorOptions` carries `verifiers`,
  `policy` (`allowed_tcb_statuses`, `require_gpu`, `optional_checks`), `measurements`, `http`,
  `on_receipt` and `observe_gateway_tls`.
- `verify_enclave(report, ctx, verifiers, policy)`: the named checks of SPEC §5 for one report.
- `Verifiers` (async trait): `tdx_quote`, `gpu_evidence`, `tls_spki`. `DefaultVerifiers` uses
  `dcap::DcapVerifier`, `nras::NrasVerifier` and `tls::observe_spki`. A collateral fetch that
  fails on the network, 5xx or 429 is `verifier_unavailable` (retryable), never a verdict.
- `MeasurementPolicy { allow, pins, accept_new, decide }` (SPEC §6). Pins: `PinsSetting::Memory`
  (default), `Off`, or `Store(Arc<dyn PinStore>)` with `MemoryPins` or `FilePins` (JSON file,
  atomic writes, a corrupt file is an error).
- `AttestedClient::new(attestor, provider, ClientOptions)`; `chat_completions(body)`,
  `chat_completions_stream(body)` (body is SSE text), `post(url, body)`, `settle()`, `stats()`,
  `last()`, `attestation()`. `ClientOptions`: `wire` (`E2ee` / `TlsPinnedGateway`), `attest`
  (`PerCall` / `Ttl(d)`, default 10 min), `signatures` (`Await` / `Background` / `Off`),
  `require` (`Exact` / `Signer`, default per provider), `on_unverified` (`Stop` / `Warn`),
  `http`, `pinned_http`, `signature_waits`.
- `Reply { status, headers, body, proof, attestation }`. Non-2xx statuses come back as a
  `Reply` with the provider's body unchanged (e.g. Venice's 402).
- `Receipt::Attestation` / `Receipt::Reply` for every attestation and reply check.
- `Error`: `code()` gives the SPEC §11 string, `retryable()`, and for rejections `failures()`
  and `report()`.

## Adding a provider

Implement `providers::Provider`:

```rust
#[async_trait::async_trait]
impl Provider for MyProvider {
    fn id(&self) -> &str { "mine" }                       // used in pins and receipts
    fn base_url(&self) -> &str { "https://api.example/v1" }
    fn headers(&self) -> Headers { bearer(Some(&self.key)) }
    fn wires(&self) -> &[Wire] { &[Wire::E2ee] }
    fn codec(&self) -> Option<Codec> { Some(Codec::DstackV1) }
    fn e2ee_headers(&self, client: &str, model: &str) -> Headers { /* key headers */ vec![] }
    async fn fetch_evidence(&self, model: &str, nonce: &str, http: &dyn Http) -> Result<Evidence, Error> {
        let body = get_json("mine", &format!("{}/attestation?model={model}&nonce={nonce}", self.base_url()), self.headers(), http).await?;
        Ok(Evidence { gateway: None, models: vec![as_report("mine", &body)?] })
    }
    fn signature_url(&self, model: &str, id: &str) -> String { /* ... */ String::new() }
    fn signed_text(&self, model: &str, role: Role, req: &str, resp: &str) -> SignedText {
        SignedText { exact: Some(format!("{model}:{req}:{resp}")), suffix: None }
    }
    fn bytes_preserved(&self) -> bool { true }
}
```

The checks, pinning, caching, sealing and signature logic are shared; a provider only says
where evidence and signatures are and how its wire is spelled.

## Differences from the TypeScript reference

- `dstack-v1` has no tools-in-text shim: requests carrying `tools`, `functions`, a `tool_choice`
  object, assistant `tool_calls`/`function_call` or `tool`/`function` messages are refused with
  `unsupported_request` (SPEC §8.2 allows this).
- A transport failure on the inference request itself (DNS, connect, TLS including a pin
  mismatch) is `Error::Network`, code `network_error`, retryable. SPEC §11 has no code for it.
- Replies are always read whole before being handed over, on both wires; there is no
  incremental streaming of the TLS-pinned wire.
