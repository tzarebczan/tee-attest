# tee-attest (Rust)

Verify confidential-inference enclaves yourself (Intel TDX + NVIDIA GPU, dstack), pin what you
saw, seal prompts to the attested key, and check the enclave's signature on every reply. NEAR AI
Cloud and Venice are built in; other providers plug in.

By default an attestation is reused for 10 minutes (`AttestMode::Ttl`); set
`attest: AttestMode::PerCall` when every call must use a fresh nonce. The default measurement
pins are held in memory and reset when the process exits; use `FilePins` for continuity, and a
reviewed allowlist when trust on first use is not enough.

This is the Rust implementation of [`spec/SPEC.md`](../spec/SPEC.md) (version 2). Check names,
report-data layouts, codecs, AAD labels, signature text and error codes follow it exactly; the
conformance vectors in `spec/vectors/` run as part of `cargo test`.

## Install

Pin a commit you reviewed:

```sh
cargo add --git https://github.com/tzarebczan/tee-attest.git --rev <commit> tee-attest
cargo add tokio --features macros,rt-multi-thread
cargo add serde_json
```

Replace `<commit>` with the revision you reviewed. Rust 1.91 or newer (`rust-version`; the
oldest toolchain a locked build was checked on, 2026-12-03; the dependency tree itself declares
1.89).

Features (both on by default):

| feature | what it adds |
|---|---|
| `dcap` | Intel DCAP quote verification with Phala's `dcap-qvl`; collateral from Intel PCS (`https://api.trustedservices.intel.com`) |
| `nras` | NVIDIA NRAS GPU attestation; the response shape checked strictly, every token verified locally against NVIDIA's JWKS fetched from NVIDIA (ES384, fixed issuer, `exp` required, key chosen by `kid`) |

Without them you supply your own `Verifiers` implementation.

## Quick start

There is no OpenAI SDK adapter. Use `AttestedClient::chat_completions` with an OpenAI-shaped
JSON body. A non-2xx HTTP status (for example Venice's 402 when an account has no credit) comes
back as a `Reply`, not an error, with no proof: check `reply.is_success()` before reading the
body or the proof.

```rust
use std::sync::Arc;
use serde_json::json;
use tee_attest::{providers, AttestedClient, Attestor, AttestorOptions, ClientOptions};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Intel DCAP + NVIDIA NRAS + TLS observation; a policy that weakens a trust anchor is refused here.
    let attestor = Attestor::new(AttestorOptions::default())?;
    let near: Arc<dyn providers::Provider> = Arc::new(providers::near(std::env::var("NEAR_API_KEY").ok(), None));
    // e2ee (nearai-v3), signatures awaited, `exact` binding required.
    let client = AttestedClient::new(attestor, near, ClientOptions::default())?;

    let reply = match client
        .chat_completions(json!({
            "model": "Qwen/Qwen3.8-27B",
            "messages": [{ "role": "user", "content": "Say hi" }]
        }))
        .await
    {
        Ok(reply) => reply,
        Err(e) => {
            // e.code() is the SPEC §11 code; e.retryable() says whether trying again can help.
            eprintln!("{} (retryable: {}): {e}", e.code(), e.retryable());
            return Err(e.into());
        }
    };
    if !reply.is_success() {
        return Err(format!("HTTP {}: {}", reply.status, reply.body).into());
    }
    let body = reply.json()?;
    let proof = reply.proof.as_ref().ok_or("no proof")?; // present on every 2xx reply in Await mode
    println!("{}", body["choices"][0]["message"]["content"]);
    println!("binding: {}", proof.binding); // "exact"
    Ok(())
}
```

Nothing here retries for you. Retry only errors with `retryable() == true`; a
`signature_mismatch` or `signature_unavailable` arrives after inference ran, and resending the
request runs it again.

Live end-to-end run (real DCAP, NRAS, TLS, NEAR and Venice). Keys come from the environment, or
from a dotenv file you name explicitly; no other file is read:

```sh
NEAR_API_KEY=... VENICE_API_KEY=... cargo run --example live
# or: TEE_ATTEST_ENV_FILE=/path/to/.env cargo run --example live
```

## API

- `Attestor::new(AttestorOptions) -> Result<Attestor>`: `attest(provider, model)` (fresh nonce,
  every check on every enclave, measurement policy, one receipt per attempt) and
  `attest_cached(provider, model, ttl)` (reuses a passing result younger than `ttl`, `ZERO` never
  reuses one; concurrent callers share one flight, which runs as its own task; rejections never
  cached; `invalidate` keeps an older flight out of the cache). `AttestorOptions` carries
  `verifiers`, `policy` (`allowed_tcb_statuses`, `require_gpu`, `optional_checks`),
  `measurements`, `http`, `on_receipt`, `observe_gateway_tls` and `deadline` (default 5 min).
  Only `tcb`, `rtmr3`, `compose` and `gpu` may be optional; naming a trust anchor (`quote`,
  `no-debug`, `nonce`, `signer-binding`, `key-binding`, `tls-observed`, `measurements`) is
  `unsupported_request`.
- `verify_enclave(report, ctx, verifiers, policy)`: the named checks of SPEC §5 for one report. A
  malformed report fails a single `quote` check whose detail starts `evidence_malformed`; its
  sibling replicas are still judged.
- `Verifiers` (async trait): `tdx_quote`, `gpu_evidence`, `tls_spki`. `DefaultVerifiers` uses
  `dcap::DcapVerifier`, `nras::NrasVerifier` and `tls::observe_spki`. A collateral or JWKS fetch
  that fails on the network, 5xx or 429, or a key set that does not parse, is
  `verifier_unavailable` (retryable), never a verdict.
- Measurements are measured values only: `mr_td` from the quote, `compose_hash` only when `rtmr3`
  and `compose` pass, `os_image_hash` / `app_id` only from a replayed event log. The report's
  `info.*` fields are claims, shown in check details, never used for policy or pins.
- `MeasurementPolicy { allow, pins, accept_new, decide }` (SPEC §6). An allow-rule field never
  matches an empty (unmeasured) value; a rule with no fields is refused. Pins:
  `PinsSetting::Memory` (default, reset at exit), `Off`, or `Store(Arc<dyn PinStore>)` with
  `MemoryPins` or `FilePins` (JSON, snake_case written, camelCase read; a uniquely named temp
  file renamed into place; a corrupt file is an error). First use is per pin key; pins are
  written only when the whole attestation is accepted, and judging and writing is serialised
  within the process.
- `AttestedClient::new(attestor, provider, ClientOptions)`; `chat_completions(body)`,
  `chat_completions_stream(body)` (body is SSE text), `post(url, body)`, `settle()`, `stats()`,
  `last()` (diagnostic: the most recent finished check, possibly another call's),
  `attestation()`. `ClientOptions`:
  - `wire`: `E2ee` (default when offered) / `TlsPinnedGateway`
  - `attest`: `PerCall` / `Ttl(d)` (default 10 min)
  - `signatures`: `Await` (default) / `Background` / `Off`
  - `require`: `RequiredBinding::Exact` (default, every provider) / `Signer`
  - `on_unverified`: `Stop` (default) / `Warn`
  - `http`, `pinned_http`, `signature_waits`, `read_deadline` (background, default 120 s)

  Each enum also parses from its spec string (`"await"`, `"signer"`, `"tls-pinned-gateway"`, …)
  with `FromStr`; any other spelling is `unsupported_request`.
- Only `POST {base path}/chat/completions` on the provider's origin is carried (exact path, no
  query). Redirects are never followed. A request shape the codec would not seal (SPEC §8.2,
  §8.3, e.g. `response_format` with a JSON schema, legacy `functions`, unknown keys) is refused
  with `unsupported_request`, naming the field, before anything is sent.
- `tls-pinned-gateway` requires an `https` provider URL (checked when the client is built and at
  every dispatch) and refuses redirects; the pinned client is built from fixed settings (HTTPS
  only, no proxies).
- `Reply { status, headers, body, proof, attestation }`. A 2xx reply that is not valid UTF-8 or
  not well-formed is `reply_unsealed`. A reply with a `content-encoding` other than identity gets
  binding none ("compressed reply").
- `Receipt::Attestation` / `Receipt::Reply` for every attestation attempt and reply check.
- `Error`: `code()` gives the SPEC §11 string, `retryable()`, and for rejections `failures()`
  and `report()`. An inference transport failure is `network_error` with the transport's error as
  `source()`; a TLS pin mismatch says `TLS_PIN_MISMATCH` and is not retryable.
- `Debug` output of requests, responses and sessions never shows header values, bodies or keys.

## Universal engine (`tee_attest::universal`)

Hardware evidence from any provider, as a pure function: Intel TDX, AMD SEV-SNP and AWS Nitro
([spec/UNIVERSAL.md](../spec/UNIVERSAL.md)). It lives in the `tee-attest-core` crate
(`rust/core`), which has no async, no network and no clock, builds for
`wasm32-unknown-unknown`, and is re-exported here.

```rust
use tee_attest::universal::{verify, Host, Request};

let request: Request = serde_json::from_value(serde_json::json!({
    "provider": "gcp-cvm",
    "evidence": { "snp": { "report": report_hex, "cert_table": format!("base64:{auxblob_b64}") } },
    "expect": { "report_data": expected_report_data_hex },
    "policy": { "measurements": { "allow": [{ "measurement": launch_digest_hex }] } }
}))?;
let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs();
let verdict = verify(&request, &Host::at(now));
if !verdict.ok {
    // verdict.result says why in one word; verdict.checks lists every check.
}
```

- The caller supplies the time (`Host::at(now)`): the engine has no clock.
- It never fetches. A TDX quote without Intel's collateral, or an SEV-SNP report without
  AMD's certificates, gives `result == "verifier_unavailable"` and `error.needs` with the exact
  vendor URLs. Fetch them and call again with `request.collateral`, or use the
  [router](../router/README.md).
- `policy.measurements` has no default: leave it out and the `measurements` check fails.
- `call_json(op, input)` is the same engine with JSON in and out, which is what the
  WebAssembly package, the router and the MCP server use.

`cargo test -p tee-attest-core` runs every shared vector of `spec/vectors/universal/`.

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

## Known limits

From SPEC §13; no client can fix these:

- **Venice (`dstack-v1`) does not bind the reply key.** The client key travels in a header the
  enclave does not authenticate, so a relay can substitute its own key and read the reply (and
  any prompt text the reply quotes). The request itself stays sealed. Use NEAR (`nearai-v3`,
  which binds the client key into every field's AAD) when the answer is sensitive.
- **`signer` binding** proves only that an attested enclave key signed some text; it does not tie
  this reply to the enclave. Require `exact` (the default) before acting on tool calls.
- **GPU evidence is not bound to the TD**: good GPU evidence for the same nonce obtained
  elsewhere could be paired with a GPU-less VM.
- **Exact bindings can be replayed for identical requests**: the signed text has no client
  challenge.
- Model, sizes, timing, routing and sampling fields stay visible; replicas of one model share a
  signing key.

## Differences from the TypeScript reference

- `dstack-v1` has no tools-in-text shim: requests carrying `tools`, `tool_choice`,
  `parallel_tool_calls`, `functions`, `function_call`, assistant `tool_calls` or `tool`
  messages are refused with `unsupported_request` (SPEC §8.2 allows this). Use NEAR for tool calls.
- Replies are always read whole before being handed over, on both wires: E2EE streaming returns
  buffered SSE, and in `Await` mode the first event arrives after the signature check.
