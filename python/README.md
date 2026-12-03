# tee-attest (Python)

Verify confidential-inference enclaves yourself (Intel TDX + NVIDIA GPU, dstack), on every
call: a fresh nonce, every check named and reported, measurement pins, prompts sealed to
the attested key, and the enclave's signature checked on each reply. NEAR AI Cloud and
Venice are built in; other providers plug in.

This is the Python implementation of [`spec/SPEC.md`](../spec/SPEC.md). It passes the
shared vectors in `spec/vectors/`. Async (asyncio + httpx), typed (`py.typed`), Python 3.11+.

## Install

```sh
uv add tee-attest          # or: pip install tee-attest  (from this directory: uv pip install ./python)
```

Dependencies: `dcap-qvl` (Phala's Rust Intel DCAP verifier, Python bindings), `cryptography`
(secp256k1 ECDH, HKDF, AES-GCM, X.509), `pycryptodome` (keccak-256), `PyJWT[crypto]`
(NVIDIA NRAS tokens, ES384), `httpx`.

## Quick start

```python
import asyncio, os
from tee_attest import Attestor, AttestedClient, near

async def main():
    attestor = Attestor()                      # Intel DCAP via Intel PCS, NVIDIA NRAS, TLS observation
    provider = near(os.environ["NEAR_API_KEY"])

    attestation = await attestor.attest(provider, "Qwen/Qwen3.8-27B")
    print(attestation.report)                  # every check, per enclave

    client = AttestedClient(attestor, provider)  # e2ee, attest every 10 min, await signatures
    reply = await client.chat_completions({
        "model": "Qwen/Qwen3.8-27B",
        "messages": [{"role": "user", "content": "Hello"}],
    })
    print(reply["choices"][0]["message"]["content"], client.last.binding)  # "exact"

asyncio.run(main())
```

With the OpenAI SDK, hand it the attested transport:

```python
import httpx, openai
oa = openai.AsyncOpenAI(base_url=provider.base_url, api_key=os.environ["NEAR_API_KEY"],
                        http_client=httpx.AsyncClient(transport=client.transport()))
```

Only `.../chat/completions` under the provider's base URL is carried; anything else raises
`TeeError("unsupported_request")`. Nothing is sent before attestation passes.

## API

**`Attestor(verifiers=None, policy=Policy(), measurements=MeasurementPolicy(), http=None, on_receipt=None, observe_gateway_tls=None)`**
- `await attest(provider, model) -> Attestation`: fresh nonce, every enclave verified
  concurrently, measurement policy applied. Raises `AttestationRejected` (`.failures`,
  `.report`, code `attestation_rejected` or `measurements_changed`).
- `await attest_cached(provider, model, ttl_seconds)`: reuses a passing result; concurrent
  callers share one in-flight attestation; rejections are never cached.
- `invalidate(provider=None, model=None)`.

**`verify_enclave(report, role, nonce, verifiers, policy=DEFAULT_POLICY, tls_host=None) -> VerifiedEnclave`**:
the checks of SPEC §5 (`quote`, `tcb`, `no-debug`, `nonce`, `signer-binding`, `key-binding`,
`tls-observed`, `rtmr3`, `compose`, `gpu`), each a `Check(name, ok, detail, optional)`.

**`Policy(allowed_tcb_statuses=("UpToDate",), require_gpu=True, optional_checks=())`**

**`MeasurementPolicy(allow=None, pins=None, accept_new=False, decide=None)`**: `allow` is a
list of `AllowRule(mr_td=, compose_hash=, os_image_hash=)`; `pins` is a `PinStore`
(`MemoryPins()` by default, `FilePins(path)`, anything with `get`/`set`, or `"off"`);
`decide(DecideInput) -> bool` (may be async) has the final say.

**`Verifiers(tdx_quote, gpu_evidence, tls_spki=None)`**; `default_verifiers(pccs_url=INTEL_PCS_URL, ...)`,
`dcap_verifier(pccs_url, collateral_ttl)`, `nras_verifier(url, jwks_url, http)`, `tls_spki(host)`.
Unreachable Intel collateral, NRAS or JWKS raise `TeeError("verifier_unavailable", retryable=True)`;
a quote Intel rejects is a failed `quote` check.

**`AttestedClient(attestor, provider, wire=None, attest=600.0, signatures="await", require=None, on_unverified="stop", http=None, pinned_client_factory=None, signature_waits=...)`**
- `wire`: `"e2ee"` (default when offered: `nearai-v3` for NEAR, `dstack-v1` for Venice) or
  `"tls-pinned-gateway"` (NEAR; the connection only completes with the SPKI the gateway attested).
- `attest`: `"per-call"` or a TTL in seconds. `signatures`: `"await"`, `"background"`, `"off"`.
  `require`: `"exact"` (default where bytes are preserved, NEAR) or `"signer"` (Venice).
- `await chat_completions(body) -> dict` (non-stream; the SSE that e2ee forces is aggregated),
  `stream_chat_completions(body)` (async iterator of chunks), `await post_chat(body) -> httpx.Response`,
  `await send(url, body_bytes, headers)`, `transport()`, `await settle() -> Stats`,
  `.last: ReplyProof`, `.attestation`, `.stats`.
- `dstack-v1` seals message content only, so requests carrying `tools`/`tool_calls` are
  refused (`unsupported_request`); the TypeScript tools-in-text shim is not ported. Use NEAR
  (`nearai-v3` seals tool definitions and calls) for tools.

**Errors**: `TeeError(code, message, retryable)` with `code` from SPEC §11:
`evidence_unavailable`, `evidence_malformed`, `verifier_unavailable`, `attestation_rejected`,
`measurements_changed`, `signature_unavailable`, `signature_mismatch`, `e2ee_failed`,
`reply_unsealed`, `transport_stopped`, `unsupported_request`. Upstream HTTP errors (e.g. 402)
come back as the `httpx.Response`; `chat_completions` raises `httpx.HTTPStatusError` for them.

**Receipts**: `on_receipt` gets an `AttestationReceipt` for every attestation and a
`ReplyReceipt` (binding, signer, hashes, response id) for every reply check.

## Adding a provider

Subclass `Provider` and fill in where evidence comes from and how the wire works; the checks,
pins, caching, sealing and signature logic are shared.

```python
from tee_attest import Provider, Evidence, SignedText, E2eeWire, NEARAI_V3
from tee_attest.providers import as_report, bearer, get_json

class Acme(Provider):
    wires = ("e2ee",)
    bytes_preserved = True                       # it forwards our bytes unchanged
    e2ee = E2eeWire(NEARAI_V3, lambda client, model: {"x-client-pub-key": client, "x-model-pub-key": model[2:]})

    def __init__(self, api_key):
        self.id, self.base_url, self.headers = "acme", "https://api.acme.example/v1", bearer(api_key)

    async def fetch_evidence(self, model, nonce, http):
        body = await get_json("acme", f"{self.base_url}/attestation?model={model}&nonce={nonce}", self.headers, http)
        return Evidence(models=[as_report("acme", body)])

    def signature_url(self, model, response_id):
        return f"{self.base_url}/signature/{response_id}?model={model}"

    def signed_text(self, model, role, request_hash, response_hash):
        return SignedText(exact=f"{model}:{request_hash}:{response_hash}")
```

## Development

```sh
uv run pytest                # vectors + fake enclave/provider behaviour tests
uv run python e2e/live.py    # live: NEAR + Venice, real Intel DCAP and NVIDIA NRAS (needs API keys)
```

`e2e/live.py` reads `NEAR_API_KEY` / `VENICE_API_KEY` from the environment or a `.env` path
given as its argument, never prints them, and writes `out/live-report.json`.
