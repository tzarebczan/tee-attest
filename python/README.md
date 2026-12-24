# tee-attest (Python)

Verify confidential-inference enclaves yourself (Intel TDX + NVIDIA GPU, dstack): a fresh
nonce per attestation, every check named and reported, measurement pins, prompts sealed to
the attested key, and the enclave's signature checked on each reply. NEAR AI Cloud and
Venice are built in; other providers plug in.

By default one passing attestation is reused for 10 minutes (`attest=600.0`); pass
`attest="per-call"` for a fresh nonce on every request. Default measurement pins live in
memory and reset when the process exits; use `FilePins(path)` for continuity.

This is the Python implementation of [`spec/SPEC.md`](../spec/SPEC.md) (version 2). It
passes the shared vectors in `spec/vectors/`. Async (asyncio + httpx), typed (`py.typed`),
Python 3.11+.

## Install

Install from GitHub, pinned to a commit you reviewed:

```sh
uv add "tee-attest @ git+https://github.com/tzarebczan/tee-attest.git@<commit>#subdirectory=python"
uv add openai   # only if you use the OpenAI SDK example below
```

Replace `<commit>` with a full commit hash. From a checkout of this repository,
`uv pip install ./python` from the repository root works too.

Dependencies: `dcap-qvl` (Phala's Rust Intel DCAP verifier, Python bindings), `cryptography`
(secp256k1 ECDH, HKDF, AES-GCM, X.509), `pycryptodome` (keccak-256), `PyJWT[crypto]`
(NVIDIA NRAS tokens, ES384), `httpx`.

## Quick start

```python
import asyncio
import os
import sys

from tee_attest import AttestedClient, Attestor, TeeError, near

MODEL = "Qwen/Qwen3.8-27B"


async def main() -> int:
    api_key = os.environ.get("NEAR_API_KEY")
    if not api_key:
        print("Set NEAR_API_KEY", file=sys.stderr)
        return 2
    attestor = Attestor()  # Intel DCAP via Intel PCS, NVIDIA NRAS, TLS observation
    provider = near(api_key)
    # e2ee, one attestation reused for 10 minutes, signatures awaited, "exact" required.
    client = AttestedClient(attestor, provider)
    try:
        reply = await client.chat_completions({"model": MODEL, "messages": [{"role": "user", "content": "Hello"}]})
    except TeeError as error:  # attestation, sealing or signature failure: nothing to trust
        print(f"refused [{error.code}, retryable={error.retryable}]: {error}", file=sys.stderr)
        return 1
    finally:
        await client.aclose()
        await attestor.aclose()
    # Only reached when the reply passed: in "await" mode an unverified reply raises above.
    print(reply["choices"][0]["message"]["content"])
    print(client.attestation.report if client.attestation else "")  # every check, per enclave
    return 0


sys.exit(asyncio.run(main()))
```

`chat_completions` raises `httpx.HTTPStatusError` for an upstream HTTP error (for example
402 when the account has no credit); catch it next to `TeeError` if you want to report it.

### With the OpenAI SDK

Hand the SDK the attested transport. Turn the SDK's retries off: a signature failure is
found after the model has run, and a retry would send the prompt again.

```python
import asyncio
import os

import httpx
import openai

from tee_attest import AttestedClient, Attestor, TeeError, near


async def main() -> None:
    api_key = os.environ["NEAR_API_KEY"]
    attestor = Attestor()
    provider = near(api_key)
    client = AttestedClient(attestor, provider)
    sdk = openai.AsyncOpenAI(
        base_url=provider.base_url,
        api_key=api_key,  # the SDK's own Authorization header is the one sent
        http_client=httpx.AsyncClient(transport=client.transport()),
        max_retries=0,
    )
    try:
        reply = await sdk.chat.completions.create(model="Qwen/Qwen3.8-27B", messages=[{"role": "user", "content": "Hello"}])
        print(reply.choices[0].message.content, client.last.binding if client.last else None)
    except Exception as error:
        # TeeError comes through as is; an SDK version that wraps it keeps it as the cause.
        tee = error if isinstance(error, TeeError) else error.__cause__
        if not isinstance(tee, TeeError):
            raise
        print(f"refused [{tee.code}]: {tee}")
    finally:
        await sdk.close()  # closes the transport, which settles background checks
        await attestor.aclose()


asyncio.run(main())
```

Only `POST {base path}/chat/completions` on the provider's origin is carried (the path must
match exactly); anything else raises `TeeError("unsupported_request")`. Inference requests
never follow redirects. Nothing is sent before attestation passes, and a request shape the
codec cannot seal is refused before anything is sent.

## API

**`Attestor(verifiers=None, policy=Policy(), measurements=MeasurementPolicy(), http=None, on_receipt=None, observe_gateway_tls=None)`**
- `await attest(provider, model, observe_tls=None) -> Attestation`: fresh nonce, every enclave
  verified concurrently, measurement policy applied. Raises `AttestationRejected` (`.failures`,
  `.report`, code `attestation_rejected`, `measurements_changed` or `evidence_malformed`).
  `observe_tls` asks for the gateway's `tls-observed` check (needed only to pin TLS).
- `await attest_cached(provider, model, ttl_seconds, observe_tls=None)`: reuses a passing
  result; concurrent callers share one in-flight attestation; rejections are never cached;
  `ttl_seconds=0` never reuses anything.
- `invalidate(provider=None, model=None)`: a flight already running still answers its
  waiters but is not cached.
- `Attestation` and everything in it is immutable (frozen dataclasses and tuples).
- Every attempt emits exactly one `AttestationReceipt`, including evidence, verifier and pin
  store failures (`ok=False`, `failures=("<code>: <message>",)`).

**`verify_enclave(report, role, nonce, verifiers, policy=DEFAULT_POLICY, tls_host=None) -> VerifiedEnclave`**:
the checks of SPEC §5 (`quote`, `tcb`, `no-debug`, `nonce`, `signer-binding`, `key-binding`,
`tls-observed`, `rtmr3`, `compose`, `gpu`), each a `Check(name, ok, detail, optional)`.
Malformed evidence raises `TeeError("evidence_malformed")`; the attestor turns that into a
failed enclave so one bad replica does not abort its siblings.

**`Policy(allowed_tcb_statuses=("UpToDate",), require_gpu=True, optional_checks=())`**: only
`tcb`, `rtmr3`, `compose` and `gpu` may be optional; naming a trust anchor (`quote`,
`no-debug`, `nonce`, `signer-binding`, `key-binding`, `tls-observed`, `measurements`) raises
`unsupported_request`.

**Measurements** are measured values only: `mr_td` from the quote; `compose_hash` only when
`rtmr3` and `compose` passed; `os_image_hash` and `app_id` only from the replayed RTMR3 log.
The report's `info.*` claims never fill them. Until a provider's log carries an
`os-image-hash` event, allowlist a reviewed `mr_td` or `compose_hash` instead.

**`MeasurementPolicy(allow=None, pins=None, accept_new=False, decide=None)`**: `allow` is a
list of `AllowRule(mr_td=, compose_hash=, os_image_hash=)` (at least one field; a field never
matches an unmeasured, empty value); `pins` is a `PinStore` (`MemoryPins()` by default,
reset at process exit; `FilePins(path)`, anything with `get`/`set`, or `"off"`);
`decide(DecideInput) -> bool` (may be async) is called only for enclaves the earlier rules
accepted, with `first_use` for that enclave's own pin key, and can only veto. Pins are written
only when the whole attestation is accepted; reading, judging and writing one store is
serialised within the process. `FilePins` writes snake_case, reads camelCase too, and
replaces the file atomically through a uniquely named sibling temp file.

**`Verifiers(tdx_quote, gpu_evidence, tls_spki=None)`**; `default_verifiers(pccs_url=INTEL_PCS_URL, ...)`,
`dcap_verifier(pccs_url, collateral_ttl)` (concurrent cold misses share one collateral fetch),
`nras_verifier(url, jwks_url, http)`, `tls_spki(host)`. Unreachable Intel collateral, NRAS, or a
JWKS that cannot be fetched or parsed raise `TeeError("verifier_unavailable", retryable=True)`;
a quote Intel rejects is a failed `quote` check. NRAS answers must be exactly
`[["JWT", overall], {gpu: token, ...}]`; every token is verified (key by `kid`, `exp` required)
and the overall token's `eat_nonce` must be our nonce.

**`AttestedClient(attestor, provider, wire=None, attest=600.0, signatures="await", require=None, on_unverified="stop", http=None, pinned_client_factory=None, signature_waits=(0.5, 1, 2, 3, 5, 8, 13), read_deadline=120.0)`**
- Every option is validated when the client is built; a bad value raises `unsupported_request`.
- `wire`: `"e2ee"` (default when offered: `nearai-v3` for NEAR, `dstack-v1` for Venice) or
  `"tls-pinned-gateway"` (NEAR; the connection only completes with the SPKI the gateway
  attested). The pinned wire needs an `https` provider URL (checked when built and at every
  dispatch), uses a client built from fixed settings (no proxies or environment) and refuses
  redirects.
- `attest`: `"per-call"` or a TTL in seconds (default 600, i.e. 10 minutes; 0 means no reuse).
- `signatures`: `"await"` (hold the reply until checked), `"background"` (hand it over, check
  after; `read_deadline` seconds from dispatch for the reply to be read, else the check ends
  `none`, "incomplete"), `"off"`. `signature_waits` are the seconds between signature polls
  (the defaults add up to 32.5 s, plus HTTP time and any `Retry-After`).
- `require`: `"exact"` (default for every provider) or `"signer"`. `signer` proves only that
  an attested key signed some text, not that this reply came from it: never execute tool calls
  on it.
- `await chat_completions(body) -> dict` (non-stream; the SSE that e2ee forces is folded into
  one completion), `stream_chat_completions(body)` (async iterator of chunks),
  `await post_chat(body) -> httpx.Response`, `await send(url, body_bytes, headers)`,
  `transport()`, `await settle() -> Stats` (waits for every background check, including ones
  registered while it waits), `.stats`.
- `.last` and `.attestation` are diagnostic: they hold the most recent call's proof and
  attestation, and a concurrent call can overwrite them. Use receipts for per-call records.
- E2EE replies are buffered: in `await` mode the first streamed chunk arrives after the whole
  reply was opened and its signature checked.
- Hashes are over the raw bytes on the wire. Requests send `accept-encoding: identity`; a
  reply with any other `content-encoding` gets binding `none` ("compressed reply").
- A reply whose events carry an empty id, or different ids, gets binding `none`.

**Codecs.** Each carries only the request shape SPEC §8.2 / §8.3 lists and refuses anything
else (`unsupported_request`, naming the field) before anything is sent: for example
`response_format` with a `json_schema` (it would travel readable) or legacy `functions`.
- `nearai-v3` (NEAR) seals message content, names, reasoning, refusals, audio data, tool
  definitions (including `parameters: null`, sealed as `"null"`) and tool calls, each bound to
  your key and its field path. Model, sampling and routing fields stay visible. Use NEAR for
  tool calls.
- `dstack-v1` (Venice) seals message content only. Requests carrying `tools`, `tool_choice`,
  tool calls, `name`, `audio` or `refusal` are refused; the TypeScript tools-in-text shim is
  not ported.
- **Venice limit (SPEC §13):** `dstack-v1` does not bind the reply key. Your key travels in a
  header the enclave does not authenticate, so a relay can substitute its own key and read
  the reply (and any prompt text the reply quotes). The request itself stays sealed. Use NEAR
  when the answer is sensitive.

**Errors**: `TeeError(code, message, retryable)` with `code` from SPEC §11:
`evidence_unavailable`, `evidence_malformed`, `verifier_unavailable`, `attestation_rejected`,
`measurements_changed`, `signature_unavailable`, `signature_mismatch`, `e2ee_failed`,
`reply_unsealed`, `transport_stopped`, `unsupported_request`, `network_error`. A failed
inference request (DNS, connect, TLS, a broken body) is `network_error` with the httpx
exception as `__cause__`; a TLS pin mismatch is a `network_error` that says `TLS_PIN_MISMATCH`
and is not retryable. Upstream HTTP errors (e.g. 402) come back as the `httpx.Response`;
`chat_completions` raises `httpx.HTTPStatusError` for them.

**Receipts**: `on_receipt` gets an `AttestationReceipt` for every attestation attempt and a
`ReplyReceipt` (binding, signer, hashes, response id) for every reply check.

## Adding a provider

Subclass `Provider` and fill in where evidence comes from and how the wire works; the checks,
pins, caching, sealing and signature logic are shared.

```python
from tee_attest import NEARAI_V3, E2eeWire, Evidence, Provider, SignedText
from tee_attest.providers import as_report, bearer, get_json


class Acme(Provider):
    wires = ("e2ee",)
    bytes_preserved = True  # it forwards our bytes unchanged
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

## Universal engine

`tee_attest.universal` answers a different question from the rest of this package: is this
hardware evidence (Intel TDX, AMD SEV-SNP, AWS Nitro) genuine, and is it bound to what I
expect? The contract is [`spec/UNIVERSAL.md`](../spec/UNIVERSAL.md). It does not seal prompts
or check reply signatures.

It hosts the WebAssembly module every other surface runs ([`wasm/`](../wasm/README.md)) with
`wasmtime`, and passes the shared vectors in `spec/vectors/universal/`. `wasmtime` is an
optional extra, and importing `tee_attest` does not import it:

```sh
uv add "tee-attest[universal] @ git+https://github.com/tzarebczan/tee-attest.git@<commit>#subdirectory=python"
```

**The module file is not shipped inside the Python package yet.** Give `UniversalEngine` the
path of `tee_attest.wasm` (it is in `wasm/pkg/` of this repository) or its bytes, or set
`TEE_ATTEST_WASM`. From a checkout it is found without either. The module is the verifier:
load it only from a place you trust as much as this package.

```python
from tee_attest.universal import UniversalEngine, UniversalEngineError

engine = UniversalEngine("path/to/tee_attest.wasm")
try:
    verdict = engine.verify(
        {
            "provider": "aws-nitro",
            "evidence": {"document": f"base64:{attestation_document_base64}"},
            "expect": {"nonce": my_nonce_hex, "public_key": enclave_key_hex},
            "policy": {"measurements": {"allow": [{"pcr0": pcr0, "pcr1": pcr1, "pcr2": pcr2}]}},
        }
    )
except UniversalEngineError as error:  # the engine could not answer: not verified
    raise SystemExit(f"not verified: {error}")
if not verdict["ok"]:  # verdict["checks"] says which check failed
    raise SystemExit(f"not verified: {verdict['result']}")
```

- `verify(request, host=None)` returns the verdict of UNIVERSAL §3 as a dict. Bad evidence
  and a bad request do not raise: they are verdicts with `ok` false.
- The time comes from you: `host["now"]` (Unix seconds), by default this machine's clock.
  `host` may also carry `anchors` and `providers` (UNIVERSAL §2.2). A request can set none
  of them.
- The engine never fetches. When vendor collateral is missing the result is
  `verifier_unavailable`, and `verdict["error"]["needs"]` lists what to fetch and pass as
  `request["collateral"]`.
- Also: `inspect(request, host=None)`, `providers(host=None)`,
  `tls13_exporter(hash=..., exporter_master_secret=...)`, `version()`, and `call(op, input)`
  for the raw JSON interface.
- `UniversalEngineError` means the engine could not answer: the module is missing, has
  imports or exports that are not the engine's, trapped, or answered something that is not
  JSON or not a verdict. It is never a verdict. After a failure the instance is dropped and
  the next call starts a clean one. A request that `json` cannot write (bytes, NaN) raises
  `TypeError` or `ValueError` before the engine is called.
- Calls on one engine run one at a time (a lock). For work in parallel give each thread its
  own engine.

## Development

```sh
uv run pytest                                          # vectors + fake enclave/provider behaviour tests
uv run --with mypy mypy src e2e                        # types
uv run python e2e/live.py --env-file path/to/.env      # live: NEAR + Venice, real Intel DCAP and NVIDIA NRAS
```

`e2e/live.py` reads `NEAR_API_KEY` / `VENICE_API_KEY` from the environment, or from the
`.env` file named with `--env-file` (no other file is read). It never prints them and
writes `out/live-report.json`.
