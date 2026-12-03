# tee-attest protocol specification

Version 1, 2026-12-03. This is the contract every implementation in this repository
(`js/`, `python/`, `rust/`, `go/`) follows. The TypeScript package is the reference;
where this document and it disagree, fix one of them.

An implementation is **conformant** when it passes every vector in `spec/vectors/` and
the behaviours in "Required behaviour" below are covered by its own tests.

## 1. Terms

- **Enclave**: a dstack confidential VM on Intel TDX, usually with NVIDIA GPUs in
  confidential-computing mode. It holds a secp256k1 **signing key**; its Ethereum-style
  address is the **signing address**.
- **Gateway**: an enclave a provider runs in front of its model enclaves (NEAR AI Cloud).
  Its quote binds the TLS key it serves.
- **Evidence** (a "report"): one enclave's JSON, as in §3.
- **Nonce**: 32 fresh random bytes, lowercase hex (64 chars), made by the client for
  each attestation. Never reused.

## 2. What an attestation proves, and what it does not

It proves which software runs, on genuine Intel and NVIDIA hardware, that the evidence
is fresh, and that the key we encrypt to and the key that signs replies belong to that
software. It does **not** prove the software is free of bugs (NEAR AI's 2026-11-08
breach was a bug inside an attested enclave). `measurements` (§5.11) only tells you when
the software changed; reviewing it is the operator's job.

## 3. Evidence format (dstack report)

Fields read (others are ignored and must not be trusted, in particular any
`verified`/`server_verification` the provider adds):

| field | type | use |
|---|---|---|
| `signing_address` | hex string, `0x` + 40 | the enclave's address |
| `signing_public_key` or `signing_key` | hex, 128 (x‖y) or 130 (`04`‖x‖y) | encryption target |
| `request_nonce` or `nonce` | hex 64 | echo of our nonce |
| `intel_quote` | hex | TDX quote (DCAP v4) |
| `nvidia_payload` | JSON text or null | NVIDIA evidence, posted to NRAS as is; its `nonce` must be ours |
| `event_log` | array or JSON text | dstack event log; else `info.tcb_info.event_log` |
| `tls_cert_fingerprint` | hex 64 | gateway only: sha256 of the TLS SPKI it claims |
| `info.tcb_info` | object or JSON text | carries `app_compose` (the compose file text) and possibly `event_log` |
| `info.compose_hash`, `info.os_image_hash`, `info.app_id` | hex | claims only; replaced by replayed values when present |

### Provider endpoints

**NEAR AI Cloud** (`https://cloud-api.near.ai/v1`, `Authorization: Bearer`)
- Evidence: `GET /attestation/report?model=M&nonce=N&signing_algo=ecdsa&include_tls_fingerprint=B`
  with header `x-no-aliasing: true`. Returns `{ gateway_attestation, model_attestations[] }`.
  Ask twice in parallel: `B=true` for the gateway (its report data binds TLS), `B=false`
  for the model enclaves (plain signer binding).
- Chat: `POST /chat/completions`, OpenAI-compatible.
- Signature: `GET /signature/{response_id}?model=M&signing_algo=ecdsa` →
  `{ text, signature, signing_address, signing_algo, signature_kind }`. 404 until written.

**Venice** (`https://api.venice.ai/api/v1`, `Authorization: Bearer`), `e2ee-*` models
- Evidence: `GET /tee/attestation?model=M&nonce=N` → one report (§3). No gateway.
- Signature: `GET /tee/signature?model=M&request_id={response_id}` → `{ text, signature, ... }`.
- Venice relays to dstack enclaves (on 2026-12-03 the same NEAR enclave, same address).

## 4. Quote verification (outside facts)

Implementations verify the TDX quote with Intel DCAP (collateral from Intel's PCS by
default, `https://api.trustedservices.intel.com`; a provider's PCCS is never the default).
The verifier yields **quote facts**:

```
tcb_status: string            e.g. "UpToDate"
advisory_ids: string[]
debug_enabled: bool           TDATTRIBUTES bit 0 (TUD.DEBUG)
report_data: 64 bytes
mr_td: 48 bytes
mr_config_id: 48 bytes
rt_mr3: 48 bytes
```

A quote that fails Intel's checks is a failed `quote` check (not an exception).
Collateral that cannot be fetched is an error with code `verifier_unavailable`
(retryable): never a pass, never a verdict on the enclave.

NVIDIA: POST `nvidia_payload` to `https://nras.attestation.nvidia.com/v3/attest/gpu`.
The response is `[["JWT", overall], {"GPU-0": token, ...}]`. Every token must verify
against `https://nras.attestation.nvidia.com/.well-known/jwks.json` with algorithm ES384
and issuer `https://nras.attestation.nvidia.com`. The overall token's claim
`x-nvidia-overall-att-result` must be `true`; its `eat_nonce`, when present, must equal
our nonce. 5xx/429/network → `verifier_unavailable`.

## 5. Checks

Each enclave produces an ordered list of named checks `{name, ok, detail, optional?}`.
Names are stable across languages. An enclave is ok when every check is ok or marked
optional by policy (`optional_checks`).

1. **quote**: Intel DCAP verified the quote. If not, stop: this is the only check.
2. **tcb**: `tcb_status ∈ policy.allowed_tcb_statuses` (default `["UpToDate"]`).
3. **no-debug**: `debug_enabled == false`.
4. **nonce**: echoed nonce (lowercased) `== nonce` AND `hex(report_data)[64:128] == nonce`.
5. **signer-binding**: let `a` = signing address without `0x`, lowercase.
   - model (and gateways without TLS binding): `hex(report_data)[0:64] == a ‖ "0"*24`.
   - gateway with TLS binding: `hex(report_data)[0:64] == hex(sha256(bytes(a) ‖ bytes(fp)))`,
     where `fp` is the observed SPKI sha256 if the client observed it, else the claimed
     `tls_cert_fingerprint`.
6. **key-binding** (model only): the encryption key, normalised to `04‖x‖y`, has
   `keccak256(x‖y)[12:] == a`. Without it a relay could keep a genuine quote and
   substitute its own key.
7. **tls-observed** (gateway, only when the client asked to pin TLS): the SPKI sha256
   the client saw on a TLS connection to the gateway host equals the one bound.
   A browser cannot see it; there this check is absent and the TLS-pinned wire unavailable.
8. **rtmr3**: replay the event log: start with 48 zero bytes; for each event with
   `imr == 3`: `d = sha384(le32(event_type) ‖ ":" ‖ utf8(event) ‖ ":" ‖ bytes(event_payload))`;
   if the event's `digest` is non-empty and `!= hex(d)` → fail; `rtmr = sha384(rtmr ‖ d)`.
   Result must equal `rt_mr3`.
9. **compose**: `c = sha256(utf8(info.tcb_info.app_compose))`; require `c` equal to the
   payload of the RTMR3 event named `compose-hash` AND `hex(mr_config_id) == "01" ‖ c ‖ "0"*30`.
   If the event log is missing or malformed, both `rtmr3` and `compose` fail.
10. **gpu** (model only, when `policy.require_gpu` (default true) or a payload exists):
    the GPU evidence's `nonce` equals ours and NRAS passes (§4).
11. **measurements** (enclaves that passed 1–10): see §6.

Measurements recorded for an enclave: `mr_td` (hex), `compose_hash` (from 9),
`os_image_hash` and `app_id` (from the RTMR3 events `os-image-hash` / `app-id` when
present, else the report's claims).

## 6. Measurement policy

Combinable, applied in this order:
- **allow**: a list of `{mr_td?, compose_hash?, os_image_hash?}`; a measurement must
  match one rule (omitted fields match anything).
- **pins** (trust on first use): key `"{provider}:{role}:{model}"` → list of
  `{mr_td, compose_hash, os_image_hash, pinned_at}`. First time a key is seen, every
  passing enclave's measurements are pinned (a model may be served by several builds).
  Afterwards an unknown measurement fails unless `accept_new` is set, in which case it is
  pinned. Pins are written only when every judged enclave passed.
- **decide**: a callback with the final say.

A rejection caused only by `measurements` has code `measurements_changed`.

## 7. Attestation result

`attest(provider, model)`: fresh nonce; fetch evidence; verify all enclaves
concurrently; apply §6. Succeeds when the gateway (if present) is ok and at least one
model enclave is ok. `trusted` = enclaves that are ok. Otherwise raise
`attestation_rejected` with one failure line per failed non-optional check
(`"{role} {address}: {check}: {detail}"`) and a human report.

`attest_cached(provider, model, ttl)`: reuse a passing result younger than `ttl`;
concurrent callers share one in-flight attestation; rejections are never cached.

## 8. Wires

### 8.1 Envelope (both codecs)

ECIES over secp256k1: ephemeral key `e`; `shared = x-coordinate of ECDH(e, recipient)`
(32 bytes); `key = HKDF-SHA256(ikm=shared, salt=none, info="ecdsa_encryption", 32)`;
12-byte random nonce; AES-256-GCM with optional associated data. Wire, lowercase hex:
`04‖ex‖ey (65) ‖ nonce (12) ‖ ciphertext ‖ tag (16)`. A sealed string is ≥ 186 hex
chars and starts with `04`. Decryption failure is `e2ee_failed`.

### 8.2 `dstack-v1` (Venice)

Request: every message's `content` (string, or text parts joined with `\n`; any non-text
part is refused) is sealed with no AAD; `reasoning_content`, `reasoning`,
`reasoning_details` are dropped; `stream` forced true. Headers:
`x-venice-tee-client-pub-key: <client 04‖x‖y>`, `x-venice-tee-model-pub-key: <model 04‖x‖y>`,
`x-venice-tee-signing-algo: ecdsa`.
Reply: in each SSE chunk, `choices[].delta|message` fields `content`, `reasoning_content`,
`reasoning`, `refusal` must be sealed to the client key (empty string allowed) and are
opened. Any `tool_calls`/`function_call` written by the relay is refused
(`reply_unsealed`). Tool definitions are not sealed by this codec: the reference moves
them into message text (`toolcalls.ts`, the "action block" format) and parses the model's
action blocks back into tool calls; an implementation without that shim must refuse
requests that carry `tools` or `tool_calls`.

### 8.3 `nearai-v3` (NEAR AI Cloud)

Headers: `x-signing-algo: ecdsa`, `x-client-pub-key: <client x‖y, 128 hex, no 04>`,
`x-model-pub-key: <model x‖y, 128 hex>`, `x-encryption-version: 3`,
`x-encrypt-all-fields: true`, `x-no-aliasing: true`.
Request AAD base: `utf8("nearai-e2ee-request-v3") ‖ 0x01 ‖ client(04‖x‖y, 65 bytes)`.
Each field is sealed with AAD `base ‖ 0x00 ‖ utf8(label)`:

| field | label |
|---|---|
| message `content` (string; arrays are `JSON.stringify`'d first) | `messages[].content` |
| message `reasoning_content`, `reasoning`, `name`, `refusal` | `messages[].<field>` |
| message `audio.data` | `messages[].audio.data` |
| message `tool_calls[].function.name` / `.arguments` | `messages[].tool_calls[].function.name` / `.arguments` |
| message `function_call.name` / `.arguments` | `messages[].function_call.name` / `.arguments` |
| `tools[].function.name`, `.description` | `tools[].function.name`, `tools[].function.description` |
| `tools[].function.parameters` (JSON-stringified) | `tools[].function.parameters` |
| `tool_choice.function.name` | `tool_choice.function.name` |
| top-level `function_call.name` | `function_call.name` |

Reply (no AAD): in `choices[].message|delta`, open `content` (or each content part's
`text`), `reasoning_content`, `reasoning`, `refusal`, `audio.data`,
`tool_calls[].function.name|arguments`, `function_call.name|arguments`,
`nearai_tool_result.output`. A present non-empty field that is not sealed is refused.

### 8.4 `tls-pinned-gateway` (NEAR, server runtimes only)

Plain OpenAI request over a TLS connection that only completes if the server's SPKI
sha256 equals the attested gateway's observed one (§5.7). Header `x-no-aliasing: true`.

## 9. Reply signatures

`request_hash = sha256hex(exact request body bytes sent)`;
`response_hash = sha256hex(exact response body bytes received)` (before decryption).
The reply id is the `id` of the JSON reply, or the `id` all SSE events share
(events naming different ids are refused).

Fetch the signature (poll on 404/429/5xx with backoff; other statuses end it). Recover
the EIP-191 signer: `keccak256("\x19Ethereum Signed Message:\n" ‖ len ‖ text)`,
signature `r‖s‖v` (v 27/28 or 0/1). Then:

- signer not among `trusted` addresses → binding **none**
- text matches the provider's expected text → binding **exact**
  - NEAR model enclave: `"{model}:{request_hash}:{response_hash}"`; NEAR gateway: `"{request_hash}:{response_hash}"`
  - Venice: undocumented; require `text` to end with `"{request_hash}:{response_hash}"`
- otherwise → binding **signer** (an attested enclave signed for this id, over bytes a
  relay re-serialized)

No signature after polling → **none**, code `signature_unavailable`.
A binding below the required one (`exact` default where the provider preserves bytes,
NEAR; `signer` for relays, Venice) is `signature_mismatch` (or `signature_unavailable`
for none).

## 10. Per-call configuration (the attested client)

| option | values | default |
|---|---|---|
| `wire` | `e2ee`, `tls-pinned-gateway` | `e2ee` if offered |
| `attest` | `per-call` or `{ttl}` | ttl 10 min |
| `signatures` | `await` (hold the reply until checked), `background` (hand over, check after), `off` | `await` |
| `require` | `exact`, `signer` | per provider (§9) |
| `on_unverified` (background) | `stop` (latch the client shut), `warn` | `stop` |

Only `.../chat/completions` under the provider's base URL is carried. Nothing is sent
before attestation succeeds. Every attestation and reply check emits a **receipt**
(kind, time, ok, provider, model, and for replies binding, signer, hashes, id).

## 11. Error codes

`evidence_unavailable` (retryable by status), `evidence_malformed`,
`verifier_unavailable` (retryable), `attestation_rejected`, `measurements_changed`,
`signature_unavailable`, `signature_mismatch`, `e2ee_failed`, `reply_unsealed`,
`transport_stopped`, `unsupported_request`, `network_error` (the inference request itself
failed: DNS, connect, TLS; a TLS pin mismatch is reported here and is not retryable).

Pin files are JSON `{ "<key>": [ { "mr_td", "compose_hash", "os_image_hash", "pinned_at" } ] }`;
readers also accept the camelCase spellings written by early versions.

## 12. Vectors

- `crypto.json`: addresses, EIP-191 recovery, sealed messages to open (with and without
  AAD), and messages that must fail to open.
- `live-*.json`: real evidence recorded from a provider with the nonce used and the quote
  facts Intel DCAP returned that day. Tests stub the quote verifier with those facts and
  the GPU verifier with a nonce comparison, then run every other check for real and expect
  all to pass; under a different nonce `nonce` must fail; with the `compose-hash` event's
  payload edited (digest cleared), `rtmr3` must fail.
Regenerate with `js/e2e/record-vectors.ts --live` (needs API keys).
