# tee-attest protocol specification

Version 2, 2026-12-03 (v2 follows an external review; changes are listed in §14). This is the contract every implementation in this repository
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
| `info.compose_hash`, `info.os_image_hash`, `info.app_id` | hex | claims only: shown in check details, never used for policy or pins |

Shape rules (all providers): a required string that is missing, empty or of another type
is `evidence_malformed` for that enclave, and that enclave fails while its siblings are
still judged (one bad replica does not abort the others). `nvidia_payload` is JSON text
or null; an object is malformed. The primary field name wins over its alias
(`signing_public_key` over `signing_key`, `request_nonce` over `nonce`) even when empty.

### Provider endpoints

**NEAR AI Cloud** (`https://cloud-api.near.ai/v1`, `Authorization: Bearer`)
- Evidence: `GET /attestation/report?model=M&nonce=N&signing_algo=ecdsa&include_tls_fingerprint=B`
  with header `x-no-aliasing: true`. Returns `{ gateway_attestation, model_attestations[] }`.
  Ask twice in parallel: `B=true` for the gateway (its report data binds TLS), `B=false`
  for the model enclaves (plain signer binding). `gateway_attestation` must be present and
  `model_attestations` must be a non-empty array; anything else is `evidence_malformed`
  (a model-only response is not accepted for NEAR).
- Chat: `POST /chat/completions`, OpenAI-compatible.
- Signature: `GET /signature/{response_id}?model=M&signing_algo=ecdsa` (the id is
  path-segment encoded: a space is `%20`, never `+`) →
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
The response must be exactly `[["JWT", overall], {"GPU-0": token, ...}]`: a two-element
array, the first `["JWT", <string>]`, the second an object whose every value is a string
(at least one). Any other shape fails `gpu`. Every token, overall and detached, must
verify against NVIDIA's JWKS with algorithm ES384, issuer `https://nras.attestation.nvidia.com`,
and a present, unexpired `exp`. The key is chosen by the token's `kid`; a token without a
`kid`, or a `kid` matching no key or several, fails. The overall token's claim
`x-nvidia-overall-att-result` must be `true` and its `eat_nonce` must be present, a string,
and equal our nonce. 5xx/429/network, or a key set that cannot be fetched or parsed →
`verifier_unavailable`.

JWKS source: `https://nras.attestation.nvidia.com/.well-known/jwks.json`, authenticated by
TLS to NVIDIA. A key set fetched any other way (a page reaching it through a relay) is
not authenticated by that TLS, so each key used must carry an `x5c` chain whose leaf is
the key, signed by a pinned NVIDIA intermediate: SPKI sha256 of "NVIDIA Attestation Service
GPU Intermediate 004" `fd32837f954e2c45db073105166dfe6985ae0480bb113fba63b091a75affe896`
(to 2029-12-08) or "… Intermediate 005" `ba14d00377699189b6762c22c744a9dbdc62aa9396097ada7150426c6ff39afc`
(to 2030-10-08), read from the live JWKS on 2026-12-03. NVIDIA does not publish the root
("NVIDIA Attestation Service CA 001") that we could find; the pin list is configurable.
This applies to browsers (JS); the server ports always fetch NVIDIA's URL directly.

## 5. Checks

Each enclave produces an ordered list of named checks `{name, ok, detail, optional?}`.
Names are stable across languages. An enclave is ok when every check is ok or marked
optional by policy (`optional_checks`).

Only `tcb`, `rtmr3`, `compose` and `gpu` may be optional. `quote`, `no-debug`, `nonce`,
`signer-binding`, `key-binding`, `tls-observed` and `measurements` are the trust anchors:
a policy naming one of them is refused at construction with `unsupported_request`.

1. **quote**: Intel DCAP verified the quote. If not, stop: this is the only check.
2. **tcb**: `tcb_status ∈ policy.allowed_tcb_statuses` (default `["UpToDate"]`).
3. **no-debug**: `debug_enabled == false`.
4. **nonce**: echoed nonce (lowercased) `== nonce` AND `hex(report_data)[64:128] == nonce`.
5. **signer-binding**: let `a` = signing address without `0x`, lowercase.
   - model (and gateways without TLS binding): `hex(report_data)[0:64] == a ‖ "0"*24`.
   - gateway with TLS binding: `hex(report_data)[0:64] == hex(sha256(bytes(a) ‖ bytes(fp)))`,
     where `fp` is the observed SPKI sha256 if the client observed it, else the claimed
     `tls_cert_fingerprint`. Fingerprints are validated as 64 hex chars before any use or
     display.
6. **key-binding** (model only): the encryption key, normalised to `04‖x‖y`, has
   `keccak256(x‖y)[12:] == a`. Without it a relay could keep a genuine quote and
   substitute its own key.
7. **tls-observed** (gateway, only when the client asked to pin TLS): ok only when the
   client observed an SPKI sha256 on a TLS connection to the gateway host AND that observed
   value satisfies the binding in 5. Only then is it exposed as the gateway's pin.
   A browser cannot see it; there this check is absent and the TLS-pinned wire unavailable.
8. **rtmr3**: replay the event log: start with 48 zero bytes; for each event with
   `imr == 3`: `d = sha384(le32(event_type) ‖ ":" ‖ utf8(event) ‖ ":" ‖ bytes(event_payload))`;
   if the event's `digest` is non-empty and `!= hex(d)` → fail; `rtmr = sha384(rtmr ‖ d)`.
   Result must equal `rt_mr3`.
9. **compose**: `c = sha256(utf8(info.tcb_info.app_compose))`; require `c` equal to the
   payload of the RTMR3 event named `compose-hash` AND `hex(mr_config_id) == "01" ‖ c ‖ "0"*30`.
   If the event log is missing or malformed, both `rtmr3` and `compose` fail.
   Event log rules: a JSON array (after decoding JSON text; `null` is malformed);
   `imr` and `event_type` are integers (JSON numbers with no fractional part) with
   `0 ≤ imr ≤ 3` and `0 ≤ event_type < 2^32`; `digest` and `event_payload` are hex, an
   optional `0x` prefix ignored. `app_compose` must be a string; the empty string is
   valid and is hashed like any other.
   A log whose RTMR3 events can be read in two ways is malformed: an event with `imr == 3`
   whose name contains `:`, or more than one event with `imr == 3` named `compose-hash`,
   `os-image-hash` or `app-id`. The digest joins type, name and payload with `:`, so
   (`app-id`, `3a ‖ rest`) and (`app-id:`, `rest`) extend RTMR3 with the same value: without
   this rule a guest that can emit events could relabel its log so that the only event
   still named `app-id` is one it wrote itself.
10. **gpu** (model only, when `policy.require_gpu` (default true) or a payload exists):
    the GPU evidence's `nonce` equals ours and NRAS passes (§4).
11. **measurements** (enclaves that passed 1–10): see §6.

Measurements recorded for an enclave are measured values only: `mr_td` (hex, from the
quote); `compose_hash` (from 9, only when `rtmr3` and `compose` both passed, else empty);
`os_image_hash` and `app_id` (the payloads of the RTMR3 events `os-image-hash` / `app-id`,
only when `rtmr3` passed, else empty; an event present with an empty payload is the empty
string). The report's `info.*` claims never fill a measurement; a check detail may show them
labelled as claims.

## 6. Measurement policy

Combinable, applied in this order:
- **allow**: a list of `{mr_td?, compose_hash?, os_image_hash?}`; a measurement must
  match one rule (omitted fields match anything). A rule field never matches an empty
  (unmeasured) value, and a rule with no fields is refused at construction.
- **pins** (trust on first use): key `"{provider}:{role}:{model}"` → list of
  `{mr_td, compose_hash, os_image_hash, pinned_at}`. First time a key is seen, every
  passing enclave's measurements are pinned (a model may be served by several builds).
  Afterwards an unknown measurement fails unless `accept_new` is set, in which case it is
  pinned. "First use" is decided per pin key, never across keys. Pins are written only
  when the whole attestation is accepted (§7), never for a rejected one. Within one
  process, judging and writing a pin store is serialised (read, judge, write as one step);
  the file store writes a uniquely named sibling temp file and renames it into place.
- **decide**: a callback with the final say, called only for enclaves every earlier rule
  accepted, with `first_use` for that enclave's own key. It can veto, never rescue.

A rejection whose failed non-optional checks are all named `measurements` (decided from
the structured check names, not from text) has code `measurements_changed`.

## 7. Attestation result

`attest(provider, model)`: fresh nonce; fetch evidence; verify all enclaves
concurrently; apply §6. Succeeds when the gateway (if present) is ok and at least one
model enclave is ok. `trusted` = enclaves that are ok. Otherwise raise
`attestation_rejected` with one failure line per failed non-optional check
(`"{role} {address}: {check}: {detail}"`) and a human report.

Every attempt emits exactly one attestation receipt, including attempts that end in
`evidence_unavailable`, `evidence_malformed`, `verifier_unavailable` or a pin-store error
(then `ok: false`, `failures: ["<error code>: <message>"]`).

`attest_cached(provider, model, ttl)`: reuse a passing result younger than `ttl`;
concurrent callers share one in-flight attestation (lookup and flight registration are
one atomic step); rejections are never cached. `ttl = 0` never reuses a finished result.
`invalidate` bumps a generation counter; a flight started under an older generation
still answers its own waiters but is not written to the cache. A flight is owned by the
attestor, not by its waiters: if every waiter cancels it still finishes and cleans up.
Returned attestations are immutable (or deep copies): a caller cannot change the keys
later requests trust.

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

Request shape (refuse anything else with `unsupported_request`, naming the field, before
anything is sent): top-level keys `model`, `messages`, `stream`, `stream_options`,
`temperature`, `top_p`, `max_tokens`, `max_completion_tokens`, `n`, `stop`, `seed`,
`presence_penalty`, `frequency_penalty`, `logit_bias`, `logprobs`, `top_logprobs`, `user`,
`reasoning_effort`, `response_format` (only `{type: "text"}` or `{type: "json_object"}`),
plus, with the tool shim, `tools`, `tool_choice` (`"auto"` or `"none"`; `"none"` sends no
tool text; `"required"` and a named function are refused) and `parallel_tool_calls`
(`true` only). Messages: roles `system`, `developer`, `user`, `assistant` (and `tool` with the
shim); keys `role`, `content` and the dropped reasoning keys (and, with the shim, `tool_calls`,
`tool_call_id`). `name`, `audio`, `refusal` and `function_call` are refused.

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

Request shape (refuse anything else with `unsupported_request`, naming the field, before
anything is sent): the top-level keys of §8.2 plus `tools` (each `{type: "function",
function: {name, description?, parameters?, strict?}}`), `tool_choice` (`"auto"`, `"none"`,
`"required"`, or `{type: "function", function: {name}}`), `parallel_tool_calls`,
`function_call` (`"auto"`, `"none"` or `{name}`). `response_format` with `json_schema` is
refused: its schema would travel readable. Legacy top-level `functions` is refused.
Messages: roles `system`, `developer`, `user`, `assistant`, `tool`, `function`; keys
`role`, `content`, `name`, `refusal`, `reasoning_content`, `reasoning`, `audio`
(`{id?, data?}`), `tool_calls` (`[{id, type: "function", function: {name, arguments}}]`),
`tool_call_id`, `function_call`. A present `tools[].function.parameters` (including `null`)
is sealed as its JSON text.

Reply (no AAD): in `choices[].message|delta`, open `content` (or each content part's
`text`), `reasoning_content`, `reasoning`, `refusal`, `audio.data`,
`tool_calls[].function.name|arguments`, `function_call.name|arguments`,
`nearai_tool_result.output`. A present non-empty field that is not sealed is refused.
Containers are shape-checked before opening: `content` is a string, null, or an array of
objects each with a string `text`; `audio` an object; `tool_calls` an array of objects
whose `function` is an object; `function_call` and `nearai_tool_result` objects. A
wrong-shaped container is `reply_unsealed`, never passed through.

Both codecs: a reply that is not valid UTF-8 is `reply_unsealed`.

### 8.4 `tls-pinned-gateway` (NEAR, server runtimes only)

Plain OpenAI request over a TLS connection that only completes if the server's SPKI
sha256 equals the attested gateway's observed one (§5.7). Header `x-no-aliasing: true`.
The provider base URL must be `https:`: checked when the client is built and again at
every dispatch. The pinned client is built from fixed settings (no inherited dial hooks,
proxies or global transports), refuses redirects and never falls back to plain HTTP.

## 9. Reply signatures

`request_hash = sha256hex(exact request body bytes sent)`;
`response_hash = sha256hex(exact response body bytes received)` (before decryption).
The reply id is the `id` of the JSON reply, or the `id` all SSE events share
(events naming different ids are refused).

Hashes are over the raw bytes on the wire: an implementation never decodes a content
encoding before hashing. Requests send `accept-encoding: identity`; a reply carrying any
other `content-encoding` gets binding **none** ("compressed reply").

The reply id must be a non-empty string; an empty id, or SSE events with different ids
(an empty one counts as different), give binding **none**.

Fetch the signature (poll on 404/429/5xx with backoff; other statuses end it). Recover
the EIP-191 signer: `keccak256("\x19Ethereum Signed Message:\n" ‖ len ‖ text)`,
signature `r‖s‖v`, `v ∈ {0, 1, 27, 28}` only (any other v is malformed). High-`s`
signatures are accepted (normalised to low-`s` with the parity flipped before
recovery). Then:

- signer not among `trusted` addresses → binding **none**
- text matches the provider's expected text → binding **exact**
  - NEAR model enclave: `"{model}:{request_hash}:{response_hash}"`; NEAR gateway: `"{request_hash}:{response_hash}"`
  - Venice: undocumented; require `text` to end with `"{request_hash}:{response_hash}"`
- otherwise → binding **signer**: an attested address signed the returned text. That
  text does not commit to our bytes, and the signature endpoint and id are supplied by
  the untrusted relay, so a signature from a different exchange qualifies. `signer` says
  only that the enclave key is alive; it does **not** associate this reply with the
  enclave.

No signature after polling → **none**, code `signature_unavailable`.
The required binding defaults to `exact` for every provider. `signer` must be asked for
explicitly and is unsuitable for executing tool calls. A binding below the required one
is `signature_mismatch` (or `signature_unavailable` for none).

## 10. Per-call configuration (the attested client)

| option | values | default |
|---|---|---|
| `wire` | `e2ee`, `tls-pinned-gateway` | `e2ee` if offered |
| `attest` | `per-call` or `{ttl}` | ttl 10 min |
| `signatures` | `await` (hold the reply until checked), `background` (hand over, check after), `off` | `await` |
| `require` | `exact`, `signer` | `exact` |
| `on_unverified` (background) | `stop` (latch the client shut), `warn` | `stop` |

Options are validated when the client is built: any other value (a typo, wrong case,
`none` for `require`) is `unsupported_request`. Omitted TTL means 10 minutes; an explicit
0 means no reuse.

Only `POST {base path}/chat/completions` on the provider's origin is carried: the path
must equal it exactly (no prefix match: `/v10/...` is not under `/v1`). Inference
requests never follow redirects. Nothing is sent before attestation succeeds.
The latch is checked when a request is admitted and again immediately before dispatch;
a request admitted before the latch closed may finish. In background mode, every check
is tracked from dispatch until it completes; reading the reply has a deadline (default
120 s), after which the check ends with binding **none** ("incomplete"). `settle` waits for
every tracked check, including ones registered while it waits.

A non-streaming caller gets the opened SSE stream folded into one chat completion: each
event's `choices[].delta` or `choices[].message` contributes; string fields `content`
(or the concatenated `text` of content parts), `reasoning_content`, `reasoning` and
`refusal` concatenate; `tool_calls` fold by `index` (id, name and arguments
concatenated); `function_call` name and arguments concatenate; `audio` keeps the last
`id` and concatenates `data`; `nearai_tool_result` is kept as the last one seen;
`finish_reason` is the last non-null. `index` values must be non-negative integers (no
fractional part), otherwise `reply_unsealed`. Every attestation and reply check emits a **receipt**
(kind, time, ok, provider, model, and for replies binding, signer, hashes, id).

## 11. Error codes

`evidence_unavailable` (retryable by status), `evidence_malformed`,
`verifier_unavailable` (retryable), `attestation_rejected`, `measurements_changed`,
`signature_unavailable`, `signature_mismatch`, `e2ee_failed`, `reply_unsealed`,
`transport_stopped`, `unsupported_request`, `network_error` (the inference request itself
failed: DNS, connect, TLS, a broken body; the original error is kept as the cause; a TLS
pin mismatch is reported here, says `TLS_PIN_MISMATCH`, and is not retryable).
Implementations never surface a native transport error in place of `network_error`, and
malformed evidence is always `evidence_malformed`, never a bare exception or panic.

Pin files are JSON `{ "<key>": [ { "mr_td", "compose_hash", "os_image_hash", "pinned_at" } ] }`;
readers also accept the camelCase spellings written by early versions.

## 12. Vectors

- `crypto.json`: addresses, EIP-191 recovery, sealed messages to open (with and without
  AAD), and messages that must fail to open.
- `live-*.json`: real evidence recorded from a provider with the nonce used and the quote
  facts Intel DCAP returned that day. Tests stub the quote verifier with those facts and
  the GPU verifier with a nonce comparison, then run every other check for real and expect
  all to pass; under a different nonce `nonce` must fail; with the `compose-hash` event's
  payload edited (digest cleared), `rtmr3` must fail; with the `key-provider` event cut at
  the first `:` of its payload (same RTMR3), `rtmr3` and `compose` must fail.
Regenerate with `js/e2e/record-vectors.ts --live` (needs API keys).

## 13. Known limits (not fixable in a client)

- **The allow rules and pins of §6 do not pin the kernel.** `compose_hash` and
  `os_image_hash` are written into RTMR3 by the guest's own kernel, and `mr_td` covers only
  the firmware. A host that boots the genuine firmware with its own kernel and initrd can
  replay the expected events and set MRCONFIGID, and passes a rule or pin on those three
  values. The kernel and initrd are in `rtmr1` and `rtmr2` and the firmware's configuration
  in `rtmr0`, which this version neither records nor pins. The universal engine
  ([UNIVERSAL.md](UNIVERSAL.md) §7.2) refuses a rule on a guest-written value that does not
  also pin `mr_td`, `rtmr0`, `rtmr1` and `rtmr2`; until this specification's pin record
  grows those fields, verify a dstack enclave's measurements through that engine when the
  host is in your threat model. Fixable here, by a version 3 pin record; not done.
- **Venice `dstack-v1` does not bind the reply key.** The client key travels in a header
  the enclave does not authenticate, so a relay can substitute its own key and read the
  reply (and any prompt text the reply quotes). The request itself stays sealed. Use NEAR
  `nearai-v3` (which binds the client key into every field's AAD) when the answer is
  sensitive. Needs a provider protocol change.
- **`signer` binding** proves only that the enclave key signed something (§9).
- **GPU evidence is not bound to the TD.** The CPU quote and the NVIDIA evidence each
  carry our nonce, but nothing in the TD report commits to that GPU, so good GPU evidence
  obtained elsewhere for the same nonce could be paired with a GPU-less VM. Needs the
  measured software to attest the GPU session.
- **Exact bindings can be replayed for identical requests.** The signed text covers the
  hashes of the request and reply but no client challenge, so a relay can answer an
  identical request byte-for-byte with an earlier signed reply.
- **Metadata stays visible**: model, sizes, timing, routing and sampling fields.
- Instances of one model share a signing key: a signature does not say which replica
  answered.

## 14. Changes in version 2

Trust-anchor checks cannot be optional; `tls-observed` requires the observed key to be
the bound one; measurements are measured values only; strict NRAS response shape,
required `eat_nonce` and `exp`, pinned intermediates for relayed key sets; outbound
request allowlists for both codecs and reply container shape checks; HTTPS-only,
no-redirect, exact-path dispatch; `require` defaults to `exact` everywhere and options
are validated; per-key first use, pins written only on acceptance, generation-checked
cache; latch rechecked at dispatch; receipts for every attempt; raw-byte hashing; v
restricted to 0/1/27/28; SSE aggregation keeps `message` events and every opened field.
