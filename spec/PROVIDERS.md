# Providers: what is checked, and the known gaps

Every gap below is written down rather than hidden (an idea taken from teep's
`attestation_gaps` files). Measured 2026-12-03 with `js/e2e/live.ts` unless stated.

## NEAR AI Cloud — supported

| | |
|---|---|
| Evidence | gateway + model enclaves, Intel TDX + NVIDIA GPU (dstack) |
| Wires | `e2ee` with `nearai-v3` (the content fields listed in SPEC §8.3 sealed, tools included; model and sampling fields stay visible; any other content-bearing field, such as a `json_schema` response format, is refused before sending); `tls-pinned-gateway` (server runtimes, https only) |
| Reply signature | model enclave signs `model:sha256(req):sha256(resp)` over the exact bytes → `exact` |
| Live result | every check passes; e2ee chat, sealed tool call, streaming and TLS-pinned chat all `exact` |

Gaps:
- On the `e2ee` wire the NEAR gateway still sees request metadata (model, sizes, timing)
  and could drop or delay requests. It cannot read or forge content.
- On the `tls-pinned-gateway` wire, the gateway enclave decrypts the prompt. That is
  attested code, but it is a second enclave in the trust path.
- Measurements are pinned on first use; NEAR does not publish reference values we could
  check against (`allow` lists are supported once it does).
- Encryption version 1 headers are refused (HTTP 421); only v3 is implemented.
- A relay can answer an identical request with an earlier signed reply byte for byte:
  the signed text carries no client challenge (SPEC §13).
- Not used yet: `compose_manager_attestation` (a second quote over the compose manager's
  action log) and `ohttp_attestation`. Both are present in reports.

## Venice — supported (attestation verified live; chat not verified live)

| | |
|---|---|
| Evidence | model enclave only (Venice relays to dstack enclaves; on 2026-12-03 the same NEAR enclave) |
| Wire | `e2ee` with `dstack-v1` (message content sealed; tools moved into sealed text by the JS shim) |
| Reply signature | undocumented layout; `exact` when the signed text ends with the hashes of our bytes. `exact` is required by default; `signer` only on request |
| Live result | every attestation check passes; chat returned HTTP 402 (the test account has no credit) |

Gaps:
- Tool definitions, tool calls and results are not sealed by the codec itself. The JS
  package moves them into sealed message text; the Python, Rust and Go packages refuse
  requests that carry tools on this wire.
- **The reply key is not bound** (SPEC §13): the client's public key travels in a header the
  enclave does not authenticate, so a relay could have the answer sealed to its own key
  and read it. The prompt itself stays sealed. Use NEAR when the answer is sensitive.
- A `signer` binding means only that the enclave's key signed some text; the signature
  endpoint and id come from the relay, so it does not tie the reply to the enclave. Never
  execute tool calls on it. It is off unless you ask for `require: "signer"`.
- The JS tool shim honours `tool_choice` `"auto"` and `"none"` only; `"required"`, a named
  function and `parallel_tool_calls: false` are refused rather than silently ignored.
- Venice's signed-text format and published measurements are undocumented.

## Gaps common to both

- GPU evidence is not bound to the TD that serves the model (SPEC §13).
- Intel collateral: `dcap-qvl` may fetch a CRL from a URL embedded in the quote's
  certificate before the chain is verified. In a page CORS limits that; on a server it is
  an outbound request to a URL the provider chose. Run server verifiers with egress limited
  to Intel's and NVIDIA's hosts if that matters to you.
- In a page, NVIDIA's key set arrives through your relay; each key used must chain to a
  pinned NVIDIA intermediate (SPEC §4). When NVIDIA moves to a new intermediate, browser
  GPU checks fail closed (`gpu` check fails with "not a pinned NVIDIA intermediate") until
  the pin list is updated (`nras.pinnedIntermediates`).

## Candidates (not implemented)

From the survey in the top-level README; endpoints confirmed from their open-source clients.

- **Tinfoil**: AMD SEV-SNP or Intel TDX; HPKE body encryption (EHBP); measurements
  pinned to Sigstore-signed GitHub releases. Needs an SEV-SNP verifier and an HPKE codec.
- **Phala / RedPill (ACI/1)**: `GET /v1/aci/attestation?nonce=`; report_data is the
  sha256 of a JSON statement binding a keyset digest; per-response signed receipts (JCS +
  ed25519). Needs an ed25519 receipt verifier and the ACI report_data rule.
- **Chutes**: `GET /chutes/{chute}/evidence?nonce=`, ML-KEM-768 + ChaCha20-Poly1305
  encryption, `/e2e/invoke`. Needs a post-quantum codec.
- **Privatemode**, **OpenSecret/Maple** (AWS Nitro): different hardware roots; out of scope
  for the dstack verifier.

Adding a dstack-based provider is one adapter (see the README). A non-dstack provider
needs a new evidence verifier behind the same check/report model.
