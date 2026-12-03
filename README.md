# tee-attest

Check a confidential-AI provider's enclave yourself (by default once per 10 minutes, or
before every call), and only then send it a prompt: sealed to the key the enclave
attested, with the enclave's signature on each reply checked against the exact bytes you
exchanged.

Agents and new contributors: start with [`AGENTS.md`](AGENTS.md).

One protocol ([`spec/SPEC.md`](spec/SPEC.md)), shared test vectors, four implementations:

| | package | runtime | status |
|---|---|---|---|
| [`js/`](js/README.md) | `@tzarebczan/tee-attest` | Node ≥22.18 and browsers | reference |
| [`python/`](python/README.md) | `tee_attest` | Python ≥3.11 | port |
| [`rust/`](rust/README.md) | `tee-attest` | tokio | port |
| [`go/`](go/README.md) | `github.com/tzarebczan/tee-attest/go` | Go (see `go.mod`) | port |

Each package README has the private-install command (SSH or `gh` access to this repo
needed; pin a commit).

Is a provider/model verifiably usable right now? `tee-attest verify` (from the JS package)
prints one JSON object and exits 0 (ok), 1 (rejected), 2 (infrastructure/config) or
3 (canary refused for billing):

```sh
NEAR_API_KEY=… npx tee-attest verify --provider near --model Qwen/Qwen3.8-27B --canary
```

Providers: **NEAR AI Cloud** and **Venice** (both dstack on Intel TDX + NVIDIA GPUs).
Others plug in through one adapter; see [`spec/PROVIDERS.md`](spec/PROVIDERS.md) for
what is checked per provider, the known gaps, and the candidates.

Extracted from desk-v2's `apps/web/src/agent/venice` and `private.ts` and from
zstack-security-scanner's `packages/tee-attest`, then generalised.

## What gets checked

A provider's own "verified: true" is never read. For every enclave behind a model, with
a nonce made for this attestation:

| check | proves |
|---|---|
| `quote` | Intel's DCAP signature chain on the TDX quote is genuine (collateral from Intel, not the provider) |
| `tcb` | the platform's patch level is one the policy accepts (default `UpToDate`) |
| `no-debug` | not a debug enclave (whose memory its host can read) |
| `nonce` | the quote commits to our nonce: not a replay |
| `signer-binding` | the quote commits to the enclave's signing address (gateway: and its TLS key) |
| `key-binding` | the key we encrypt to is the key behind that address (stops a relay swapping its own key in) |
| `tls-observed` | gateway: the TLS key we actually saw is the bound one (server runtimes) |
| `rtmr3` | the runtime event log replays to the measured register |
| `compose` | the app's compose file hash is bound in MRCONFIGID and the log |
| `gpu` | NVIDIA's service accepts the GPU evidence for our nonce; its tokens are checked against NVIDIA's keys here |
| `measurements` | the software is one you accept: allowlist, pinned on first use, or your callback (measured values only, never the report's claims) |

Only `tcb`, `rtmr3`, `compose` and `gpu` can be made optional; the others are the trust
anchors and a policy that names them is refused.

Then per request:

- **seal**: NEAR `nearai-v3` seals the content fields (messages, tool definitions and tool
  calls), each bound to its place; Venice `dstack-v1` seals message text (the JS package
  also moves tools into it). Anything else that could carry content is refused before
  sending. Or, on a server, pin TLS (https only, no redirects) to the attested gateway key.
- **open**: reply text that is not sealed to this request, or a tool call the relay wrote,
  is refused.
- **sign**: fetch the enclave's signature and judge it `exact` (it signed the hashes of
  our very bytes), `signer` (an attested key signed some text that does not commit to our
  bytes: weak, opt-in only, never enough to execute tools) or `none`. By configuration the
  reply is held until checked (`await`), checked after it is handed over (`background`,
  latching shut on failure), or not checked (`off`).

Every attestation and reply check emits a receipt you can log.

## Configured per call

| option | values | default |
|---|---|---|
| `attest` | `per-call` (fresh nonce every request) or a TTL (0: no reuse) | 10 minutes |
| `signatures` | `await`, `background`, `off` | `await` |
| `require` | `exact`, `signer` | `exact` |
| `wire` | `e2ee`, `tls-pinned-gateway` | `e2ee` |
| policy | TCB statuses, GPU required, optional checks | strict |
| measurements | allowlist, pins, accept-new, callback | in-memory pins (reset at process exit) |

Options are validated when the client is built; a typo is an `unsupported_request` error,
never a silently weaker setting.

## Tested end to end

Against the live providers, Intel PCS and NVIDIA NRAS:

- **Node** (`js/e2e/live.ts`): NEAR attestation (gateway TLS key observed and bound, model
  enclave with GPU), e2ee chat, a sealed tool call, streaming with per-call attestation,
  TLS-pinned chat with background signature check: every reply `exact`. A wrong TLS pin is
  refused. Venice attestation passes every check; Venice chat returned HTTP 402 (no credit
  on the test account), so it is not verified live.
- **Browser** (`js/e2e/browser.ts`, Chromium): full Intel and NVIDIA verification in the
  page through the bundled relay, e2ee chat with `exact` binding; the prompt crossed the
  proxy only sealed.
- **Python / Rust / Go**: each passes the shared vectors and its own fake-enclave suite,
  and its own live run gives the same result as Node (7 passed, Venice chat skipped):

| | unit + vector tests (2026-12-03, after spec v2) | live run |
|---|---|---|
| js | 82 (`pnpm check`) | `node --env-file=<.env> e2e/live.ts`, `e2e/browser.ts` |
| python | 266 + 1 SDK test (`uv run pytest`) | `uv run python e2e/live.py --env-file <.env>` |
| rust | 86 (`cargo test`, clippy clean) | `cargo run --example live` |
| go | 76 tests, 182 with subtests (`go test ./...`, vet clean) | `go run ./cmd/live` |

All four live runs on 2026-12-03 after the spec v2 fixes: 7 passed, Venice chat skipped
(HTTP 402); every NEAR reply `exact`; a wrong TLS pin refused as a non-retryable
`network_error`. The browser run verified NVIDIA's relayed keys against the pinned
intermediates. The README quick start was installed from Git into a clean project and
run against NEAR (`exact`).

Per-language notes: Python is async-only (httpx; works as an `AsyncOpenAI` transport).
Go uses a main-branch pseudo-version of `google/go-tdx-guest` (the released v0.3.1 cannot
report a non-UpToDate TCB status to a policy). Python, Rust and Go refuse tools on Venice's
`dstack-v1` wire; only JS has the tools-in-text shim.

## Ideas taken from other projects

From a survey of open-source verifiers (2026-12-03):
- **teep** (Go, AGPL; ideas only, no code): named checks with a policy deciding which must
  pass; per-provider known-gaps files.
- **@nearai/inference-sdk** (MIT): NRAS tokens verified against NVIDIA's JWKS with ES384 and
  a fixed issuer; untrusted CORS relays for collateral; the v3 field-encryption codec is
  ported from it.
- **Tinfoil** (Apache-2.0): measurement sources beyond trust-on-first-use (allowlists,
  callbacks); a structured report; relays as untrusted transport.
- **Phala dcap-qvl** (MIT/Apache): the DCAP verifier used in JS and Rust.
- **Phala ACI/1**: signed, archivable per-response receipts; the likely next provider format.

## Limits

Attestation shows which software runs, not that it is free of bugs: NEAR AI was breached
on 2026-11-08 through a flaw in software inside an attested enclave. Pins tell you when
the software changes; reviewing the change is still yours.

Not fixable in a client (SPEC §13): Venice's `dstack-v1` does not bind the reply key, so a
relay could read Venice answers; GPU evidence is not bound to the TD; an identical request
can be answered with an earlier signed reply (no client challenge in the signed text);
metadata (model, sizes, timing) stays visible; instances of one model share a signing key.

## Review

Reviewed 2026-12-03 by Codex (three passes: JS and spec security, port conformance, DevX
and agent use). Spec v2 and the fixes in all four packages follow from it; the protocol
limits it found are in SPEC §13.

## Layout

```
spec/SPEC.md         the protocol every implementation follows
spec/PROVIDERS.md    per-provider coverage, gaps, candidates
spec/vectors/        shared conformance vectors (crypto + recorded live evidence)
js/  python/  rust/  go/
```
