# Using and changing tee-attest (for agents)

## Using it

Read `spec/SPEC.md` §§5–11 and the README for your language.

- Use the provider's exact model id. Start with NEAR for anything with tools: its
  `nearai-v3` wire seals tools field by field. Venice's `dstack-v1` cannot bind the reply
  key (SPEC §13): a relay could read Venice answers.
- The default reuses a passing attestation for 10 minutes. When every call must use a
  fresh nonce: `attest: "per-call"` (JS), `attest="per-call"` (Python),
  `AttestMode::PerCall` (Rust), `PerCall: true` (Go).
- Default measurement pins live in memory and reset when the process exits. Use the file
  store (`filePins`, `FilePins`, …) for continuity, and reviewed allowlists when trust on
  first use is not enough.
- Keep signatures in `await` mode and `require` at `exact` (the default) before acting on a
  reply, above all before executing tool calls. `signer` does not tie a reply to the enclave.
- Turn SDK retries off (`maxRetries: 0`, `max_retries=0`, `option.WithMaxRetries(0)`): a
  signature failure happens after inference ran.
- Errors carry a stable `code` and `retryable` (SPEC §11). HTTP 402 is a billing block, not
  an attestation result. `measurements_changed` means the deployment changed: inspect the
  receipt's measurements before approving with `acceptNew` once.
- A quick yes/no for a provider/model: `tee-attest verify --provider near --model <id> [--canary]`
  (JSON on stdout; exit 0 ok, 1 rejected, 2 infrastructure/config, 3 billing).

## Using the universal verifier

Read `spec/UNIVERSAL.md` §2–§7. It verifies hardware evidence (Intel TDX, AMD SEV-SNP, AWS
Nitro) from any provider; it does not seal prompts or check reply signatures.

- From an agent, use the MCP server (`mcp/`): `verify_enclave` before sending a secret
  anywhere. Act on `safe_to_send_secrets`, not on your reading of the text.
- Always give `expect`: your own fresh nonce, the key you will encrypt to, or the TLS
  exporter of your own connection. Evidence bound to nothing you chose proves nothing about
  this exchange, and the verdict says so by failing a binding check.
- Always give `policy.measurements`. Left out, the `measurements` check fails. `"any"` proves
  genuine, non-debug hardware and nothing about which software runs.
- To check which workload runs (`browser-tee`, or any provider with the `workload/v1` binding),
  pin `expect.workload_digest`, `policy.workload_manifest` or both, from a source you trust and
  never from the endpoint (UNIVERSAL §8.3). The guest writes the digest itself, so the guest's own
  measurements must be pinned too; `"any"` is refused.
- `verifier_unavailable` is not a rejection: `error.needs` lists vendor collateral to fetch.
  The router and the MCP server fetch it for you; the engine alone never does.
- `trust_anchors: "custom"` means a host replaced a vendor root (tests, private
  deployments). Never treat such a verdict as production.
- The time and the trust roots come from the host, never from a request. Do not add a way
  around that.

## Changing it

- The spec is the contract; `js/` is the reference. Change the spec and all four packages
  together, and add a test for each behaviour in each package.
- The universal layer has its own contract, `spec/UNIVERSAL.md`, and its own engine,
  `rust/core`. Change the spec, the engine, the vectors (`js/e2e/universal-vectors.ts`, whose
  expectations are written by hand and checked against the engine before a file is written)
  and the JavaScript port (`js/src/universal/`) together. `wasm/pkg/` is committed: rebuild
  it with `node wasm/build.mjs` after any change to `rust/core`. The router, the MCP server
  and the Python and Go hosts all load that one file, so run their tests after a rebuild.
- A provider adapter is one file in `rust/core/src/providers/` (and its mirror in
  `js/src/universal/`). It may only turn evidence into a bundle. If an adapter needs a new
  check, the check goes into the engine, with vectors, for every provider.
- Set `CARGO_BUILD_JOBS=8` for Cargo builds on shared machines.
- Never print or commit API keys. Live runs read `NEAR_API_KEY` / `VENICE_API_KEY` from the
  environment or a dotenv file you pass explicitly.

| | unit + vectors | live |
|---|---|---|
| js | `pnpm check` | `node --env-file=<.env> e2e/live.ts`, `e2e/browser.ts` |
| python | `uv run pytest` | `uv run python e2e/live.py --env-file <.env>` |
| rust | `cargo test && cargo clippy --all-targets -- -D warnings` | `cargo run --example live` |
| go | `go test ./... && go vet ./...` | `go run ./cmd/live` |
| rust/core | `cargo test --workspace && cargo clippy --workspace --all-targets -- -D warnings` (in `rust/`) | |
| wasm | `node build.mjs && node --test test/*.test.js` | `node e2e/browser.mjs` (Chromium), `e2e/runtime.mjs` under `node`, `bun` and `deno run --allow-read`; `node bench.mjs` |
| python (universal) | `uv run pytest tests/test_universal.py` (part of `uv run pytest`) | |
| go/universal | `go test ./... && go vet ./...` (in `go/universal`, its own module) | |
| router | `pnpm install && pnpm check` | `TEE_ATTEST_LIVE=1 pnpm test` (Intel PCS and AMD KDS) |
| mcp | `pnpm install && pnpm check` | |
