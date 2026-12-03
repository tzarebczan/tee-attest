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

## Changing it

- The spec is the contract; `js/` is the reference. Change the spec and all four packages
  together, and add a test for each behaviour in each package.
- Never print or commit API keys. Live runs read `NEAR_API_KEY` / `VENICE_API_KEY` from the
  environment or a dotenv file you pass explicitly.

| | unit + vectors | live |
|---|---|---|
| js | `pnpm check` | `node --env-file=<.env> e2e/live.ts`, `e2e/browser.ts` |
| python | `uv run pytest` | `uv run python e2e/live.py --env-file <.env>` |
| rust | `cargo test && cargo clippy --all-targets -- -D warnings` | `cargo run --example live` |
| go | `go test ./... && go vet ./...` | `go run ./cmd/live` |
