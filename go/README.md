# tee-attest (Go)

Verify confidential-inference enclaves yourself (Intel TDX + NVIDIA GPU, dstack), on
every call: a fresh nonce, every check named and reported, measurement pins, prompts
sealed to the attested key, and the enclave's signature checked on each reply. NEAR AI
Cloud and Venice are built in; other providers plug in.

This is the Go implementation of [`spec/SPEC.md`](../spec/SPEC.md). It passes the shared
vectors in `spec/vectors/`.

## Install

Pin a commit you reviewed:

```sh
go get github.com/tzarebczan/tee-attest/go@<commit>
```

```go
import teeattest "github.com/tzarebczan/tee-attest/go"
```

Go 1.27.4 or newer (the `go` line in `go.mod`). Pure Go (no cgo).

## Quick start

```go
attestor, err := teeattest.NewAttestor(teeattest.AttestorOptions{
	// Defaults: Intel DCAP with collateral from Intel's PCS, NVIDIA NRAS checked against
	// NVIDIA's JWKS, TLS key observation; in-memory measurement pins.
	Measurements: teeattest.MeasurementPolicy{Pins: teeattest.FilePins("tee.pins.json")},
	OnReceipt:    func(r teeattest.Receipt) { log.Printf("%s ok=%v %s", r.Kind, r.OK, r.Binding) },
})
if err != nil {
	log.Fatal(err) // an invalid policy, e.g. an optional trust-anchor check
}
near := teeattest.Near(teeattest.ProviderOptions{APIKey: os.Getenv("NEAR_API_KEY")})

client, err := teeattest.NewClient(teeattest.ClientOptions{Attestor: attestor, Provider: near})
if err != nil {
	log.Fatal(err) // unknown or invalid options are refused (unsupported_request)
}

reply, err := client.ChatCompletions(ctx, map[string]any{
	"model":    "Qwen/Qwen3.8-27B",
	"messages": []any{map[string]any{"role": "user", "content": "hello"}},
})
var te *teeattest.Error
if errors.As(err, &te) {
	log.Printf("%s (retryable %v): %s", te.Code, te.Retryable, te.Message)
	return
}
fmt.Println(reply["choices"])
if p := client.Last(); p != nil {
	fmt.Println(p.Binding) // "exact": the enclave signed the very bytes exchanged
}
```

### Defaults worth knowing

- **Reuse.** A passing attestation is reused for 10 minutes (`DefaultTTL`) per provider
  and model; a rejection is never reused. For a fresh attestation on every call set
  `PerCall: true`; `TTL: teeattest.Duration(0)` also attests every call (it only joins
  an attestation already in flight). An omitted `TTL` means the default, not zero.
- **Pins.** Without a `PinStore`, measurement pins live in memory and are reset when the
  process exits, so the first attestation of each run is a first use again. Use
  `FilePins` (or your own store) to keep them. First use is decided per pin key, and pins
  are written only when the whole attestation is accepted.
- **Binding.** `Require` defaults to `exact` for every provider, Venice included.
  `signer` must be asked for explicitly; `none` and unknown values are refused.
- **Errors.** Failures are always `*teeattest.Error`. A transport failure is
  `network_error` (retryable, cause kept for `errors.Is`); a TLS pin mismatch is
  `network_error`, not retryable, with `TLS_PIN_MISMATCH` in the message.

### With an OpenAI SDK

`*Client` is an `http.RoundTripper`. Give any OpenAI-compatible SDK the client's
`HTTPClient()` and the provider's base URL:

```go
oa := openai.NewClient(option.WithBaseURL(near.BaseURL()), option.WithAPIKey(key),
	option.WithHTTPClient(client.HTTPClient()), option.WithMaxRetries(0))
```

Turn the SDK's retries off (`option.WithMaxRetries(0)`): the client's errors say whether
they are retryable, and an SDK retry would resend a request after a refusal or a latched
stop. `HTTPClient()` never follows redirects.

Streaming and non-streaming callers both work: on the e2ee wire the request is always
sent with `stream: true`, the whole sealed reply is read, opened and checked, then handed
over as SSE (stream callers) or folded into one `chat.completion` JSON.

## API

| | |
|---|---|
| `NewAttestor(AttestorOptions) (*Attestor, error)` | `Attest(ctx, provider, model)` with a fresh nonce; `AttestCached(ctx, provider, model, ttl)` (single flight; rejections never cached; each caller gets its own copy); `Invalidate` |
| `VerifyEnclave(ctx, report, EnclaveContext, Verifiers, Policy)` | the named checks of SPEC §5 for one enclave |
| `Verifiers` | interface: `TDXQuote`, `GPUEvidence`; optional `TLSObserver`. `DefaultVerifiers`, `NewDCAPVerifier`, `NewNRASVerifier` |
| `Policy` | `AllowedTCBStatuses` (default `UpToDate`), `RequireGPU` (default true), `OptionalChecks` |
| `MeasurementPolicy` | `Allow` rules, `Pins` (`MemoryPins`, `FilePins`, or your `PinStore`), `AcceptNew`, `Decide` callback |
| `NewClient(ClientOptions)` | `Wire` (`e2ee` / `tls-pinned-gateway`), `PerCall` or `TTL` (`*time.Duration`, default 10 min), `Signatures` (`await` / `background` / `off`), `Require` (`exact` default / `signer`), `OnUnverified` (`stop` / `warn`), `ReadDeadline` (background TLS replies, default 120 s) |
| `Client` | `RoundTrip`, `HTTPClient()`, `ChatCompletions`, `Stats()`, `Last()`, `Attestation()`, `Settle()` |
| `Near()`, `Venice()` | providers (SPEC §3) |
| `NearaiV3`, `DstackV1` | E2EE codecs (SPEC §8) |
| `Seal`, `Open`, `EthAddress`, `RecoverEIP191Signer`, `ReplayRTMR3`, `ComposeHashOf` | primitives |
| `*Error` | `Code` (SPEC §11 strings, e.g. `measurements_changed`), `Retryable`, `Failures`, `Report` |

Wires:

- **e2ee, nearai-v3 (NEAR)**: every text field, tool definitions and tool calls included, is
  sealed and bound to its field path and the client key by AES-GCM associated data.
- **e2ee, dstack-v1 (Venice)**: message content only. Requests carrying tools,
  `tool_choice`, `functions`, `function_call`, tool or function role messages, or
  message `name`/`audio`/`refusal` are refused (`unsupported_request`) before anything is
  sent, and a tool call written by the relay is refused (`reply_unsealed`).
- **tls-pinned-gateway (NEAR)**: plain OpenAI request over a TLS connection that only
  completes when the server's SPKI SHA-256 equals the one the gateway enclave attested and
  the client observed (`PinnedTransport`).

Nothing is sent before attestation succeeds. Only `POST <base>/chat/completions` (that
exact path, same origin) is carried; request fields outside each codec's allowlist are
refused rather than sent readable.

## Known limits (SPEC §13)

- **Venice `dstack-v1` does not bind the reply key.** The client key travels in a header
  the enclave does not authenticate, so a relay can substitute its own key and read the
  reply. The request stays sealed. Use NEAR `nearai-v3` when the answer is sensitive.
- `signer` binding proves only that the enclave key signed something.
- GPU evidence is not bound to the TD; exact bindings can be replayed for identical
  requests; metadata (model, sizes, timing) stays visible.

## Adding a provider

Implement `Provider`:

```go
type Provider interface {
	ID() string                    // "acme": used in pins, receipts, errors
	BaseURL() string               // OpenAI-compatible base
	Headers() http.Header          // authorization
	Wires() []Wire
	GatewayTLSHost() string        // "" if there is no attested gateway
	E2EE() *E2EEWire               // codec + the headers naming the keys; nil if none
	FetchEvidence(ctx, model, nonce string, client *http.Client) (*Evidence, error)
	SignatureURL(model, responseID string) string
	SignedText(model string, role Role, requestHash, responseHash string) SignedText
	BytesPreserved() bool          // true: require exact binding by default
	RequestHeaders(wire Wire) map[string]string
}
```

`GetJSON` and `AsReport` handle evidence fetching and error codes. `near.go` and
`venice.go` are complete examples (about 100 lines each).

## Universal engine (nested module)

[`universal/`](universal/) answers a different question from the rest of this package: is
this hardware evidence (Intel TDX, AMD SEV-SNP, AWS Nitro) genuine, and is it bound to what I
expect? The contract is [`spec/UNIVERSAL.md`](../spec/UNIVERSAL.md). It hosts the WebAssembly
module every other surface runs ([`wasm/`](../wasm/README.md)) with `wazero` (pure Go, no
cgo), and passes the shared vectors in `spec/vectors/universal/`.

It is a module of its own, so that this one gains no dependency:

```sh
go get github.com/tzarebczan/tee-attest/go/universal@<commit>
```

**The module file is not part of the Go module.** Read `tee_attest.wasm` from `wasm/pkg/` of
this repository, or embed your own copy. It is the verifier: load it only from a place you
trust as much as this package.

```go
wasm, err := os.ReadFile("tee_attest.wasm")
if err != nil {
	log.Fatal(err)
}
engine, err := universal.New(ctx, wasm) // refuses a module with imports or other exports
if err != nil {
	log.Fatal(err)
}
defer engine.Close(ctx)
verdict, err := engine.Verify(ctx, request, nil) // request: the JSON of UNIVERSAL §2.1
if err != nil {
	log.Fatal(err) // the engine could not answer: not verified
}
fmt.Println(verdict.OK, verdict.Result, verdict.Checks)
```

- `Verify(ctx, request, host)` returns a `*Verdict` (UNIVERSAL §3) with the engine's JSON in
  `Raw`. Bad evidence and a bad request are not errors: they are verdicts whose `OK` is false.
- The time comes from you: `Host.Now` (Unix seconds); zero, or a nil host, means this
  machine's clock. `Host` may also carry `Anchors` and `Providers` (UNIVERSAL §2.2). A request
  can set none of them.
- Also: `Inspect`, `Providers`, and `Call(ctx, op, input)` for the raw JSON interface
  (`tls13_exporter`, `version`).
- An error is always an `*universal.Error`: the module was refused, trapped, or answered
  something that is not JSON or not a verdict. It is never a verdict. After a failure the
  instance is replaced before the next call.
- An `Engine` is safe for concurrent use: a mutex lets one call run at a time. For work in
  parallel make one `Engine` per worker. A call that has started runs to its end; a context
  that has already ended gets an error and no call.

## Tests

```sh
go test ./...                                   # vectors + fake enclave/provider (httptest)
(cd universal && go test ./...)                 # the universal engine: the shared vectors through wazero
TEE_ATTEST_NETWORK=1 go test -run Network ./... # real Intel DCAP on the recorded quotes
set -a; . /path/to/.env; set +a; go run ./cmd/live  # live NEAR + Venice (NEAR_API_KEY, VENICE_API_KEY)
```
