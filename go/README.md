# tee-attest (Go)

Verify confidential-inference enclaves yourself (Intel TDX + NVIDIA GPU, dstack), on
every call: a fresh nonce, every check named and reported, measurement pins, prompts
sealed to the attested key, and the enclave's signature checked on each reply. NEAR AI
Cloud and Venice are built in; other providers plug in.

This is the Go implementation of [`spec/SPEC.md`](../spec/SPEC.md). It passes the shared
vectors in `spec/vectors/`.

## Install

```sh
go get github.com/tzarebczan/tee-attest/go
```

```go
import teeattest "github.com/tzarebczan/tee-attest/go"
```

Go 1.27 or newer. Pure Go (no cgo).

## Quick start

```go
attestor := teeattest.NewAttestor(teeattest.AttestorOptions{
	// Defaults: Intel DCAP with collateral from Intel's PCS, NVIDIA NRAS checked against
	// NVIDIA's JWKS, TLS key observation; in-memory measurement pins.
	Measurements: teeattest.MeasurementPolicy{Pins: teeattest.FilePins("tee.pins.json")},
	OnReceipt:    func(r teeattest.Receipt) { log.Printf("%s ok=%v %s", r.Kind, r.OK, r.Binding) },
})
near := teeattest.Near(teeattest.ProviderOptions{APIKey: os.Getenv("NEAR_API_KEY")})

client, err := teeattest.NewClient(teeattest.ClientOptions{Attestor: attestor, Provider: near})
if err != nil { ... }

reply, err := client.ChatCompletions(ctx, map[string]any{
	"model":    "Qwen/Qwen3.8-27B",
	"messages": []any{map[string]any{"role": "user", "content": "hello"}},
})
var te *teeattest.Error
if errors.As(err, &te) {
	log.Printf("%s (retryable %v): %s", te.Code, te.Retryable, te.Message)
}
fmt.Println(client.Last().Binding) // "exact": the enclave signed the very bytes exchanged
```

### With an OpenAI SDK

`*Client` is an `http.RoundTripper`. Give any OpenAI-compatible SDK the client's
`HTTPClient()` and the provider's base URL:

```go
oa := openai.NewClient(option.WithBaseURL(near.BaseURL()), option.WithAPIKey(key),
	option.WithHTTPClient(client.HTTPClient()))
```

Streaming and non-streaming callers both work: on the e2ee wire the request is always
sent with `stream: true`, the whole sealed reply is read, opened and checked, then handed
over as SSE (stream callers) or folded into one `chat.completion` JSON.

## API

| | |
|---|---|
| `NewAttestor(AttestorOptions)` | `Attest(ctx, provider, model)` with a fresh nonce; `AttestCached(ctx, provider, model, ttl)` (single flight; rejections never cached); `Invalidate` |
| `VerifyEnclave(ctx, report, EnclaveContext, Verifiers, Policy)` | the named checks of SPEC §5 for one enclave |
| `Verifiers` | interface: `TDXQuote`, `GPUEvidence`; optional `TLSObserver`. `DefaultVerifiers`, `NewDCAPVerifier`, `NewNRASVerifier` |
| `Policy` | `AllowedTCBStatuses` (default `UpToDate`), `RequireGPU` (default true), `OptionalChecks` |
| `MeasurementPolicy` | `Allow` rules, `Pins` (`MemoryPins`, `FilePins`, or your `PinStore`), `AcceptNew`, `Decide` callback |
| `NewClient(ClientOptions)` | `Wire` (`e2ee` / `tls-pinned-gateway`), `PerCall` or `TTL` (default 10 min), `Signatures` (`await` / `background` / `off`), `Require` (`exact` / `signer`), `OnUnverified` (`stop` / `warn`) |
| `Client` | `RoundTrip`, `HTTPClient()`, `ChatCompletions`, `Stats()`, `Last()`, `Attestation()`, `Settle()` |
| `Near()`, `Venice()` | providers (SPEC §3) |
| `NearaiV3`, `DstackV1` | E2EE codecs (SPEC §8) |
| `Seal`, `Open`, `EthAddress`, `RecoverEIP191Signer`, `ReplayRTMR3`, `ComposeHashOf` | primitives |
| `*Error` | `Code` (SPEC §11 strings, e.g. `measurements_changed`), `Retryable`, `Failures`, `Report` |

Wires:

- **e2ee, nearai-v3 (NEAR)**: every text field, tool definitions and tool calls included, is
  sealed and bound to its field path and the client key by AES-GCM associated data.
- **e2ee, dstack-v1 (Venice)**: message content only. The tools-in-text shim of the
  TypeScript package is not ported, so requests carrying `tools` or `tool_calls` are
  refused (`unsupported_request`), and a tool call written by the relay is refused
  (`reply_unsealed`).
- **tls-pinned-gateway (NEAR)**: plain OpenAI request over a TLS connection that only
  completes when the server's SPKI SHA-256 equals the one the gateway enclave attested and
  the client observed (`PinnedTransport`).

Nothing is sent before attestation succeeds. Only `POST .../chat/completions` under the
provider's base URL is carried.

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

## Tests

```sh
go test ./...                                   # vectors + fake enclave/provider (httptest)
TEE_ATTEST_NETWORK=1 go test -run Network ./... # real Intel DCAP on the recorded quotes
set -a; . ./.env; set +a; go run ./cmd/live     # live NEAR + Venice (NEAR_API_KEY, VENICE_API_KEY)
```
