package teeattest

// A provider adapter says where evidence comes from and how this provider's wire
// works. The checks, pinning, caching, sealing and signature logic are shared.
// Add a provider by implementing Provider (see near.go, venice.go).

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
)

// Wire is how a prompt is protected on the way.
type Wire string

const (
	// WireE2EE seals the prompt to the model enclave's attested key.
	WireE2EE Wire = "e2ee"
	// WireTLSPinnedGateway sends over TLS pinned to the key the provider's gateway enclave attested.
	WireTLSPinnedGateway Wire = "tls-pinned-gateway"
)

// Evidence is one attestation's reports.
type Evidence struct {
	Gateway *RawReport // the provider's own attested gateway, when it fronts models with one
	Models  []*RawReport
}

// E2EEWire is how a provider spells end-to-end encryption.
type E2EEWire struct {
	Codec Codec
	// Headers names the keys: client 04‖x‖y (or x‖y, as the codec gives it) and model 04‖x‖y.
	Headers func(clientPublicKey, modelPublicKey string) map[string]string
}

// SignedText is what an enclave must have signed for one exchange: Exact binds our bytes;
// Suffix is used where the layout is undocumented.
type SignedText struct {
	Exact  string
	Suffix string
}

// Provider is one confidential-inference provider.
type Provider interface {
	// ID is stable, used in pins, receipts and errors: "near", "venice".
	ID() string
	// BaseURL is the OpenAI-compatible base, e.g. https://cloud-api.near.ai/v1.
	BaseURL() string
	// Headers every call needs (authorization).
	Headers() http.Header
	Wires() []Wire
	// GatewayTLSHost is the host whose TLS key a gateway quote binds; "" when none.
	GatewayTLSHost() string
	// E2EE is nil when the provider has no e2ee wire.
	E2EE() *E2EEWire
	FetchEvidence(ctx context.Context, model, nonce string, client *http.Client) (*Evidence, error)
	// SignatureURL is where the enclave's signature for a finished response is.
	SignatureURL(model, responseID string) string
	SignedText(model string, role Role, requestHash, responseHash string) SignedText
	// BytesPreserved is true when the provider forwards request and response bytes unchanged,
	// so the signed hashes can equal ours (binding "exact" is the default requirement).
	BytesPreserved() bool
	// RequestHeaders are extra headers for an inference call on a wire.
	RequestHeaders(wire Wire) map[string]string
}

// ProviderOptions configures the built-in providers.
type ProviderOptions struct {
	APIKey  string
	BaseURL string
}

func bearer(apiKey string) http.Header {
	h := http.Header{}
	if apiKey != "" {
		h.Set("Authorization", "Bearer "+apiKey)
	}
	return h
}

var retryableStatus = map[int]bool{408: true, 425: true, 429: true, 500: true, 502: true, 503: true, 504: true}

// GetJSON fetches evidence JSON, mapping failures to evidence_unavailable / evidence_malformed.
func GetJSON(ctx context.Context, provider, url string, headers http.Header, client *http.Client, into any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return wrapError(CodeEvidenceUnavailable, false, err, "%s: bad evidence URL: %v", provider, err)
	}
	for k, v := range headers {
		req.Header[k] = v
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return wrapError(CodeEvidenceUnavailable, true, err, "%s: network error: %v", provider, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return wrapError(CodeEvidenceUnavailable, true, err, "%s: network error: %v", provider, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return &Error{Code: CodeEvidenceUnavailable, Retryable: retryableStatus[resp.StatusCode],
			Message: fmt.Sprintf("%s: HTTP %d: %s", provider, resp.StatusCode, sliceStr(string(body), 0, 200))}
	}
	if err := json.Unmarshal(body, into); err != nil {
		return newError(CodeEvidenceMalformed, "%s: evidence is not JSON", provider)
	}
	return nil
}

// AsReport decodes one enclave report. Only the outer shape is checked here (an object); a
// report with missing or wrong-typed fields fails its own checks (SPEC §3) without aborting
// its siblings.
func AsReport(provider string, raw json.RawMessage) (*RawReport, error) {
	var r RawReport
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, newError(CodeEvidenceMalformed, "%s: an enclave report is not an object", provider)
	}
	return &r, nil
}

// redactedProvider prints a provider without its headers (they carry the API key).
func redactedProvider(f fmt.State, id, base string) {
	_, _ = fmt.Fprintf(f, "%s provider (%s)", id, base)
}
