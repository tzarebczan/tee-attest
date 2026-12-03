package teeattest

// Venice: a relay in front of dstack model enclaves (its e2ee-* models). No gateway of its
// own to attest; prompts are sealed to the model enclave key (dstack-v1).

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// VeniceBaseURL is Venice's API.
const VeniceBaseURL = "https://api.venice.ai/api/v1"

type veniceProvider struct {
	base    string
	headers http.Header
}

// Venice is the Venice provider.
func Venice(opts ProviderOptions) Provider {
	base := opts.BaseURL
	if base == "" {
		base = VeniceBaseURL
	}
	return &veniceProvider{base: strings.TrimRight(base, "/"), headers: bearer(opts.APIKey)}
}

// Format prints the provider without its API key.
func (p *veniceProvider) Format(f fmt.State, _ rune) { redactedProvider(f, "venice", p.base) }

func (p *veniceProvider) ID() string                            { return "venice" }
func (p *veniceProvider) BaseURL() string                       { return p.base }
func (p *veniceProvider) Headers() http.Header                  { return p.headers.Clone() }
func (p *veniceProvider) Wires() []Wire                         { return []Wire{WireE2EE} }
func (p *veniceProvider) GatewayTLSHost() string                { return "" }
func (p *veniceProvider) BytesPreserved() bool                  { return false }
func (p *veniceProvider) RequestHeaders(Wire) map[string]string { return nil }

func (p *veniceProvider) E2EE() *E2EEWire {
	return &E2EEWire{Codec: DstackV1, Headers: func(client, model string) map[string]string {
		return map[string]string{
			"x-venice-tee-client-pub-key": client,
			"x-venice-tee-model-pub-key":  model,
			"x-venice-tee-signing-algo":   "ecdsa",
		}
	}}
}

func (p *veniceProvider) FetchEvidence(ctx context.Context, model, nonce string, client *http.Client) (*Evidence, error) {
	var body json.RawMessage
	if err := GetJSON(ctx, "venice", p.base+"/tee/attestation?"+url.Values{"model": {model}, "nonce": {nonce}}.Encode(), p.headers, client, &body); err != nil {
		return nil, err
	}
	r, err := AsReport("venice", body)
	if err != nil {
		return nil, err
	}
	return &Evidence{Models: []*RawReport{r}}, nil
}

func (p *veniceProvider) SignatureURL(model, id string) string {
	return p.base + "/tee/signature?" + url.Values{"model": {model}, "request_id": {id}}.Encode()
}

// Undocumented layout: require that it ends with our two hashes.
func (p *veniceProvider) SignedText(_ string, _ Role, req, resp string) SignedText {
	return SignedText{Suffix: req + ":" + resp}
}
