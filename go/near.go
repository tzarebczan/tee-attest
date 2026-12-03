package teeattest

// NEAR AI Cloud: an attested gateway (its quote binds its TLS key) in front of attested
// model enclaves. Model enclaves accept secp256k1 E2EE (nearai-v3) and sign
// "{model}:{sha256(request)}:{sha256(response)}".

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"golang.org/x/sync/errgroup"
)

// NearBaseURL is NEAR AI Cloud's API.
const NearBaseURL = "https://cloud-api.near.ai/v1"

type nearProvider struct {
	base    string
	headers http.Header
}

// Near is the NEAR AI Cloud provider.
func Near(opts ProviderOptions) Provider {
	base := opts.BaseURL
	if base == "" {
		base = NearBaseURL
	}
	return &nearProvider{base: strings.TrimRight(base, "/"), headers: bearer(opts.APIKey)}
}

// Format prints the provider without its API key.
func (p *nearProvider) Format(f fmt.State, _ rune) { redactedProvider(f, "near", p.base) }

func (p *nearProvider) ID() string           { return "near" }
func (p *nearProvider) BaseURL() string      { return p.base }
func (p *nearProvider) Headers() http.Header { return p.headers.Clone() }
func (p *nearProvider) Wires() []Wire        { return []Wire{WireE2EE, WireTLSPinnedGateway} }
func (p *nearProvider) BytesPreserved() bool { return true }

func (p *nearProvider) GatewayTLSHost() string {
	u, err := url.Parse(p.base)
	if err == nil && u.Hostname() == "cloud-api.near.ai" {
		return "cloud-api.near.ai"
	}
	return ""
}

func (p *nearProvider) E2EE() *E2EEWire {
	return &E2EEWire{Codec: NearaiV3, Headers: func(client, model string) map[string]string {
		return map[string]string{
			"x-signing-algo":       "ecdsa",
			"x-client-pub-key":     client,
			"x-model-pub-key":      strings.TrimPrefix(model, "04"),
			"x-encryption-version": "3",
			"x-encrypt-all-fields": "true",
		}
	}}
}

func (p *nearProvider) RequestHeaders(Wire) map[string]string {
	return map[string]string{"x-no-aliasing": "true"}
}

func (p *nearProvider) report(ctx context.Context, model, nonce string, tls bool, client *http.Client) (map[string]json.RawMessage, error) {
	q := url.Values{"model": {model}, "nonce": {nonce}, "signing_algo": {"ecdsa"}, "include_tls_fingerprint": {map[bool]string{true: "true", false: "false"}[tls]}}
	h := p.headers.Clone()
	h.Set("x-no-aliasing", "true")
	var out map[string]json.RawMessage
	err := GetJSON(ctx, "near", p.base+"/attestation/report?"+q.Encode(), h, client, &out)
	return out, err
}

func (p *nearProvider) FetchEvidence(ctx context.Context, model, nonce string, client *http.Client) (*Evidence, error) {
	// The gateway is asked for its TLS binding; model enclaves, behind it, for the plain signer binding.
	var bound, plain map[string]json.RawMessage
	g, gctx := errgroup.WithContext(ctx)
	g.Go(func() (err error) { bound, err = p.report(gctx, model, nonce, true, client); return })
	g.Go(func() (err error) { plain, err = p.report(gctx, model, nonce, false, client); return })
	if err := g.Wait(); err != nil {
		return nil, err
	}
	// NEAR always fronts its models with an attested gateway: a model-only answer is refused.
	gw := bound["gateway_attestation"]
	if isNullRaw(gw) {
		return nil, newError(CodeEvidenceMalformed, "near: the response has no gateway_attestation")
	}
	gateway, err := AsReport("near", gw)
	if err != nil {
		return nil, err
	}
	var models []json.RawMessage
	if err := json.Unmarshal(plain["model_attestations"], &models); err != nil || len(models) == 0 {
		return nil, newError(CodeEvidenceMalformed, "near: model_attestations is not a non-empty list")
	}
	ev := &Evidence{Gateway: gateway}
	for _, m := range models {
		r, err := AsReport("near", m)
		if err != nil {
			return nil, err
		}
		ev.Models = append(ev.Models, r)
	}
	return ev, nil
}

func (p *nearProvider) SignatureURL(model, id string) string {
	return p.base + "/signature/" + url.PathEscape(id) + "?" + url.Values{"model": {model}, "signing_algo": {"ecdsa"}}.Encode()
}

// The model enclave prefixes the model id; the gateway signs the two hashes alone.
func (p *nearProvider) SignedText(model string, role Role, req, resp string) SignedText {
	if role == RoleGateway {
		return SignedText{Exact: req + ":" + resp}
	}
	return SignedText{Exact: model + ":" + req + ":" + resp}
}
