package teeattest

// Spec v2 behaviour of the attested client: option validation, request allowlists, dispatch
// rules, the TLS-pinned wire, network errors, reply checks and background settlement.

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestClientOptionsValidated(t *testing.T) {
	h := setup(t, fakeOptions{}, AttestorOptions{})
	bad := []ClientOptions{
		{Require: BindingNone},
		{Require: "Exact"},
		{Require: "nothing"},
		{Signatures: "Await"},
		{Signatures: "sometimes"},
		{OnUnverified: "Stop"},
		{OnUnverified: "ignore"},
		{Wire: "plain"},
		{Wire: WireTLSPinnedGateway}, // the fake provider does not offer it
		{TTL: Duration(-time.Second)},
		{PerCall: true, TTL: Duration(time.Minute)},
		{ReadDeadline: -time.Second},
	}
	for _, o := range bad {
		o.Attestor, o.Provider = h.attestor, h.server.provider
		_, err := NewClient(o)
		wantCode(t, err, CodeUnsupportedRequest)
	}
	// Defaults: exact for every provider, await, stop.
	for _, p := range []Provider{Near(ProviderOptions{}), Venice(ProviderOptions{}), h.server.provider} {
		c := must(NewClient(ClientOptions{Attestor: h.attestor, Provider: p}))
		if c.require != BindingExact || c.opts.Signatures != SignaturesAwait || c.opts.OnUnverified != "stop" || c.ttl != DefaultTTL {
			t.Fatalf("%s defaults: %s %s %s %v", p.ID(), c.require, c.opts.Signatures, c.opts.OnUnverified, c.ttl)
		}
	}
	// tls-pinned-gateway needs an https base.
	_, err := NewClient(ClientOptions{Attestor: h.attestor, Provider: Near(ProviderOptions{BaseURL: "http://cloud-api.near.ai/v1"}), Wire: WireTLSPinnedGateway})
	wantCode(t, err, CodeUnsupportedRequest)
}

func TestExplicitZeroTTLNeverReuses(t *testing.T) {
	ctx := context.Background()
	h := setup(t, fakeOptions{}, AttestorOptions{})
	zero := h.client(t, ClientOptions{TTL: Duration(0)})
	for range 2 {
		must(zero.ChatCompletions(ctx, chatBody("x", nil)))
	}
	if n := h.server.calls.evidence.Load(); n != 2 {
		t.Fatalf("TTL 0: %d attestations", n)
	}
	omitted := h.client(t, ClientOptions{})
	for range 2 {
		must(omitted.ChatCompletions(ctx, chatBody("x", nil)))
	}
	// The omitted TTL (10 minutes) reuses the last passing attestation.
	if n := h.server.calls.evidence.Load(); n != 2 {
		t.Fatalf("omitted TTL: %d attestations", n)
	}
}

func TestRefusedRequestShapesSendNothing(t *testing.T) {
	msg := func(m map[string]any) map[string]any {
		return map[string]any{"model": "m", "messages": []any{m}}
	}
	user := func(extra map[string]any) map[string]any {
		m := map[string]any{"role": "user", "content": "x"}
		for k, v := range extra {
			m[k] = v
		}
		return msg(m)
	}
	with := func(extra map[string]any) map[string]any { return chatBody("x", extra) }
	fn := map[string]any{"type": "function", "function": map[string]any{"name": "f"}}
	shared := map[string]map[string]any{
		"unknown top-level key":       with(map[string]any{"metadata": map[string]any{"a": "b"}}),
		"legacy functions":            with(map[string]any{"functions": []any{map[string]any{"name": "f"}}}),
		"json_schema response format": with(map[string]any{"response_format": map[string]any{"type": "json_schema", "json_schema": map[string]any{"schema": map[string]any{"description": "secret"}}}}),
		"response format extra key":   with(map[string]any{"response_format": map[string]any{"type": "json_object", "schema": "x"}}),
		"unknown message key":         user(map[string]any{"cache_control": "x"}),
		"unknown role":                msg(map[string]any{"role": "critic", "content": "x"}),
		"messages not a list":         {"model": "m", "messages": "x"},
		"message not an object":       {"model": "m", "messages": []any{"x"}},
		"content a number":            user(map[string]any{"content": 5}),
	}
	v3 := map[string]map[string]any{
		"tool with extra key":          with(map[string]any{"tools": []any{map[string]any{"type": "function", "function": map[string]any{"name": "f", "examples": "secret"}}}}),
		"tool without name":            with(map[string]any{"tools": []any{map[string]any{"type": "function", "function": map[string]any{}}}}),
		"tool of another type":         with(map[string]any{"tools": []any{map[string]any{"type": "code", "function": map[string]any{"name": "f"}}}}),
		"tool_choice unknown":          with(map[string]any{"tool_choice": "any"}),
		"tool_choice extra key":        with(map[string]any{"tool_choice": map[string]any{"type": "function", "function": map[string]any{"name": "f", "x": 1}}}),
		"function_call required":       with(map[string]any{"function_call": "required"}),
		"tool call without function":   msg(map[string]any{"role": "assistant", "tool_calls": []any{map[string]any{"id": "c", "type": "function"}}}),
		"tool call numeric arguments":  msg(map[string]any{"role": "assistant", "tool_calls": []any{map[string]any{"id": "c", "type": "function", "function": map[string]any{"name": "f", "arguments": 1}}}}),
		"audio with transcript":        user(map[string]any{"audio": map[string]any{"data": "x", "transcript": "secret"}}),
		"reasoning_details in message": user(map[string]any{"reasoning_details": []any{"secret"}}),
		"name not a string":            user(map[string]any{"name": 5}),
	}
	v1 := map[string]map[string]any{
		"tools":                   with(map[string]any{"tools": []any{fn}}),
		"named tool_choice":       with(map[string]any{"tool_choice": map[string]any{"type": "function", "function": map[string]any{"name": "secret_tool"}}}),
		"tool_choice auto":        with(map[string]any{"tool_choice": "auto"}),
		"top-level function_call": with(map[string]any{"function_call": map[string]any{"name": "secret_fn"}}),
		"parallel_tool_calls":     with(map[string]any{"parallel_tool_calls": true}),
		"tool role message":       msg(map[string]any{"role": "tool", "content": "x", "tool_call_id": "c"}),
		"function role message":   msg(map[string]any{"role": "function", "content": "x", "name": "f"}),
		"message name":            user(map[string]any{"name": "tom"}),
		"message audio":           user(map[string]any{"audio": map[string]any{"data": "secret"}}),
		"message refusal":         user(map[string]any{"refusal": "secret"}),
		"message tool_calls":      msg(map[string]any{"role": "assistant", "tool_calls": []any{map[string]any{"id": "c", "type": "function", "function": map[string]any{"name": "f", "arguments": "{}"}}}}),
		"image part":              user(map[string]any{"content": []any{map[string]any{"type": "image_url", "image_url": map[string]any{"url": "x"}}}}),
		"text part with extra":    user(map[string]any{"content": []any{map[string]any{"type": "text", "text": "x", "cache": true}}}),
	}
	run := func(codec Codec, cases map[string]map[string]any) {
		for name, body := range cases {
			t.Run(codec.ID()+"/"+name, func(t *testing.T) {
				h := setup(t, fakeOptions{codec: codec}, AttestorOptions{})
				_, err := h.client(t, ClientOptions{}).ChatCompletions(context.Background(), body)
				wantCode(t, err, CodeUnsupportedRequest)
				if h.server.calls.chat.Load() != 0 || h.server.calls.evidence.Load() != 0 {
					t.Fatalf("sent %d inference and %d evidence requests", h.server.calls.chat.Load(), h.server.calls.evidence.Load())
				}
			})
		}
	}
	// ChatCompletions drops stream (it always aggregates), so the raw RoundTripper is checked.
	for _, codec := range []Codec{NearaiV3, DstackV1} {
		h := setup(t, fakeOptions{codec: codec}, AttestorOptions{})
		_, err := h.client(t, ClientOptions{}).RoundTrip(must(http.NewRequest(http.MethodPost, h.server.provider.BaseURL()+"/chat/completions", strings.NewReader(`{"model":"m","messages":[],"stream":"yes"}`))))
		wantCode(t, err, CodeUnsupportedRequest)
		if h.server.calls.chat.Load() != 0 {
			t.Fatal("sent a request with a non-boolean stream")
		}
	}
	run(NearaiV3, shared)
	run(NearaiV3, v3)
	run(DstackV1, shared)
	run(DstackV1, v1)
}

func TestAllowedShapesStillWork(t *testing.T) {
	ctx := context.Background()
	h := setup(t, fakeOptions{codec: DstackV1}, AttestorOptions{})
	body := chatBody("x", map[string]any{"temperature": 0.2, "max_tokens": 10, "response_format": map[string]any{"type": "json_object"}, "stream_options": map[string]any{"include_usage": true}})
	body["messages"] = append(body["messages"].([]any), map[string]any{"role": "assistant", "content": nil, "reasoning_content": "dropped"},
		map[string]any{"role": "user", "content": []any{map[string]any{"type": "text", "text": "a"}, map[string]any{"type": "text", "text": "b"}}})
	if _, err := h.client(t, ClientOptions{}).ChatCompletions(ctx, body); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(h.server.calls.body(), "dropped") {
		t.Fatal("reasoning travelled on dstack-v1")
	}
}

func TestV3SealsNullParameters(t *testing.T) {
	model := newTestKey(t)
	payload := chatBody("x", map[string]any{"tools": []any{map[string]any{"type": "function", "function": map[string]any{"name": "f", "parameters": nil}}}})
	sealed := must(NearaiV3.Seal(payload, model.PublicKeyHex))
	fn := sealed.Body["tools"].([]any)[0].(map[string]any)["function"].(map[string]any)
	got, err := Open(fn["parameters"].(string), model.SecretKey, V3RequestAAD(must(fromHex(sealed.Session.PublicKeyHex)), "tools[].function.parameters"))
	if err != nil || got != "null" {
		t.Fatalf("%q %v", got, err)
	}
	// Top-level function_call and named tool_choice are sealed on v3.
	payload = chatBody("x", map[string]any{"tools": []any{map[string]any{"type": "function", "function": map[string]any{"name": "f"}}},
		"function_call": map[string]any{"name": "secret_fn"}, "tool_choice": map[string]any{"type": "function", "function": map[string]any{"name": "secret_tool"}}})
	text := string(must(json.Marshal(must(NearaiV3.Seal(payload, model.PublicKeyHex)).Body)))
	if strings.Contains(text, "secret_fn") || strings.Contains(text, "secret_tool") {
		t.Fatalf("readable: %s", text)
	}
}

func TestV3ReplyContainersAreShapeChecked(t *testing.T) {
	session := must(NewSession())
	sealed := must(Seal("hi", session.PublicKeyHex, nil))
	open := NearaiV3.Opener(session)
	ev := func(holder map[string]any) any {
		return map[string]any{"id": "x", "choices": []any{map[string]any{"index": json.Number("0"), "delta": holder}}}
	}
	for name, event := range map[string]any{
		"audio is a string":              ev(map[string]any{"audio": "plain"}),
		"tool_calls is an object":        ev(map[string]any{"tool_calls": map[string]any{"function": map[string]any{"name": "x"}}}),
		"tool call is a string":          ev(map[string]any{"tool_calls": []any{"plain"}}),
		"tool call function is a string": ev(map[string]any{"tool_calls": []any{map[string]any{"function": "plain"}}}),
		"function_call is a string":      ev(map[string]any{"function_call": "plain"}),
		"nearai_tool_result is a string": ev(map[string]any{"nearai_tool_result": "plain"}),
		"content part without text":      ev(map[string]any{"content": []any{map[string]any{"type": "text"}}}),
		"content part is a string":       ev(map[string]any{"content": []any{"plain"}}),
		"content is a number":            ev(map[string]any{"content": 5}),
		"unsealed content":               ev(map[string]any{"content": "plain"}),
		"unsealed refusal":               ev(map[string]any{"refusal": "plain"}),
		"delta is a string":              map[string]any{"choices": []any{map[string]any{"delta": "plain"}}},
		"choice is a string":             map[string]any{"choices": []any{"plain"}},
		"choices is an object":           map[string]any{"choices": map[string]any{"delta": map[string]any{}}},
	} {
		if err := open(event); CodeOf(err) != CodeReplyUnsealed {
			t.Errorf("%s: %v", name, err)
		}
	}
	good := ev(map[string]any{"content": []any{map[string]any{"type": "text", "text": sealed}}, "audio": map[string]any{"id": "a", "data": sealed},
		"tool_calls": []any{map[string]any{"index": json.Number("0"), "function": map[string]any{"name": sealed, "arguments": sealed}}}, "refusal": ""})
	if err := open(good); err != nil {
		t.Fatal(err)
	}
}

func TestReplyMustBeUTF8(t *testing.T) {
	h := setup(t, fakeOptions{invalidUTF8: true}, AttestorOptions{})
	_, err := h.client(t, ClientOptions{}).ChatCompletions(context.Background(), chatBody("x", nil))
	wantCode(t, err, CodeReplyUnsealed)
}

func TestMixedSSEIDsGiveBindingNone(t *testing.T) {
	h := setup(t, fakeOptions{mixedIDs: true}, AttestorOptions{})
	c := h.client(t, ClientOptions{})
	_, err := c.ChatCompletions(context.Background(), chatBody("x", nil))
	wantCode(t, err, CodeSignatureUnavailable)
	if p := c.Last(); p == nil || p.Binding != BindingNone || !strings.Contains(p.Detail, "different ids") {
		t.Fatalf("%+v", p)
	}
	if h.server.calls.signature.Load() != 0 {
		t.Fatal("polled a signature for a reply with no usable id")
	}
}

func TestCompressedReplyIsNotBound(t *testing.T) {
	h := setup(t, fakeOptions{gzipHeader: true}, AttestorOptions{})
	c := h.client(t, ClientOptions{})
	_, err := c.ChatCompletions(context.Background(), chatBody("x", nil))
	wantCode(t, err, CodeReplyUnsealed)
	if p := c.Last(); p == nil || p.Binding != BindingNone || !strings.Contains(p.Detail, "compressed") {
		t.Fatalf("%+v", p)
	}
}

func TestNetworkErrorKeepsItsCause(t *testing.T) {
	h := setup(t, fakeOptions{dropConnection: true}, AttestorOptions{})
	_, err := h.client(t, ClientOptions{}).ChatCompletions(context.Background(), chatBody("x", nil))
	var te *Error
	if !errors.As(err, &te) || te.Code != CodeNetworkError || !te.Retryable || te.Err == nil {
		t.Fatalf("%#v", err)
	}
	// Through an SDK-style http.Client too.
	resp, err := h.client(t, ClientOptions{}).HTTPClient().Do(must(http.NewRequest(http.MethodPost, h.server.provider.BaseURL()+"/chat/completions", strings.NewReader(`{"model":"m","messages":[]}`))))
	if err == nil {
		resp.Body.Close()
	}
	if CodeOf(err) != CodeNetworkError {
		t.Fatalf("%v", err)
	}
	// A pin mismatch is not retryable and says so.
	pin := networkError(fmt.Errorf("tls: %w", ErrTLSPinMismatch))
	if !errors.As(pin, &te) || te.Code != CodeNetworkError || te.Retryable || !strings.Contains(te.Message, "TLS_PIN_MISMATCH") || !errors.Is(pin, ErrTLSPinMismatch) {
		t.Fatalf("%#v", pin)
	}
}

func TestDispatchPathIsExact(t *testing.T) {
	h := setup(t, fakeOptions{}, AttestorOptions{})
	c := h.client(t, ClientOptions{})
	origin := strings.TrimSuffix(h.server.provider.BaseURL(), "/v1")
	for _, target := range []struct{ method, url string }{
		{http.MethodPost, origin + "/v10/chat/completions"},
		{http.MethodPost, origin + "/v1/chat/completions/extra"},
		{http.MethodPost, origin + "/v1x/chat/completions"},
		{http.MethodPost, origin + "/chat/completions"},
		{http.MethodPut, origin + "/v1/chat/completions"},
		{http.MethodGet, origin + "/v1/chat/completions"},
		{http.MethodPost, strings.Replace(origin, "http://", "https://", 1) + "/v1/chat/completions"},
	} {
		req := must(http.NewRequest(target.method, target.url, strings.NewReader(`{"model":"m","messages":[]}`)))
		_, err := c.RoundTrip(req)
		wantCode(t, err, CodeUnsupportedRequest)
	}
	if h.server.calls.evidence.Load() != 0 || h.server.calls.chat.Load() != 0 {
		t.Fatal("sent for a refused target")
	}
}

func TestLatchRecheckedBeforeDispatch(t *testing.T) {
	ctx := context.Background()
	evidenceGate := make(chan struct{})
	inEvidence := make(chan struct{}, 1)
	signatureGate := make(chan struct{})
	h := setup(t, fakeOptions{tamper: true,
		beforeEvidence: func(n int32) {
			if n == 2 {
				inEvidence <- struct{}{}
				<-evidenceGate
			}
		},
		beforeSignature: func() { <-signatureGate },
	}, AttestorOptions{})
	c := h.client(t, ClientOptions{Signatures: SignaturesBackground, PerCall: true})
	if _, err := c.ChatCompletions(ctx, chatBody("x", nil)); err != nil {
		t.Fatal(err)
	}
	second := make(chan error, 1)
	go func() {
		_, err := c.ChatCompletions(ctx, chatBody("y", nil))
		second <- err
	}()
	<-inEvidence // the second request was admitted and waits on its attestation
	close(signatureGate)
	c.Settle() // the first reply's check fails and latches the client
	close(evidenceGate)
	wantCode(t, <-second, CodeTransportStopped)
	if n := h.server.calls.chat.Load(); n != 1 {
		t.Fatalf("%d inference requests", n)
	}
}

func TestAggregateFoldsEveryOpenedField(t *testing.T) {
	events, _, err := ReadReply(`data: {"id":"x","choices":[{"index":0,"message":{"role":"assistant","content":[{"type":"text","text":"he"},{"type":"text","text":"llo"}],"reasoning":"r1","refusal":"no"}}]}

data: {"id":"x","choices":[{"index":0,"delta":{"reasoning":"r2","reasoning_content":"rc","function_call":{"name":"f","arguments":"{\"a\""},"audio":{"id":"a1","data":"AA"}},"finish_reason":null}]}

data: {"id":"x","choices":[{"index":0,"delta":{"function_call":{"arguments":":1}"},"audio":{"id":"a2","data":"BB"},"nearai_tool_result":{"output":"first"},"tool_calls":[{"index":1.0,"id":"c","function":{"name":"g","arguments":"{}"}}]},"finish_reason":"stop"}]}

data: {"id":"x","choices":[{"index":1,"delta":{"content":"other"},"finish_reason":"length"},{"index":0,"delta":{"nearai_tool_result":{"output":"last"},"tool_calls":[{"index":1,"id":"2","function":{"arguments":""}}]},"finish_reason":null}]}

data: [DONE]
`)
	if err != nil {
		t.Fatal(err)
	}
	out := must(AggregateSSE(events))
	choices := out["choices"].([]any)
	m := choices[0].(map[string]any)["message"].(map[string]any)
	fc := m["function_call"].(map[string]any)
	audio := m["audio"].(map[string]any)
	call := m["tool_calls"].([]any)[0].(map[string]any)
	if m["content"] != "hello" || m["reasoning"] != "r1r2" || m["reasoning_content"] != "rc" || m["refusal"] != "no" ||
		fc["name"] != "f" || fc["arguments"] != `{"a":1}` || audio["id"] != "a2" || audio["data"] != "AABB" ||
		m["nearai_tool_result"].(map[string]any)["output"] != "last" || call["id"] != "c2" || choices[0].(map[string]any)["finish_reason"] != "stop" {
		t.Fatalf("%v", out)
	}
	if len(choices) != 2 || choices[1].(map[string]any)["message"].(map[string]any)["content"] != "other" {
		t.Fatalf("%v", choices)
	}
	for _, bad := range []string{
		`data: {"choices":[{"index":1.5,"delta":{"content":"x"}}]}`,
		`data: {"choices":[{"index":-1,"delta":{"content":"x"}}]}`,
		`data: {"choices":[{"index":"0","delta":{"content":"x"}}]}`,
		`data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0.5}]}}]}`,
		`data: {"choices":[{"index":99999999999999999999,"delta":{}}]}`,
	} {
		events, _, err := ReadReply(bad + "\n\n")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := AggregateSSE(events); CodeOf(err) != CodeReplyUnsealed {
			t.Errorf("%s: %v", bad, err)
		}
	}
}

func TestNearSignaturePathAndEvidenceShape(t *testing.T) {
	p := Near(ProviderOptions{BaseURL: "https://example.test/v1"})
	if u := p.SignatureURL("m x", "chat cmpl/1+2"); !strings.HasPrefix(u, "https://example.test/v1/signature/chat%20cmpl%2F1+2?") || strings.Contains(u, "chat+cmpl") {
		t.Fatal(u)
	}
	answer := map[string]string{}
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		_, _ = io.WriteString(w, answer[r.URL.Query().Get("include_tls_fingerprint")])
	}))
	defer srv.Close()
	near := Near(ProviderOptions{BaseURL: srv.URL + "/v1"})
	report := string(must(json.Marshal(newFakeEnclave(t, "").report(v2Nonce, tweak{}))))
	for name, c := range map[string][2]string{
		"no gateway":          {`{"model_attestations":[` + report + `]}`, `{"model_attestations":[` + report + `]}`},
		"null gateway":        {`{"gateway_attestation":null}`, `{"model_attestations":[` + report + `]}`},
		"no models":           {`{"gateway_attestation":` + report + `}`, `{}`},
		"empty models":        {`{"gateway_attestation":` + report + `}`, `{"model_attestations":[]}`},
		"models not a list":   {`{"gateway_attestation":` + report + `}`, `{"model_attestations":{}}`},
		"model not an object": {`{"gateway_attestation":` + report + `}`, `{"model_attestations":["x"]}`},
	} {
		mu.Lock()
		answer["true"], answer["false"] = c[0], c[1]
		mu.Unlock()
		_, err := near.FetchEvidence(context.Background(), "m", v2Nonce, srv.Client())
		if CodeOf(err) != CodeEvidenceMalformed {
			t.Errorf("%s: %v", name, err)
		}
	}
	mu.Lock()
	answer["true"], answer["false"] = `{"gateway_attestation":`+report+`}`, `{"model_attestations":[`+report+`]}`
	mu.Unlock()
	if ev, err := near.FetchEvidence(context.Background(), "m", v2Nonce, srv.Client()); err != nil || ev.Gateway == nil || len(ev.Models) != 1 {
		t.Fatalf("%v", err)
	}
}

// ---------- the TLS-pinned wire, against a local TLS server ----------

type tlsHarness struct {
	srv       *httptest.Server
	spki      string
	roots     *x509.CertPool
	gateway   *fakeEnclave
	model     *fakeEnclave
	attestor  *Attestor
	provider  *tlsProvider
	chat      atomic.Int32
	elsewhere atomic.Int32
	mode      atomic.Value // "ok", "redirect", "gzip", "stall", "tamper"
	stall     chan struct{}
	sigs      sync.Map
}

type tlsProvider struct {
	h    *tlsHarness
	base string
}

func (p *tlsProvider) ID() string                            { return "tlsfake" }
func (p *tlsProvider) BaseURL() string                       { return p.base }
func (p *tlsProvider) Headers() http.Header                  { return http.Header{} }
func (p *tlsProvider) Wires() []Wire                         { return []Wire{WireTLSPinnedGateway} }
func (p *tlsProvider) GatewayTLSHost() string                { return "127.0.0.1" }
func (p *tlsProvider) E2EE() *E2EEWire                       { return nil }
func (p *tlsProvider) BytesPreserved() bool                  { return true }
func (p *tlsProvider) RequestHeaders(Wire) map[string]string { return nil }
func (p *tlsProvider) FetchEvidence(_ context.Context, _, nonce string, _ *http.Client) (*Evidence, error) {
	return &Evidence{Gateway: p.h.gateway.gatewayReport(nonce, p.h.spki), Models: []*RawReport{p.h.model.report(nonce, tweak{})}}, nil
}
func (p *tlsProvider) SignatureURL(_, id string) string { return p.base + "/signature/" + id }
func (p *tlsProvider) SignedText(model string, role Role, req, resp string) SignedText {
	if role == RoleGateway {
		return SignedText{Exact: req + ":" + resp}
	}
	return SignedText{Exact: model + ":" + req + ":" + resp}
}

func newTLSHarness(t *testing.T) *tlsHarness {
	t.Helper()
	h := &tlsHarness{gateway: newFakeEnclave(t, ""), model: newFakeEnclave(t, ""), stall: make(chan struct{})}
	h.mode.Store("ok")
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/chat/completions", func(w http.ResponseWriter, r *http.Request) {
		h.chat.Add(1)
		body, _ := io.ReadAll(r.Body)
		mode := h.mode.Load().(string)
		if mode == "redirect" {
			http.Redirect(w, r, "/v1/elsewhere", http.StatusTemporaryRedirect)
			return
		}
		reply := `{"id":"r1","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"hi"},"finish_reason":"stop"}]}`
		h.sigs.Store("r1", map[string]string{"text": SHA256Hex(body) + ":" + SHA256Hex([]byte(reply)), "signature": SignEIP191(SHA256Hex(body)+":"+SHA256Hex([]byte(reply)), h.gateway.secret)})
		w.Header().Set("Content-Type", "application/json")
		if mode == "gzip" {
			w.Header().Set("Content-Encoding", "gzip")
		}
		if mode == "stall" {
			_, _ = io.WriteString(w, reply[:10])
			w.(http.Flusher).Flush()
			<-h.stall
		}
		if mode == "tamper" {
			reply += " "
		}
		if mode == "stall" {
			_, _ = io.WriteString(w, reply[10:])
			return
		}
		_, _ = io.WriteString(w, reply)
	})
	mux.HandleFunc("/v1/elsewhere", func(w http.ResponseWriter, r *http.Request) { h.elsewhere.Add(1) })
	mux.HandleFunc("GET /v1/signature/{id}", func(w http.ResponseWriter, r *http.Request) {
		s, ok := h.sigs.Load(r.PathValue("id"))
		if !ok {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(s)
	})
	h.srv = httptest.NewTLSServer(mux)
	t.Cleanup(func() {
		select {
		case <-h.stall:
		default:
			close(h.stall)
		}
		h.srv.Close()
	})
	h.spki = SPKISHA256(h.srv.Certificate().RawSubjectPublicKeyInfo)
	h.roots = x509.NewCertPool()
	h.roots.AddCert(h.srv.Certificate())
	h.provider = &tlsProvider{h: h, base: h.srv.URL + "/v1"}
	h.attestor = must(NewAttestor(AttestorOptions{Verifiers: tlsStub{spki: h.spki}}))
	return h
}

func (h *tlsHarness) client(t *testing.T, opts ClientOptions, pin string) *Client {
	t.Helper()
	opts.Attestor, opts.Provider, opts.Wire = h.attestor, h.provider, WireTLSPinnedGateway
	opts.Base = h.srv.Client().Transport
	opts.SignatureWaits = fastWaits
	opts.PinnedTransport = func(spki string) http.RoundTripper {
		if pin != "" {
			spki = pin
		}
		return pinnedTransportWithRoots(spki, h.roots)
	}
	return must(NewClient(opts))
}

func TestTLSPinnedWire(t *testing.T) {
	ctx := context.Background()
	h := newTLSHarness(t)
	c := h.client(t, ClientOptions{}, "")
	out, err := c.ChatCompletions(ctx, chatBody("x", nil))
	if err != nil {
		t.Fatal(err)
	}
	if out["id"] != "r1" || c.Last().Binding != BindingExact {
		t.Fatalf("%v %+v", out, c.Last())
	}
}

func TestTLSPinMismatchSendsNoBytes(t *testing.T) {
	h := newTLSHarness(t)
	c := h.client(t, ClientOptions{}, strings.Repeat("00", 32))
	_, err := c.ChatCompletions(context.Background(), chatBody("x", nil))
	var te *Error
	if !errors.As(err, &te) || te.Code != CodeNetworkError || te.Retryable || !strings.Contains(te.Message, "TLS_PIN_MISMATCH") || !errors.Is(err, ErrTLSPinMismatch) {
		t.Fatalf("%v", err)
	}
	if h.chat.Load() != 0 {
		t.Fatal("the server received the request")
	}
}

func TestTLSPinnedNeverFollowsRedirects(t *testing.T) {
	h := newTLSHarness(t)
	h.mode.Store("redirect")
	c := h.client(t, ClientOptions{Signatures: SignaturesOff}, "")
	// The RoundTripper hands the 307 over; it does not follow it.
	resp, err := c.RoundTrip(must(http.NewRequest(http.MethodPost, h.provider.base+"/chat/completions", strings.NewReader(`{"model":"m","messages":[]}`))))
	if err != nil || resp.StatusCode != http.StatusTemporaryRedirect {
		t.Fatalf("%v %v", resp, err)
	}
	resp.Body.Close()
	// An SDK-style http.Client from HTTPClient refuses to follow it.
	_, err = c.HTTPClient().Post(h.provider.base+"/chat/completions", "application/json", strings.NewReader(`{"model":"m","messages":[]}`))
	if CodeOf(err) != CodeNetworkError {
		t.Fatalf("%v", err)
	}
	if h.elsewhere.Load() != 0 || h.chat.Load() != 2 {
		t.Fatalf("redirect followed: %d elsewhere, %d chat", h.elsewhere.Load(), h.chat.Load())
	}
}

func TestPinnedTransportIsHTTPSOnlyAndSelfContained(t *testing.T) {
	// A plain http request is refused before any connection.
	var hits atomic.Int32
	plain := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer plain.Close()
	_, err := PinnedTransport(strings.Repeat("00", 32)).RoundTrip(must(http.NewRequest(http.MethodPost, plain.URL, strings.NewReader("x"))))
	if CodeOf(err) != CodeUnsupportedRequest || hits.Load() != 0 {
		t.Fatalf("%v, %d hits", err, hits.Load())
	}
	// It does not clone (or type-assert) the mutable global transport.
	saved := http.DefaultTransport
	defer func() { http.DefaultTransport = saved }()
	http.DefaultTransport = roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, errors.New("global transport used") })
	h := newTLSHarness(t)
	rt := pinnedTransportWithRoots(h.spki, h.roots)
	resp, err := rt.RoundTrip(must(http.NewRequest(http.MethodGet, h.provider.base+"/signature/none", nil)))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestTLSCompressedReplyIsBindingNone(t *testing.T) {
	h := newTLSHarness(t)
	h.mode.Store("gzip")
	c := h.client(t, ClientOptions{}, "")
	_, err := c.ChatCompletions(context.Background(), chatBody("x", nil))
	wantCode(t, err, CodeSignatureUnavailable)
	if p := c.Last(); p.Binding != BindingNone || !strings.Contains(p.Detail, "compressed") {
		t.Fatalf("%+v", p)
	}
}

func TestBackgroundUnreadReplyEndsAtTheDeadline(t *testing.T) {
	h := newTLSHarness(t)
	h.mode.Store("stall")
	c := h.client(t, ClientOptions{Signatures: SignaturesBackground, ReadDeadline: 100 * time.Millisecond}, "")
	resp, err := c.HTTPClient().Post(h.provider.base+"/chat/completions", "application/json", strings.NewReader(string(must(json.Marshal(chatBody("x", nil))))))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	done := make(chan Stats, 1)
	go func() { done <- c.Settle() }()
	select {
	case s := <-done:
		if s.None != 1 || !strings.Contains(c.Last().Detail, "incomplete") {
			t.Fatalf("%+v %+v", s, c.Last())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Settle hung on an unread reply")
	}
	// The latch closed (on_unverified stop).
	_, err = c.ChatCompletions(context.Background(), chatBody("x", nil))
	wantCode(t, err, CodeTransportStopped)
}

func TestBackgroundEarlyCloseStillChecksTheWholeReply(t *testing.T) {
	h := newTLSHarness(t)
	c := h.client(t, ClientOptions{Signatures: SignaturesBackground}, "")
	resp, err := c.HTTPClient().Post(h.provider.base+"/chat/completions", "application/json", strings.NewReader(string(must(json.Marshal(chatBody("x", nil))))))
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 3)
	_, _ = resp.Body.Read(buf)
	resp.Body.Close() // the caller stops early
	if s := c.Settle(); s.Exact != 1 {
		t.Fatalf("%+v %+v", s, c.Last())
	}
	// A tampered reply read in full latches the client.
	h.mode.Store("tamper")
	resp, err = c.HTTPClient().Post(h.provider.base+"/chat/completions", "application/json", strings.NewReader(string(must(json.Marshal(chatBody("x", nil))))))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if s := c.Settle(); s.None+s.Signer != 1 {
		t.Fatalf("%+v", s)
	}
	_, err = c.ChatCompletions(context.Background(), chatBody("x", nil))
	wantCode(t, err, CodeTransportStopped)
}
