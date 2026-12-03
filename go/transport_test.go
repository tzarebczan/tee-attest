package teeattest

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

var fastWaits = []time.Duration{time.Millisecond, time.Millisecond}

func chatBody(content string, extra map[string]any) map[string]any {
	b := map[string]any{"model": "m", "messages": []any{
		map[string]any{"role": "system", "content": "be brief"},
		map[string]any{"role": "user", "content": content},
	}}
	for k, v := range extra {
		b[k] = v
	}
	return b
}

type harness struct {
	enclave  *fakeEnclave
	server   *fakeServer
	attestor *Attestor
	mu       sync.Mutex
	receipts []Receipt
}

func setup(t *testing.T, opts fakeOptions, aopts AttestorOptions) *harness {
	t.Helper()
	h := &harness{enclave: newFakeEnclave(t, "")}
	h.server = newFakeServer(t, h.enclave, opts)
	if aopts.Verifiers == nil {
		aopts.Verifiers = stubVerifiers{}
	}
	aopts.OnReceipt = func(r Receipt) { h.mu.Lock(); h.receipts = append(h.receipts, r); h.mu.Unlock() }
	h.attestor = must(NewAttestor(aopts))
	return h
}

func (h *harness) client(t *testing.T, opts ClientOptions) *Client {
	t.Helper()
	opts.Attestor, opts.Provider = h.attestor, h.server.provider
	if opts.SignatureWaits == nil {
		opts.SignatureWaits = fastWaits
	}
	c, err := NewClient(opts)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func wantCode(t *testing.T, err error, code Code) {
	t.Helper()
	var te *Error
	if !errors.As(err, &te) || te.Code != code {
		t.Fatalf("want %s, got %v", code, err)
	}
}

func TestAttestedClientOverCodecs(t *testing.T) {
	ctx := context.Background()
	for _, codec := range []Codec{NearaiV3, DstackV1} {
		t.Run(codec.ID()+"/seals the prompt, opens the reply, binds it exactly", func(t *testing.T) {
			h := setup(t, fakeOptions{codec: codec}, AttestorOptions{})
			c := h.client(t, ClientOptions{})
			out, err := c.ChatCompletions(ctx, chatBody("the secret is 42", nil))
			if err != nil {
				t.Fatal(err)
			}
			msg := out["choices"].([]any)[0].(map[string]any)["message"].(map[string]any)
			if !strings.Contains(msg["content"].(string), "the secret is 42") {
				t.Fatalf("reply %v", msg)
			}
			if strings.Contains(h.server.calls.body(), "secret") {
				t.Fatal("prompt travelled readable")
			}
			if c.Last().Binding != BindingExact {
				t.Fatalf("binding %s: %s", c.Last().Binding, c.Last().Detail)
			}
		})
		t.Run(codec.ID()+"/streams for stream callers", func(t *testing.T) {
			h := setup(t, fakeOptions{codec: codec}, AttestorOptions{})
			c := h.client(t, ClientOptions{})
			resp := postChat(t, c, chatBody("hello there", map[string]any{"stream": true}))
			text := string(must(io.ReadAll(resp.Body)))
			if !strings.Contains(text, "data: [DONE]") || !strings.Contains(text, "hello there") || resp.Header.Get("Content-Type") != "text/event-stream" {
				t.Fatalf("not an opened stream: %q", text)
			}
		})
		t.Run(codec.ID()+"/refuses a reply changed after signing", func(t *testing.T) {
			h := setup(t, fakeOptions{codec: codec, tamper: true}, AttestorOptions{})
			_, err := h.client(t, ClientOptions{}).ChatCompletions(ctx, chatBody("x", nil))
			wantCode(t, err, CodeSignatureMismatch)
		})
		t.Run(codec.ID()+"/refuses a reply signed by a key that was not attested", func(t *testing.T) {
			h := setup(t, fakeOptions{codec: codec, rogueSigner: true}, AttestorOptions{})
			_, err := h.client(t, ClientOptions{}).ChatCompletions(ctx, chatBody("x", nil))
			wantCode(t, err, CodeSignatureUnavailable)
		})
		t.Run(codec.ID()+"/refuses unsealed reply text", func(t *testing.T) {
			h := setup(t, fakeOptions{codec: codec, plaintextReply: true}, AttestorOptions{})
			_, err := h.client(t, ClientOptions{}).ChatCompletions(ctx, chatBody("x", nil))
			wantCode(t, err, CodeReplyUnsealed)
		})
	}
}

func postChat(t *testing.T, c *Client, body map[string]any) *http.Response {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, c.opts.Provider.BaseURL()+"/chat/completions", strings.NewReader(string(must(json.Marshal(body)))))
	resp, err := c.HTTPClient().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

func TestToolCallOverV3(t *testing.T) {
	h := setup(t, fakeOptions{toolCall: true}, AttestorOptions{})
	c := h.client(t, ClientOptions{})
	tools := []any{map[string]any{"type": "function", "function": map[string]any{"name": "read", "description": "read a file", "parameters": map[string]any{"type": "object"}}}}
	out, err := c.ChatCompletions(context.Background(), chatBody("read a.txt", map[string]any{"tools": tools, "tool_choice": map[string]any{"type": "function", "function": map[string]any{"name": "read"}}}))
	if err != nil {
		t.Fatal(err)
	}
	choice := out["choices"].([]any)[0].(map[string]any)
	call := choice["message"].(map[string]any)["tool_calls"].([]any)[0].(map[string]any)
	fn := call["function"].(map[string]any)
	if fn["name"] != "read" || fn["arguments"] != `{"path":"a.txt"}` || choice["finish_reason"] != "tool_calls" {
		t.Fatalf("tool call %v", call)
	}
	body := h.server.calls.body()
	if strings.Contains(body, "read a file") || strings.Contains(body, `"read"`) {
		t.Fatalf("tool definition travelled readable: %s", body)
	}
	if c.Last().Binding != BindingExact {
		t.Fatal(c.Last().Detail)
	}
}

func TestV3SealsEveryField(t *testing.T) {
	model := newTestKey(t)
	payload := map[string]any{
		"model": "m",
		"messages": []any{
			map[string]any{"role": "user", "content": []any{map[string]any{"type": "text", "text": "hi"}}, "name": "tom"},
			map[string]any{"role": "assistant", "content": nil, "reasoning_content": "thinking", "tool_calls": []any{map[string]any{"id": "c1", "type": "function", "function": map[string]any{"name": "read", "arguments": "{}"}}}},
			map[string]any{"role": "tool", "content": "file text", "tool_call_id": "c1"},
		},
		"tools":       []any{map[string]any{"type": "function", "function": map[string]any{"name": "read", "description": "d", "parameters": map[string]any{"type": "object"}}}},
		"tool_choice": map[string]any{"type": "function", "function": map[string]any{"name": "read"}},
	}
	sealed := must(NearaiV3.Seal(payload, model.PublicKeyHex))
	client := must(fromHex(sealed.Session.PublicKeyHex))
	openAt := func(v any, label string) string {
		t.Helper()
		s, err := Open(v.(string), model.SecretKey, V3RequestAAD(client, label))
		if err != nil {
			t.Fatalf("%s: %v", label, err)
		}
		return s
	}
	msgs := sealed.Body["messages"].([]any)
	m0 := msgs[0].(map[string]any)
	if openAt(m0["content"], "messages[].content") != `[{"text":"hi","type":"text"}]` || openAt(m0["name"], "messages[].name") != "tom" {
		t.Fatal("message 0")
	}
	m1 := msgs[1].(map[string]any)
	fn := m1["tool_calls"].([]any)[0].(map[string]any)["function"].(map[string]any)
	if openAt(m1["reasoning_content"], "messages[].reasoning_content") != "thinking" ||
		openAt(fn["name"], "messages[].tool_calls[].function.name") != "read" ||
		openAt(fn["arguments"], "messages[].tool_calls[].function.arguments") != "{}" {
		t.Fatal("message 1")
	}
	tf := sealed.Body["tools"].([]any)[0].(map[string]any)["function"].(map[string]any)
	if openAt(tf["parameters"], "tools[].function.parameters") != `{"type":"object"}` || openAt(tf["description"], "tools[].function.description") != "d" {
		t.Fatal("tools")
	}
	tc := sealed.Body["tool_choice"].(map[string]any)["function"].(map[string]any)
	if openAt(tc["name"], "tool_choice.function.name") != "read" {
		t.Fatal("tool_choice")
	}
	if sealed.Body["stream"] != true || len(sealed.ClientPublicKey) != 128 {
		t.Fatal("stream / client key")
	}
	// A field sealed under one label does not open under another.
	if _, err := Open(m0["name"].(string), model.SecretKey, V3RequestAAD(client, "messages[].content")); err == nil {
		t.Fatal("label not bound")
	}
}

func TestDstackV1RefusesTools(t *testing.T) {
	model := newTestKey(t)
	tools := []any{map[string]any{"type": "function", "function": map[string]any{"name": "read"}}}
	_, err := DstackV1.Seal(chatBody("x", map[string]any{"tools": tools}), model.PublicKeyHex)
	wantCode(t, err, CodeUnsupportedRequest)
	withCall := map[string]any{"model": "m", "messages": []any{map[string]any{"role": "assistant", "tool_calls": []any{map[string]any{"function": map[string]any{"name": "read"}}}}}}
	_, err = DstackV1.Seal(withCall, model.PublicKeyHex)
	wantCode(t, err, CodeUnsupportedRequest)
	image := map[string]any{"model": "m", "messages": []any{map[string]any{"role": "user", "content": []any{map[string]any{"type": "image_url"}}}}}
	_, err = DstackV1.Seal(image, model.PublicKeyHex)
	wantCode(t, err, CodeUnsupportedRequest)
	// Through the client: nothing is sent.
	h := setup(t, fakeOptions{codec: DstackV1}, AttestorOptions{})
	_, err = h.client(t, ClientOptions{}).ChatCompletions(context.Background(), chatBody("x", map[string]any{"tools": tools}))
	wantCode(t, err, CodeUnsupportedRequest)
	if h.server.calls.chat.Load() != 0 {
		t.Fatal("sent a request carrying tools")
	}
}

func TestDstackV1RefusesRelayToolCalls(t *testing.T) {
	h := setup(t, fakeOptions{codec: DstackV1, relayToolCall: true}, AttestorOptions{})
	_, err := h.client(t, ClientOptions{}).ChatCompletions(context.Background(), chatBody("x", nil))
	wantCode(t, err, CodeReplyUnsealed)
}

func TestAttestationCadence(t *testing.T) {
	ctx := context.Background()
	h := setup(t, fakeOptions{}, AttestorOptions{})
	perCall := h.client(t, ClientOptions{PerCall: true})
	for range 2 {
		if _, err := perCall.ChatCompletions(ctx, chatBody("x", nil)); err != nil {
			t.Fatal(err)
		}
	}
	if n := h.server.calls.evidence.Load(); n != 2 {
		t.Fatalf("per-call: %d attestations", n)
	}
	cachedClient := h.client(t, ClientOptions{TTL: Duration(time.Minute)})
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for range 2 {
		wg.Go(func() {
			_, err := cachedClient.ChatCompletions(ctx, chatBody("x", nil))
			errs <- err
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if _, err := cachedClient.ChatCompletions(ctx, chatBody("x", nil)); err != nil {
		t.Fatal(err)
	}
	if n := h.server.calls.evidence.Load(); n != 3 {
		t.Fatalf("ttl: %d attestations in total, want 3", n)
	}
	// Receipts: one per attestation, one per reply.
	h.mu.Lock()
	defer h.mu.Unlock()
	att, rep := 0, 0
	for _, r := range h.receipts {
		switch r.Kind {
		case "attestation":
			att++
		case "reply":
			rep++
			if !r.OK || r.Binding != BindingExact || r.RequestHash == "" || r.ResponseHash == "" || r.ResponseID == "" || r.Signer == "" {
				t.Errorf("reply receipt %+v", r)
			}
		}
	}
	if att != 3 || rep != 5 {
		t.Fatalf("receipts: %d attestation, %d reply", att, rep)
	}
}

func TestPinsChangedAndAccepted(t *testing.T) {
	ctx := context.Background()
	pins := MemoryPins(nil)
	first := setup(t, fakeOptions{}, AttestorOptions{Measurements: MeasurementPolicy{Pins: pins}})
	if _, err := first.attestor.Attest(ctx, first.server.provider, "m"); err != nil {
		t.Fatal(err)
	}
	changed := newFakeEnclave(t, `{"services":{"evil":{}}}`)
	srv := newFakeServer(t, changed, fakeOptions{})
	strict := must(NewAttestor(AttestorOptions{Verifiers: stubVerifiers{}, Measurements: MeasurementPolicy{Pins: pins}}))
	_, err := strict.Attest(ctx, srv.provider, "m")
	wantCode(t, err, CodeMeasurementsChanged)
	var te *Error
	errors.As(err, &te)
	if len(te.Failures) != 1 || !strings.Contains(te.Failures[0], ": measurements: ") || !strings.Contains(te.Report, "REJECTED") {
		t.Fatalf("%+v", te)
	}
	// Nothing is sent to a changed deployment.
	c, _ := NewClient(ClientOptions{Attestor: strict, Provider: srv.provider, SignatureWaits: fastWaits})
	_, err = c.ChatCompletions(ctx, chatBody("x", nil))
	wantCode(t, err, CodeMeasurementsChanged)
	if srv.calls.chat.Load() != 0 {
		t.Fatal("sent to a changed deployment")
	}
	accepting := must(NewAttestor(AttestorOptions{Verifiers: stubVerifiers{}, Measurements: MeasurementPolicy{Pins: pins, AcceptNew: true}}))
	if _, err := accepting.Attest(ctx, srv.provider, "m"); err != nil {
		t.Fatal(err)
	}
	if _, err := strict.Attest(ctx, srv.provider, "m"); err != nil {
		t.Fatalf("after acceptance: %v", err)
	}
	list, _, _ := pins.Get(ctx, PinKey("fake", RoleModel, "m"))
	if len(list) != 2 {
		t.Fatalf("%d pins", len(list))
	}
}

func TestFilePins(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "sub", "pins.json")
	store := FilePins(path)
	h := setup(t, fakeOptions{}, AttestorOptions{Measurements: MeasurementPolicy{Pins: store}})
	if _, err := h.attestor.Attest(ctx, h.server.provider, "m"); err != nil {
		t.Fatal(err)
	}
	list, ok, err := FilePins(path).Get(ctx, "fake:model:m")
	if err != nil || !ok || len(list) != 1 || list[0].ComposeHash != ComposeHashOf(h.enclave.compose) || list[0].PinnedAt == "" {
		t.Fatalf("%v %v %v", list, ok, err)
	}
	other := newFakeServer(t, newFakeEnclave(t, `{"x":1}`), fakeOptions{})
	_, err = must(NewAttestor(AttestorOptions{Verifiers: stubVerifiers{}, Measurements: MeasurementPolicy{Pins: FilePins(path)}})).Attest(ctx, other.provider, "m")
	wantCode(t, err, CodeMeasurementsChanged)
	if err := writeFile(path, "{not json"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := FilePins(path).Get(ctx, "fake:model:m"); err == nil {
		t.Fatal("corrupt pin file read as no pins")
	}
}

func TestAllowlistAndDecide(t *testing.T) {
	ctx := context.Background()
	h := setup(t, fakeOptions{}, AttestorOptions{})
	ok := must(NewAttestor(AttestorOptions{Verifiers: stubVerifiers{}, Measurements: MeasurementPolicy{DisablePins: true, Allow: []AllowRule{{MrTD: strings.Repeat("11", 48)}}}}))
	if _, err := ok.Attest(ctx, h.server.provider, "m"); err != nil {
		t.Fatal(err)
	}
	no := must(NewAttestor(AttestorOptions{Verifiers: stubVerifiers{}, Measurements: MeasurementPolicy{DisablePins: true, Allow: []AllowRule{{MrTD: strings.Repeat("22", 48)}}}}))
	_, err := no.Attest(ctx, h.server.provider, "m")
	if err == nil || !strings.Contains(err.Error(), "allowlist") {
		t.Fatalf("allowlist: %v", err)
	}
	wantCode(t, err, CodeMeasurementsChanged)
	var seen DecideInput
	decide := must(NewAttestor(AttestorOptions{Verifiers: stubVerifiers{}, Measurements: MeasurementPolicy{Decide: func(_ context.Context, in DecideInput) (bool, error) {
		seen = in
		return false, nil
	}}}))
	_, err = decide.Attest(ctx, h.server.provider, "m")
	if err == nil || !strings.Contains(err.Error(), "refused by the measurement callback") || !seen.FirstUse || seen.Role != RoleModel {
		t.Fatalf("decide: %v %+v", err, seen)
	}
}

func TestNothingSentWhenAttestationFails(t *testing.T) {
	h := setup(t, fakeOptions{}, AttestorOptions{Verifiers: stubVerifiers{gpu: func(string, string) (GPUVerdict, error) { return GPUVerdict{false, "nope"}, nil }}})
	_, err := h.client(t, ClientOptions{}).ChatCompletions(context.Background(), chatBody("x", nil))
	wantCode(t, err, CodeAttestationRejected)
	if h.server.calls.chat.Load() != 0 {
		t.Fatal("sent despite a failed attestation")
	}
	h2 := setup(t, fakeOptions{}, AttestorOptions{Verifiers: stubVerifiers{quoteErr: &Error{Code: CodeVerifierUnavailable, Message: "PCS down", Retryable: true}}})
	_, err = h2.client(t, ClientOptions{}).ChatCompletions(context.Background(), chatBody("x", nil))
	wantCode(t, err, CodeVerifierUnavailable)
	if h2.server.calls.chat.Load() != 0 {
		t.Fatal("sent despite unavailable verifiers")
	}
}

func TestBackgroundLatchesShut(t *testing.T) {
	h := setup(t, fakeOptions{tamper: true}, AttestorOptions{})
	c := h.client(t, ClientOptions{Signatures: SignaturesBackground})
	if _, err := c.ChatCompletions(context.Background(), chatBody("x", nil)); err != nil {
		t.Fatal(err)
	}
	if s := c.Settle(); s.Signer != 1 {
		t.Fatalf("stats %+v", s)
	}
	h.mu.Lock()
	bad := false
	for _, r := range h.receipts {
		bad = bad || (r.Kind == "reply" && !r.OK)
	}
	h.mu.Unlock()
	if !bad {
		t.Fatal("no failing reply receipt")
	}
	_, err := c.ChatCompletions(context.Background(), chatBody("x", nil))
	wantCode(t, err, CodeTransportStopped)
}

func TestSignaturesOffAndWarn(t *testing.T) {
	h := setup(t, fakeOptions{tamper: true}, AttestorOptions{})
	off := h.client(t, ClientOptions{Signatures: SignaturesOff})
	if _, err := off.ChatCompletions(context.Background(), chatBody("x", nil)); err != nil || h.server.calls.signature.Load() != 0 {
		t.Fatalf("off: %v, %d signature fetches", err, h.server.calls.signature.Load())
	}
	warn := h.client(t, ClientOptions{Signatures: SignaturesBackground, OnUnverified: "warn"})
	for range 2 {
		if _, err := warn.ChatCompletions(context.Background(), chatBody("x", nil)); err != nil {
			t.Fatal(err)
		}
		warn.Settle()
	}
	if s := warn.Stats(); s.Signer != 2 {
		t.Fatalf("%+v", s)
	}
}

func TestRequireSignerAcceptsRelayedBytes(t *testing.T) {
	h := setup(t, fakeOptions{tamper: true}, AttestorOptions{})
	c := h.client(t, ClientOptions{Require: BindingSigner})
	if _, err := c.ChatCompletions(context.Background(), chatBody("x", nil)); err != nil {
		t.Fatal(err)
	}
	if c.Last().Binding != BindingSigner {
		t.Fatal(c.Last().Binding)
	}
}

func TestOnlyChatCompletionsToTheAttestedOrigin(t *testing.T) {
	h := setup(t, fakeOptions{}, AttestorOptions{})
	c := h.client(t, ClientOptions{})
	for _, u := range []string{"https://elsewhere.example/v1/chat/completions", h.server.provider.BaseURL() + "/embeddings"} {
		req, _ := http.NewRequest(http.MethodPost, u, strings.NewReader(`{"model":"m","messages":[]}`))
		_, err := c.HTTPClient().Do(req)
		wantCode(t, err, CodeUnsupportedRequest)
	}
	if h.server.calls.evidence.Load() != 0 {
		t.Fatal("attested for a refused request")
	}
}

func TestHTTPErrorsPassThrough(t *testing.T) {
	h := setup(t, fakeOptions{}, AttestorOptions{})
	c := h.client(t, ClientOptions{})
	// An empty message list makes the fake answer 400.
	_, err := c.ChatCompletions(context.Background(), map[string]any{"model": "m", "messages": []any{}})
	var he *HTTPError
	if !errors.As(err, &he) || he.StatusCode != 400 {
		t.Fatalf("got %v", err)
	}
}
