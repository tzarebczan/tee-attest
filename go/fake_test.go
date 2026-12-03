package teeattest

// A fake dstack enclave and provider for tests: real keys, real report-data binding, a real
// event log, a real HTTP server; only Intel's and NVIDIA's signatures are stubbed.

import (
	"context"
	"crypto/sha512"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

type fakeEnclave struct {
	secret    []byte
	publicKey string // 04‖x‖y
	address   string
	compose   string
	events    []Event
	rtmr3     string
}

func newFakeEnclave(t testing.TB, compose string) *fakeEnclave {
	t.Helper()
	if compose == "" {
		compose = `{"services":{"vllm":{}}}`
	}
	priv, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	pub := toHex(priv.PubKey().SerializeUncompressed())
	pk, _ := fromHex(pub)
	addr, _ := EthAddress(pk)
	event := func(name, payload string) Event {
		p, _ := fromHex(payload)
		h := sha512.New384()
		var typ [4]byte
		binary.LittleEndian.PutUint32(typ[:], 0x08000001)
		h.Write(typ[:])
		h.Write([]byte(":" + name + ":"))
		h.Write(p)
		return Event{IMR: 3, EventType: 0x08000001, Digest: toHex(h.Sum(nil)), Event: name, EventPayload: payload}
	}
	events := []Event{event("app-id", strings.Repeat("aa", 20)), event("compose-hash", ComposeHashOf(compose)), event("os-image-hash", strings.Repeat("bb", 32))}
	rtmr, _ := ReplayRTMR3(events)
	return &fakeEnclave{secret: priv.Serialize(), publicKey: pub, address: addr, compose: compose, events: events, rtmr3: rtmr}
}

type fakeFacts struct {
	TCBStatus    string   `json:"tcbStatus"`
	AdvisoryIDs  []string `json:"advisoryIds"`
	DebugEnabled bool     `json:"debugEnabled"`
	ReportData   string   `json:"reportData"`
	MrTD         string   `json:"mrTd"`
	MrConfigID   string   `json:"mrConfigId"`
	RtMr3        string   `json:"rtMr3"`
}

type tweak struct {
	tcbStatus string
	debug     bool
	mrTD      string
}

func (f *fakeEnclave) report(nonce string, tw tweak) *RawReport {
	facts := fakeFacts{TCBStatus: "UpToDate", AdvisoryIDs: []string{}, DebugEnabled: tw.debug,
		ReportData: padRight(strip0x(f.address), 64, '0') + nonce, MrTD: strings.Repeat("11", 48),
		MrConfigID: padRight("01"+ComposeHashOf(f.compose), 96, '0'), RtMr3: f.rtmr3}
	if tw.tcbStatus != "" {
		facts.TCBStatus = tw.tcbStatus
	}
	if tw.mrTD != "" {
		facts.MrTD = tw.mrTD
	}
	quote, _ := json.Marshal(facts)
	log, _ := json.Marshal(f.events)
	tcbInfo, _ := json.Marshal(map[string]string{"app_compose": f.compose})
	gpu, _ := json.Marshal(string(must(json.Marshal(map[string]string{"nonce": nonce}))))
	return &RawReport{
		SigningAddress:   f.address,
		SigningPublicKey: f.publicKey[2:],
		RequestNonce:     nonce,
		IntelQuote:       toHex(quote),
		NvidiaPayload:    gpu,
		EventLog:         log,
		Info:             &ReportInfo{TCBInfo: tcbInfo, ComposeHash: ComposeHashOf(f.compose), OSImageHash: strings.Repeat("bb", 32)},
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// stubVerifiers reads the facts straight out of the fake "quote" and compares GPU nonces.
type stubVerifiers struct {
	quoteErr error
	gpu      func(payload, nonce string) (GPUVerdict, error)
}

func (s stubVerifiers) TDXQuote(_ context.Context, q string) (QuoteFacts, error) {
	if s.quoteErr != nil {
		return QuoteFacts{}, s.quoteErr
	}
	var f fakeFacts
	raw, _ := fromHex(q)
	if err := json.Unmarshal(raw, &f); err != nil {
		return QuoteFacts{}, err
	}
	return QuoteFacts{TCBStatus: f.TCBStatus, AdvisoryIDs: f.AdvisoryIDs, DebugEnabled: f.DebugEnabled,
		ReportData: must(fromHex(f.ReportData)), MrTD: must(fromHex(f.MrTD)), MrConfigID: must(fromHex(f.MrConfigID)), RtMr3: must(fromHex(f.RtMr3))}, nil
}

func (s stubVerifiers) GPUEvidence(_ context.Context, payload, nonce string) (GPUVerdict, error) {
	if s.gpu != nil {
		return s.gpu(payload, nonce)
	}
	var e struct{ Nonce string }
	_ = json.Unmarshal([]byte(payload), &e)
	if e.Nonce == nonce {
		return GPUVerdict{true, "stub NRAS pass"}, nil
	}
	return GPUVerdict{false, "GPU evidence nonce is not ours"}, nil
}

type fakeOptions struct {
	codec          Codec
	tamper         bool // change reply bytes after signing
	rogueSigner    bool // sign with a key that was not attested
	plaintextReply bool // reply text unsealed
	toolCall       bool // reply asks for a tool (sealed tool call, v3)
	relayToolCall  bool // v1: the relay writes a tool call outside the sealed text
	invalidUTF8    bool // the reply carries bytes that are not UTF-8
	gzipHeader     bool // the reply says Content-Encoding: gzip
	dropConnection bool // the chat endpoint hangs up without answering
	mixedIDs       bool // the reply's events name different ids
	// beforeEvidence / beforeSignature run before those endpoints answer (n counts from 1).
	beforeEvidence  func(n int32)
	beforeSignature func()
}

type fakeCalls struct {
	evidence, chat, signature atomic.Int32
	mu                        sync.Mutex
	lastBody                  string
}

func (c *fakeCalls) body() string { c.mu.Lock(); defer c.mu.Unlock(); return c.lastBody }

type fakeServer struct {
	*httptest.Server
	provider *fakeProvider
	calls    *fakeCalls
}

type fakeProvider struct {
	base  string
	codec Codec
}

func (p *fakeProvider) ID() string             { return "fake" }
func (p *fakeProvider) BaseURL() string        { return p.base }
func (p *fakeProvider) Headers() http.Header   { return http.Header{"Authorization": {"Bearer test"}} }
func (p *fakeProvider) Wires() []Wire          { return []Wire{WireE2EE} }
func (p *fakeProvider) GatewayTLSHost() string { return "" }
func (p *fakeProvider) BytesPreserved() bool   { return true }
func (p *fakeProvider) RequestHeaders(Wire) map[string]string {
	return nil
}
func (p *fakeProvider) E2EE() *E2EEWire {
	return &E2EEWire{Codec: p.codec, Headers: func(client, model string) map[string]string {
		return map[string]string{"x-client-pub-key": client, "x-model-pub-key": model}
	}}
}
func (p *fakeProvider) FetchEvidence(ctx context.Context, model, nonce string, client *http.Client) (*Evidence, error) {
	var raw json.RawMessage
	if err := GetJSON(ctx, "fake", p.base+"/attestation?nonce="+nonce+"&model="+model, p.Headers(), client, &raw); err != nil {
		return nil, err
	}
	r, err := AsReport("fake", raw)
	if err != nil {
		return nil, err
	}
	return &Evidence{Models: []*RawReport{r}}, nil
}
func (p *fakeProvider) SignatureURL(model, id string) string {
	return p.base + "/signature/" + id + "?model=" + model
}
func (p *fakeProvider) SignedText(model string, _ Role, req, resp string) SignedText {
	return SignedText{Exact: model + ":" + req + ":" + resp}
}

func newFakeServer(t testing.TB, enclave *fakeEnclave, opts fakeOptions) *fakeServer {
	t.Helper()
	if opts.codec == nil {
		opts.codec = NearaiV3
	}
	calls := &fakeCalls{}
	signatures := sync.Map{}
	rogue, _ := secp256k1.GeneratePrivateKey()
	var chatN atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/attestation", func(w http.ResponseWriter, r *http.Request) {
		n := calls.evidence.Add(1)
		if opts.beforeEvidence != nil {
			opts.beforeEvidence(n)
		}
		_ = json.NewEncoder(w).Encode(enclave.report(r.URL.Query().Get("nonce"), tweak{}))
	})
	mux.HandleFunc("GET /v1/signature/{id}", func(w http.ResponseWriter, r *http.Request) {
		calls.signature.Add(1)
		if opts.beforeSignature != nil {
			opts.beforeSignature()
		}
		s, ok := signatures.Load(r.PathValue("id"))
		if !ok {
			http.Error(w, "not yet", http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(s)
	})
	mux.HandleFunc("POST /v1/chat/completions", func(w http.ResponseWriter, r *http.Request) {
		calls.chat.Add(1)
		if opts.dropConnection {
			conn, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				conn.Close()
			}
			return
		}
		body, _ := io.ReadAll(r.Body)
		calls.mu.Lock()
		calls.lastBody = string(body)
		calls.mu.Unlock()
		clientKey := r.Header.Get("x-client-pub-key")
		client04 := clientKey
		if len(clientKey) == 128 {
			client04 = "04" + clientKey
		}
		var request struct {
			Model    string
			Messages []struct{ Content string }
		}
		if err := json.Unmarshal(body, &request); err != nil || len(request.Messages) == 0 {
			http.Error(w, "bad request", 400)
			return
		}
		// The enclave opens the last message to prove sealing reached it.
		last := request.Messages[len(request.Messages)-1].Content
		var aad []byte
		if opts.codec.ID() == "nearai-v3" {
			aad = V3RequestAAD(must(fromHex(client04)), "messages[].content")
		}
		heard, err := Open(last, enclave.secret, aad)
		if err != nil {
			http.Error(w, "cannot open", 400)
			return
		}
		id := fmt.Sprintf("chatcmpl-%d", chatN.Add(1))
		word := func(s string) string {
			if opts.plaintextReply {
				return s
			}
			return must(Seal(s, client04, nil))
		}
		var chunks []any
		finish := "stop"
		switch {
		case opts.relayToolCall:
			chunks = append(chunks, map[string]any{"id": id, "choices": []any{map[string]any{"index": 0, "delta": map[string]any{"tool_calls": []any{map[string]any{"index": 0, "id": "c1", "type": "function", "function": map[string]any{"name": "read", "arguments": "{}"}}}}}}})
			finish = "tool_calls"
		case opts.toolCall:
			chunks = append(chunks, map[string]any{"id": id, "choices": []any{map[string]any{"index": 0, "delta": map[string]any{"tool_calls": []any{map[string]any{"index": 0, "id": "c1", "type": "function", "function": map[string]any{"name": word("read"), "arguments": word(`{"path":"a.txt"}`)}}}}}}})
			finish = "tool_calls"
		default:
			tail := heard
			if len(tail) > 40 {
				tail = tail[len(tail)-40:]
			}
			chunks = append(chunks, map[string]any{"id": id, "choices": []any{map[string]any{"index": 0, "delta": map[string]any{"role": "assistant", "content": word("you said: " + tail)}}}})
		}
		lastID := id
		if opts.mixedIDs {
			lastID = id + "-other"
		}
		chunks = append(chunks, map[string]any{"id": lastID, "choices": []any{map[string]any{"index": 0, "delta": map[string]any{}, "finish_reason": finish}}})
		var sse strings.Builder
		for _, c := range chunks {
			sse.WriteString("data: " + string(must(json.Marshal(c))) + "\n\n")
		}
		if opts.invalidUTF8 {
			sse.WriteString("data: {\"id\":\"" + id + "\",\"x\":\"\xff\"}\n\n")
		}
		sse.WriteString("data: [DONE]\n\n")
		text := fmt.Sprintf("%s:%s:%s", request.Model, SHA256Hex(body), SHA256Hex([]byte(sse.String())))
		key := enclave.secret
		if opts.rogueSigner {
			key = rogue.Serialize()
		}
		signatures.Store(id, map[string]string{"text": text, "signature": SignEIP191(text, key)})
		sent := sse.String()
		if opts.tamper {
			sent = strings.Replace(sent, "[DONE]", "[DONE]\n\n", 1)
		}
		w.Header().Set("Content-Type", "text/event-stream")
		if opts.gzipHeader {
			w.Header().Set("Content-Encoding", "gzip")
		}
		_, _ = io.WriteString(w, sent)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return &fakeServer{Server: srv, provider: &fakeProvider{base: srv.URL + "/v1", codec: opts.codec}, calls: calls}
}

// staticProvider is the fake provider with evidence made in the test, not fetched.
type staticProvider struct {
	*fakeProvider
	evidence func(nonce string) *Evidence
}

func (p *staticProvider) FetchEvidence(_ context.Context, _, nonce string, _ *http.Client) (*Evidence, error) {
	return p.evidence(nonce), nil
}

// decodeReport round-trips a report through JSON, as a provider adapter would read it.
func decodeReport(t testing.TB, r *RawReport) *RawReport {
	t.Helper()
	return must(AsReport("test", must(json.Marshal(r))))
}

// gatewayReport is a gateway report whose quote binds sha256(address ‖ spki).
func (f *fakeEnclave) gatewayReport(nonce, spki string) *RawReport {
	r := f.report(nonce, tweak{})
	var facts fakeFacts
	_ = json.Unmarshal(must(fromHex(r.IntelQuote)), &facts)
	facts.ReportData = SHA256Hex(append(must(fromHex(strip0x(f.address))), must(fromHex(spki))...)) + nonce
	r.IntelQuote = toHex(must(json.Marshal(facts)))
	r.TLSCertFingerprint = spki
	r.NvidiaPayload = nil
	return r
}
