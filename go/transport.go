package teeattest

// The attested client: an http.RoundTripper for OpenAI-compatible chat completions. Per call it
//
//  1. attests (fresh nonce every call, or a passing result younger than a TTL),
//  2. seals every message (nearai-v3: tools and tool calls too) to the attested model enclave
//     key, or pins TLS to the key the provider's gateway enclave attested,
//  3. opens the reply, refusing anything in it that was not sealed to this request,
//  4. fetches the enclave's signature for the exchange and checks who signed it and what
//     (exact / signer / none), holding the reply until that is known ("await"), checking it
//     after handing it over ("background"), or skipping it ("off").

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// SignatureMode says when reply signatures are checked.
type SignatureMode string

const (
	SignaturesAwait      SignatureMode = "await"      // hold the reply until checked (default)
	SignaturesBackground SignatureMode = "background" // hand it over, check after
	SignaturesOff        SignatureMode = "off"
)

// ClientOptions configures an attested client (SPEC §10).
type ClientOptions struct {
	Attestor *Attestor
	Provider Provider
	// Wire defaults to e2ee when the provider offers it, else tls-pinned-gateway.
	Wire Wire
	// PerCall attests before every request with a fresh nonce. Otherwise a passing attestation
	// younger than TTL (default 10 minutes) is reused.
	PerCall bool
	TTL     time.Duration
	// Signatures defaults to await.
	Signatures SignatureMode
	// Require is the weakest binding accepted. Default exact where the provider preserves
	// bytes (NEAR), else signer (Venice).
	Require Binding
	// OnUnverified (background mode): "stop" latches the client shut on a failed check
	// (default), "warn" only records it.
	OnUnverified string
	// Base carries inference and signature requests. Default http.DefaultTransport.
	Base http.RoundTripper
	// PinnedTransport makes the transport for tls-pinned-gateway. Default PinnedTransport.
	PinnedTransport func(spkiSHA256 string) http.RoundTripper
	// SignatureWaits are the waits between signature polls.
	SignatureWaits []time.Duration
}

// ReplyProof is what one reply's signature check found.
type ReplyProof struct {
	ResponseID   string
	Binding      Binding
	Signer       string
	RequestHash  string
	ResponseHash string
	Detail       string
}

// Stats counts reply bindings.
type Stats struct {
	Exact, Signer, None int
}

// HTTPError is a non-2xx answer to a chat completion (ChatCompletions only; the RoundTripper
// hands such responses over as they are).
type HTTPError struct {
	StatusCode int
	Body       string
}

func (e *HTTPError) Error() string {
	return fmt.Sprintf("HTTP %d: %s", e.StatusCode, sliceStr(e.Body, 0, 300))
}

// Client is an attested http.RoundTripper.
type Client struct {
	opts    ClientOptions
	wire    Wire
	require Binding
	ttl     time.Duration
	base    http.RoundTripper
	waits   []time.Duration

	mu      sync.Mutex
	stats   Stats
	last    *ReplyProof
	current *Attestation
	stopped string
	pinned  map[string]http.RoundTripper
	pending sync.WaitGroup
}

// DefaultSignatureWaits are the waits between signature polls.
var DefaultSignatureWaits = []time.Duration{500 * time.Millisecond, time.Second, 2 * time.Second, 3 * time.Second, 5 * time.Second, 8 * time.Second, 13 * time.Second}

// NewClient makes an attested client.
func NewClient(opts ClientOptions) (*Client, error) {
	if opts.Attestor == nil || opts.Provider == nil {
		return nil, errors.New("teeattest: ClientOptions needs Attestor and Provider")
	}
	p := opts.Provider
	wire := opts.Wire
	if wire == "" {
		wire = WireTLSPinnedGateway
		for _, w := range p.Wires() {
			if w == WireE2EE {
				wire = WireE2EE
			}
		}
	}
	offered := false
	for _, w := range p.Wires() {
		offered = offered || w == wire
	}
	if !offered {
		return nil, newError(CodeUnsupportedRequest, "%s does not offer the %s wire", p.ID(), wire)
	}
	if wire == WireE2EE && p.E2EE() == nil {
		return nil, newError(CodeUnsupportedRequest, "%s has no e2ee adapter", p.ID())
	}
	c := &Client{opts: opts, wire: wire, require: opts.Require, ttl: opts.TTL, base: opts.Base, waits: opts.SignatureWaits, pinned: map[string]http.RoundTripper{}}
	if c.require == "" {
		c.require = BindingSigner
		if p.BytesPreserved() {
			c.require = BindingExact
		}
	}
	if c.ttl == 0 {
		c.ttl = 10 * time.Minute
	}
	if c.base == nil {
		c.base = http.DefaultTransport
	}
	if c.waits == nil {
		c.waits = DefaultSignatureWaits
	}
	if c.opts.Signatures == "" {
		c.opts.Signatures = SignaturesAwait
	}
	if c.opts.OnUnverified == "" {
		c.opts.OnUnverified = "stop"
	}
	if c.opts.PinnedTransport == nil {
		c.opts.PinnedTransport = func(spki string) http.RoundTripper { return PinnedTransport(spki) }
	}
	return c, nil
}

// HTTPClient returns an *http.Client using this RoundTripper (e.g. for an OpenAI SDK).
func (c *Client) HTTPClient() *http.Client { return &http.Client{Transport: c} }

// Stats returns the binding totals so far.
func (c *Client) Stats() Stats { c.mu.Lock(); defer c.mu.Unlock(); return c.stats }

// Last returns the proof for the most recent reply whose check finished.
func (c *Client) Last() *ReplyProof { c.mu.Lock(); defer c.mu.Unlock(); return c.last }

// Attestation returns the attestation the most recent request was sent under.
func (c *Client) Attestation() *Attestation { c.mu.Lock(); defer c.mu.Unlock(); return c.current }

// Settle waits for background checks and returns the totals.
func (c *Client) Settle() Stats { c.pending.Wait(); return c.Stats() }

// Wire returns the wire in use.
func (c *Client) Wire() Wire { return c.wire }

func (c *Client) ensure(ctx context.Context, model string) (*Attestation, error) {
	c.mu.Lock()
	stopped := c.stopped
	c.mu.Unlock()
	if stopped != "" {
		return nil, newError(CodeTransportStopped, "stopped: %s", stopped)
	}
	var a *Attestation
	var err error
	if c.opts.PerCall {
		a, err = c.opts.Attestor.Attest(ctx, c.opts.Provider, model)
	} else {
		a, err = c.opts.Attestor.AttestCached(ctx, c.opts.Provider, model, c.ttl)
	}
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	c.current = a
	c.mu.Unlock()
	return a, nil
}

func (c *Client) record(model string, p ReplyProof) ReplyProof {
	c.mu.Lock()
	c.last = &p
	switch p.Binding {
	case BindingExact:
		c.stats.Exact++
	case BindingSigner:
		c.stats.Signer++
	default:
		c.stats.None++
	}
	c.mu.Unlock()
	c.opts.Attestor.Receipt(Receipt{Kind: "reply", At: time.Now().UTC(), OK: p.Binding.rank() >= c.require.rank(), Provider: c.opts.Provider.ID(), Model: model,
		ResponseID: p.ResponseID, Binding: p.Binding, Signer: p.Signer, RequestHash: p.RequestHash, ResponseHash: p.ResponseHash, Detail: p.Detail})
	return p
}

func (c *Client) judge(ctx context.Context, model string, a *Attestation, id, requestHash, responseHash string) ReplyProof {
	if id == "" {
		return c.record(model, ReplyProof{Binding: BindingNone, RequestHash: requestHash, ResponseHash: responseHash, Detail: "the reply carried no id to check its signature by"})
	}
	return c.record(model, CheckReplySignature(ctx, SignatureCheck{
		Provider: c.opts.Provider, Model: model, Attestation: a, ResponseID: id, RequestHash: requestHash, ResponseHash: responseHash,
		Client: &http.Client{Transport: c.base, Timeout: 30 * time.Second}, Waits: c.waits,
	}))
}

func (c *Client) refuse(p ReplyProof) error {
	// A reply that fails its check means the cached attestation should not be trusted to keep going.
	c.opts.Attestor.Invalidate(c.opts.Provider, "")
	code := CodeSignatureMismatch
	if p.Binding == BindingNone {
		code = CodeSignatureUnavailable
	}
	return newError(code, "The reply was not shown to be the attested enclave's answer to this request (%s, needed %s): %s", p.Binding, c.require, p.Detail)
}

func (c *Client) afterwards(run func() ReplyProof) {
	c.pending.Add(1)
	go func() {
		defer c.pending.Done()
		p := run()
		if p.Binding.rank() < c.require.rank() && c.opts.OnUnverified == "stop" {
			c.mu.Lock()
			c.stopped = p.Detail
			c.mu.Unlock()
		}
	}()
}

func (c *Client) pinnedFor(spki string) http.RoundTripper {
	c.mu.Lock()
	defer c.mu.Unlock()
	t, ok := c.pinned[spki]
	if !ok {
		t = c.opts.PinnedTransport(spki)
		c.pinned[spki] = t
	}
	return t
}

func replaceBody(resp *http.Response, req *http.Request, body []byte, contentType string) *http.Response {
	out := &http.Response{
		Status: resp.Status, StatusCode: resp.StatusCode, Proto: resp.Proto, ProtoMajor: resp.ProtoMajor, ProtoMinor: resp.ProtoMinor,
		Header: resp.Header.Clone(), Body: io.NopCloser(bytes.NewReader(body)), ContentLength: int64(len(body)), Request: req, TLS: resp.TLS,
	}
	out.Header.Del("Content-Encoding")
	out.Header.Set("Content-Length", strconv.Itoa(len(body)))
	if contentType != "" {
		out.Header.Set("Content-Type", contentType)
	}
	return out
}

// RoundTrip implements http.RoundTripper.
func (c *Client) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Body != nil {
		defer req.Body.Close()
	}
	p := c.opts.Provider
	base, err := url.Parse(p.BaseURL())
	if err != nil {
		return nil, err
	}
	u := req.URL
	if u.Scheme != base.Scheme || u.Host != base.Host || !strings.HasPrefix(u.Path, base.Path) {
		return nil, newError(CodeUnsupportedRequest, "%s://%s%s is not under the attested provider's %s", u.Scheme, u.Host, u.Path, p.BaseURL())
	}
	if !strings.HasSuffix(u.Path, "/chat/completions") || req.Method != http.MethodPost {
		return nil, newError(CodeUnsupportedRequest, "only POST chat completions are carried, not %s %s", req.Method, u.Path)
	}
	if req.Body == nil {
		return nil, newError(CodeUnsupportedRequest, "the request body must be JSON text")
	}
	raw, err := io.ReadAll(req.Body)
	if err != nil {
		return nil, err
	}
	decoded, err := decodeJSON(raw)
	payload, isObject := decoded.(map[string]any)
	if err != nil || !isObject {
		return nil, newError(CodeUnsupportedRequest, "the request body must be a JSON object")
	}
	model, ok := payload["model"].(string)
	if !ok || model == "" {
		return nil, newError(CodeUnsupportedRequest, "the request names no model")
	}
	wantedStream := payload["stream"] == true
	ctx := req.Context()
	attestation, err := c.ensure(ctx, model)
	if err != nil {
		return nil, err
	}

	headers := req.Header.Clone()
	if headers == nil {
		headers = http.Header{}
	}
	headers.Del("Content-Length")
	headers.Set("Content-Type", "application/json")
	headers.Set("Accept-Encoding", "identity")
	for k, v := range p.Headers() {
		if headers.Get(k) == "" {
			headers[k] = v
		}
	}
	for k, v := range p.RequestHeaders(c.wire) {
		headers.Set(k, v)
	}

	body := raw
	var session *Session
	var codec Codec
	transport := c.base
	if c.wire == WireE2EE {
		var key string
		for _, e := range attestation.Trusted {
			if e.Role == RoleModel && e.SigningPublicKey != "" {
				key = e.SigningPublicKey
				break
			}
		}
		if key == "" {
			return nil, newError(CodeE2EEFailed, "no attested model enclave key to seal to")
		}
		wire := p.E2EE()
		codec = wire.Codec
		sealed, err := codec.Seal(payload, key)
		if err != nil {
			return nil, err
		}
		session = sealed.Session
		if body, err = marshalJSON(sealed.Body); err != nil {
			return nil, err
		}
		for k, v := range wire.Headers(sealed.ClientPublicKey, key) {
			headers.Set(k, v)
		}
	} else {
		if attestation.Gateway == nil || attestation.Gateway.TLSSPKISHA256 == "" {
			return nil, newError(CodeUnsupportedRequest, "no TLS key observed in the gateway's attestation to pin to")
		}
		transport = c.pinnedFor(attestation.Gateway.TLSSPKISHA256)
	}

	out, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	out.Header = headers
	requestHash := SHA256Hex(body)
	resp, err := transport.RoundTrip(out)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return resp, nil
	}
	mode := c.opts.Signatures

	if session != nil {
		// A sealed reply is read whole: opened, checked, and only then handed over.
		bytesIn, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			return nil, err
		}
		responseHash := SHA256Hex(bytesIn)
		events, id, err := ReadReply(string(bytesIn))
		if err != nil {
			return nil, err
		}
		open := codec.Opener(session)
		var opened strings.Builder
		for _, e := range events {
			if !e.Done {
				if err := open(e.Value); err != nil {
					return nil, err
				}
			}
			line, err := Canonical(e)
			if err != nil {
				return nil, err
			}
			opened.WriteString(line)
		}
		deliver := func() (*http.Response, error) {
			if wantedStream {
				return replaceBody(resp, req, []byte(opened.String()), "text/event-stream"), nil
			}
			agg, err := marshalJSON(AggregateSSE(events))
			if err != nil {
				return nil, err
			}
			return replaceBody(resp, req, agg, "application/json"), nil
		}
		switch mode {
		case SignaturesOff:
			return deliver()
		case SignaturesBackground:
			bg := context.WithoutCancel(ctx)
			c.afterwards(func() ReplyProof { return c.judge(bg, model, attestation, id, requestHash, responseHash) })
			return deliver()
		}
		proof := c.judge(ctx, model, attestation, id, requestHash, responseHash)
		if proof.Binding.rank() < c.require.rank() {
			return nil, c.refuse(proof)
		}
		return deliver()
	}

	if mode == SignaturesOff {
		return resp, nil
	}
	isJSON := strings.Contains(resp.Header.Get("Content-Type"), "json")
	idOf := func(b []byte) string {
		if isJSON {
			v, err := decodeJSON(b)
			if err != nil {
				return ""
			}
			return TopID(v)
		}
		_, id, err := ReadReply(string(b))
		if err != nil {
			return ""
		}
		return id
	}
	if mode == SignaturesAwait {
		bytesIn, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			return nil, err
		}
		proof := c.judge(ctx, model, attestation, idOf(bytesIn), requestHash, SHA256Hex(bytesIn))
		if proof.Binding.rank() < c.require.rank() {
			return nil, c.refuse(proof)
		}
		return replaceBody(resp, req, bytesIn, ""), nil
	}
	// Background: the caller reads as bytes arrive; the check runs on the same bytes at the end.
	bg := context.WithoutCancel(ctx)
	done := make(chan []byte, 1)
	broke := make(chan error, 1)
	resp.Body = &teeBody{inner: resp.Body, done: done, broke: broke}
	c.afterwards(func() ReplyProof {
		select {
		case b := <-done:
			return c.judge(bg, model, attestation, idOf(b), requestHash, SHA256Hex(b))
		case err := <-broke:
			return c.record(model, ReplyProof{Binding: BindingNone, RequestHash: requestHash, Detail: "the reply stream broke: " + err.Error()})
		}
	})
	return resp, nil
}

// teeBody hands the caller the reply while keeping a copy for the background check. If the
// caller closes early, the rest is drained so the check still sees the whole reply.
type teeBody struct {
	inner    io.ReadCloser
	buf      bytes.Buffer
	done     chan []byte
	broke    chan error
	finished bool
}

func (t *teeBody) finish(err error) {
	if t.finished {
		return
	}
	t.finished = true
	if err != nil {
		t.broke <- err
		return
	}
	t.done <- t.buf.Bytes()
}

func (t *teeBody) Read(p []byte) (int, error) {
	n, err := t.inner.Read(p)
	t.buf.Write(p[:n])
	if err == io.EOF {
		t.finish(nil)
	} else if err != nil {
		t.finish(err)
	}
	return n, err
}

func (t *teeBody) Close() error {
	if !t.finished {
		_, err := t.buf.ReadFrom(io.LimitReader(t.inner, 64<<20))
		t.finish(err)
	}
	return t.inner.Close()
}

// ChatCompletions posts body (any JSON-marshalable value, or []byte) to the provider's
// /chat/completions and returns the chat.completion object. A non-2xx answer is an *HTTPError.
// The reply is always non-streaming here; use HTTPClient for streams.
func (c *Client) ChatCompletions(ctx context.Context, body any) (map[string]any, error) {
	var payload map[string]any
	switch b := body.(type) {
	case []byte:
		v, err := decodeJSON(b)
		if m, ok := v.(map[string]any); err == nil && ok {
			payload = m
		} else {
			return nil, newError(CodeUnsupportedRequest, "the request body must be a JSON object")
		}
	default:
		data, err := marshalJSON(body)
		if err != nil {
			return nil, err
		}
		v, _ := decodeJSON(data)
		m, ok := v.(map[string]any)
		if !ok {
			return nil, newError(CodeUnsupportedRequest, "the request body must be a JSON object")
		}
		payload = m
	}
	delete(payload, "stream")
	data, err := marshalJSON(payload)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.opts.Provider.BaseURL()+"/chat/completions", bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	text, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, &HTTPError{StatusCode: resp.StatusCode, Body: string(text)}
	}
	v, err := decodeJSON(text)
	if err != nil {
		return nil, fmt.Errorf("the reply is not JSON: %w", err)
	}
	m, _ := v.(map[string]any)
	return m, nil
}

// SignatureCheck is the input to CheckReplySignature.
type SignatureCheck struct {
	Provider     Provider
	Model        string
	Attestation  *Attestation
	ResponseID   string
	RequestHash  string
	ResponseHash string
	Client       *http.Client
	Waits        []time.Duration
}

// CheckReplySignature fetches the enclave signature for one exchange and judges it (SPEC §9).
// It polls on 404/429/5xx and network errors; other statuses end it. It never fails; a
// missing signature is binding none.
func CheckReplySignature(ctx context.Context, in SignatureCheck) ReplyProof {
	proof := func(b Binding, detail, signer string) ReplyProof {
		return ReplyProof{ResponseID: in.ResponseID, Binding: b, Signer: signer, RequestHash: in.RequestHash, ResponseHash: in.ResponseHash, Detail: detail}
	}
	client := in.Client
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	waits := in.Waits
	if waits == nil {
		waits = DefaultSignatureWaits
	}
	sleep := func(d time.Duration) bool {
		select {
		case <-ctx.Done():
			return false
		case <-time.After(d):
			return true
		}
	}
	last := "no signature"
	for attempt := 0; ; attempt++ {
		text, sig, final := fetchSignature(ctx, in, client, &last, sleep)
		if text != "" && sig != "" {
			return judgeSigned(in, text, sig, proof)
		}
		if final || attempt >= len(waits) || !sleep(waits[attempt]) {
			break
		}
	}
	return proof(BindingNone, "no signature could be had: "+last, "")
}

// fetchSignature makes one attempt. final is true when polling should stop.
func fetchSignature(ctx context.Context, in SignatureCheck, client *http.Client, last *string, sleep func(time.Duration) bool) (text, sig string, final bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, in.Provider.SignatureURL(in.Model, in.ResponseID), nil)
	if err != nil {
		*last = err.Error()
		return "", "", true
	}
	for k, v := range in.Provider.Headers() {
		req.Header[k] = v
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		*last = err.Error()
		return "", "", ctx.Err() != nil
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 200 && resp.StatusCode <= 299 {
		v, _ := decodeJSON(data)
		m, _ := v.(map[string]any)
		text, _ = m["text"].(string)
		sig, _ = m["signature"].(string)
		errCode, _ := m["error_code"].(string)
		if text != "" && sig != "" && errCode == "" {
			return text, sig, true
		}
		if errCode != "" {
			*last = "provider reported " + errCode
		} else {
			*last = "empty signature"
		}
		return "", "", false
	}
	*last = fmt.Sprintf("HTTP %d", resp.StatusCode)
	if resp.StatusCode != 404 && resp.StatusCode != 429 && resp.StatusCode < 500 {
		return "", "", true
	}
	if resp.StatusCode == 429 {
		if secs, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && secs > 0 {
			sleep(time.Duration(min(secs, 30)) * time.Second)
		}
	}
	return "", "", false
}

func judgeSigned(in SignatureCheck, text, sig string, proof func(Binding, string, string) ReplyProof) ReplyProof {
	signer, err := RecoverEIP191Signer(text, sig)
	if err != nil {
		return proof(BindingNone, "the signature is malformed", "")
	}
	signer = strings.ToLower(signer)
	var enclave *VerifiedEnclave
	for _, e := range in.Attestation.Trusted {
		if strings.ToLower(e.SigningAddress) == signer {
			enclave = e
			break
		}
	}
	if enclave == nil {
		return proof(BindingNone, fmt.Sprintf("signer %s is not an attested enclave", signer), signer)
	}
	expected := in.Provider.SignedText(in.Model, enclave.Role, in.RequestHash, in.ResponseHash)
	covers := false
	if expected.Exact != "" {
		covers = text == expected.Exact
	} else if expected.Suffix != "" {
		covers = strings.HasSuffix(text, expected.Suffix)
	}
	if covers {
		return proof(BindingExact, fmt.Sprintf("the %s enclave signed the hashes of the bytes exchanged", enclave.Role), signer)
	}
	tail := text
	if len(tail) > 40 {
		tail = tail[len(tail)-40:]
	}
	return proof(BindingSigner, fmt.Sprintf("the %s enclave signed for this reply, over other bytes (signed …%s)", enclave.Role, tail), signer)
}
