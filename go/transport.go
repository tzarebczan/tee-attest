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
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// SignatureMode says when reply signatures are checked.
type SignatureMode string

const (
	SignaturesAwait      SignatureMode = "await"      // hold the reply until checked (default)
	SignaturesBackground SignatureMode = "background" // hand it over, check after
	SignaturesOff        SignatureMode = "off"
)

// ClientOptions configures an attested client (SPEC §10). Every option is validated by
// NewClient; a value outside the documented set is unsupported_request.
type ClientOptions struct {
	Attestor *Attestor
	Provider Provider
	// Wire defaults to e2ee when the provider offers it, else tls-pinned-gateway.
	Wire Wire
	// PerCall attests before every request with a fresh nonce. Otherwise a passing attestation
	// younger than TTL is reused.
	PerCall bool
	// TTL: nil (omitted) means 10 minutes; a pointer to 0 means a finished attestation is
	// never reused (concurrent requests may still share one in flight). See Duration.
	TTL *time.Duration
	// Signatures: await (default), background or off.
	Signatures SignatureMode
	// Require is the weakest binding accepted: exact (the default, for every provider) or
	// signer. signer only says an attested key signed something; never act on tool calls with it.
	Require Binding
	// OnUnverified (background mode): "stop" latches the client shut on a failed check
	// (default), "warn" only records it.
	OnUnverified string
	// ReadDeadline (background mode): a reply not read to its end within this long, from
	// dispatch, ends its check with binding none ("incomplete"). Default 120 s.
	ReadDeadline time.Duration
	// Base carries e2ee inference and signature requests. Default http.DefaultTransport.
	// It is used as a RoundTripper: redirects are never followed.
	Base http.RoundTripper
	// PinnedTransport makes the transport for tls-pinned-gateway. Default PinnedTransport.
	PinnedTransport func(spkiSHA256 string) http.RoundTripper
	// SignatureWaits are the waits between signature polls.
	SignatureWaits []time.Duration
}

// Duration returns a pointer to d, for ClientOptions.TTL.
func Duration(d time.Duration) *time.Duration { return &d }

// DefaultTTL is how long a passing attestation is reused when TTL is omitted.
const DefaultTTL = 10 * time.Minute

// DefaultReadDeadline bounds a background check's wait for the end of a reply.
const DefaultReadDeadline = 120 * time.Second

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
	opts     ClientOptions
	wire     Wire
	require  Binding
	ttl      time.Duration
	base     http.RoundTripper
	waits    []time.Duration
	deadline time.Duration
	basePath string
	baseURL  *url.URL

	mu      sync.Mutex
	stats   Stats
	last    *ReplyProof
	current *Attestation
	stopped string
	pinned  map[string]http.RoundTripper
	pending int
	settled *sync.Cond
}

// DefaultSignatureWaits are the waits between signature polls.
var DefaultSignatureWaits = []time.Duration{500 * time.Millisecond, time.Second, 2 * time.Second, 3 * time.Second, 5 * time.Second, 8 * time.Second, 13 * time.Second}

func unsupported(format string, args ...any) error {
	return newError(CodeUnsupportedRequest, format, args...)
}

// NewClient makes an attested client, validating every option.
func NewClient(opts ClientOptions) (*Client, error) {
	if opts.Attestor == nil || opts.Provider == nil {
		return nil, unsupported("ClientOptions needs Attestor and Provider")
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
	if wire != WireE2EE && wire != WireTLSPinnedGateway {
		return nil, unsupported("wire %q is not e2ee or tls-pinned-gateway", wire)
	}
	if !slices.Contains(p.Wires(), wire) {
		return nil, unsupported("%s does not offer the %s wire", p.ID(), wire)
	}
	if wire == WireE2EE && p.E2EE() == nil {
		return nil, unsupported("%s has no e2ee adapter", p.ID())
	}
	base, err := url.Parse(p.BaseURL())
	if err != nil || base.Host == "" || (base.Scheme != "https" && base.Scheme != "http") {
		return nil, unsupported("the provider base URL %q is not an http(s) URL", p.BaseURL())
	}
	if wire == WireTLSPinnedGateway && base.Scheme != "https" {
		return nil, unsupported("tls-pinned-gateway needs an https provider base URL, not %s", base.Scheme)
	}
	c := &Client{opts: opts, wire: wire, require: opts.Require, ttl: DefaultTTL, base: opts.Base, waits: opts.SignatureWaits,
		deadline: opts.ReadDeadline, basePath: strings.TrimRight(base.Path, "/"), baseURL: base, pinned: map[string]http.RoundTripper{}}
	c.settled = sync.NewCond(&c.mu)
	switch c.require {
	case "":
		c.require = BindingExact
	case BindingExact, BindingSigner:
	default:
		return nil, unsupported("require %q is not exact or signer", opts.Require)
	}
	switch c.opts.Signatures {
	case "":
		c.opts.Signatures = SignaturesAwait
	case SignaturesAwait, SignaturesBackground, SignaturesOff:
	default:
		return nil, unsupported("signatures %q is not await, background or off", opts.Signatures)
	}
	switch c.opts.OnUnverified {
	case "":
		c.opts.OnUnverified = "stop"
	case "stop", "warn":
	default:
		return nil, unsupported("on_unverified %q is not stop or warn", opts.OnUnverified)
	}
	if opts.TTL != nil {
		if *opts.TTL < 0 {
			return nil, unsupported("TTL %v is negative", *opts.TTL)
		}
		c.ttl = *opts.TTL
	}
	if opts.PerCall && opts.TTL != nil {
		return nil, unsupported("PerCall and TTL are exclusive")
	}
	if c.deadline < 0 {
		return nil, unsupported("ReadDeadline %v is negative", c.deadline)
	}
	if c.deadline == 0 {
		c.deadline = DefaultReadDeadline
	}
	if c.base == nil {
		c.base = http.DefaultTransport
	}
	if c.waits == nil {
		c.waits = DefaultSignatureWaits
	}
	if c.opts.PinnedTransport == nil {
		c.opts.PinnedTransport = PinnedTransport
	}
	return c, nil
}

// errRedirect is what HTTPClient's CheckRedirect returns: inference never follows redirects.
var errRedirect = &Error{Code: CodeNetworkError, Message: "the provider answered with a redirect; inference requests never follow redirects"}

// HTTPClient returns an *http.Client using this RoundTripper (e.g. for an OpenAI SDK). It
// refuses to follow redirects (the call fails with network_error).
func (c *Client) HTTPClient() *http.Client {
	return &http.Client{Transport: c, CheckRedirect: func(*http.Request, []*http.Request) error { return errRedirect }}
}

// Stats returns the binding totals so far.
func (c *Client) Stats() Stats { c.mu.Lock(); defer c.mu.Unlock(); return c.stats }

// Last returns the proof for the most recent reply whose check finished. It is diagnostic
// state shared by every call on this client: with concurrent calls it may belong to another.
func (c *Client) Last() *ReplyProof {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.last == nil {
		return nil
	}
	p := *c.last
	return &p
}

// Attestation returns a copy of the attestation the most recent request was sent under.
func (c *Client) Attestation() *Attestation {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.current.Clone()
}

// Settle waits for every background check, including ones registered while it waits, and
// returns the totals. A check whose reply is never read ends at the read deadline.
func (c *Client) Settle() Stats {
	c.mu.Lock()
	defer c.mu.Unlock()
	for c.pending > 0 {
		c.settled.Wait()
	}
	return c.stats
}

// Wire returns the wire in use.
func (c *Client) Wire() Wire { return c.wire }

// track registers a background check; the returned function ends it (once).
func (c *Client) track() func() {
	c.mu.Lock()
	c.pending++
	c.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			c.mu.Lock()
			c.pending--
			if c.pending == 0 {
				c.settled.Broadcast()
			}
			c.mu.Unlock()
		})
	}
}

func (c *Client) latched() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stopped != "" {
		return newError(CodeTransportStopped, "stopped: %s", c.stopped)
	}
	return nil
}

func (c *Client) ensure(ctx context.Context, model string) (*Attestation, error) {
	if err := c.latched(); err != nil {
		return nil, err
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
	c.current = a.Clone()
	c.mu.Unlock()
	return a, nil
}

func (c *Client) record(model string, p ReplyProof) ReplyProof {
	c.mu.Lock()
	last := p
	c.last = &last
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

func (c *Client) judge(ctx context.Context, model string, a *Attestation, id ReplyID, requestHash, responseHash string) ReplyProof {
	if id.Problem != "" || id.ID == "" {
		detail := id.Problem
		if detail == "" {
			detail = "the reply carried no id to check its signature by"
		}
		return c.record(model, ReplyProof{Binding: BindingNone, RequestHash: requestHash, ResponseHash: responseHash, Detail: detail})
	}
	return c.record(model, CheckReplySignature(ctx, SignatureCheck{
		Provider: c.opts.Provider, Model: model, Attestation: a, ResponseID: id.ID, RequestHash: requestHash, ResponseHash: responseHash,
		Client: &http.Client{Transport: c.base, Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		Waits:  c.waits,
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

// settleBackground records a background check's proof and latches the client on a failure.
func (c *Client) settleBackground(p ReplyProof) {
	if p.Binding.rank() < c.require.rank() && c.opts.OnUnverified == "stop" {
		c.mu.Lock()
		if c.stopped == "" {
			c.stopped = p.Detail
		}
		c.mu.Unlock()
		c.opts.Attestor.Invalidate(c.opts.Provider, "")
	}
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
	out.Header.Set("Content-Length", strconv.Itoa(len(body)))
	if contentType != "" {
		out.Header.Del("Content-Encoding")
		out.Header.Set("Content-Type", contentType)
	}
	return out
}

func compressed(resp *http.Response) bool {
	ce := strings.TrimSpace(resp.Header.Get("Content-Encoding"))
	return ce != "" && !strings.EqualFold(ce, "identity")
}

const compressedDetail = "compressed reply: the signed hashes cannot be checked against decoded bytes"

// maxReply bounds how much of a reply is held for checking.
const maxReply = 64 << 20

func readAll(body io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(body, maxReply+1))
	if err != nil {
		return nil, networkError(err)
	}
	if len(b) > maxReply {
		return nil, newError(CodeReplyUnsealed, "the reply is larger than %d bytes", maxReply)
	}
	return b, nil
}

// checkTarget allows only POST {base path}/chat/completions on the provider's origin.
func (c *Client) checkTarget(req *http.Request) error {
	u := req.URL
	if u == nil {
		return unsupported("the request has no URL")
	}
	if u.Scheme != c.baseURL.Scheme || u.Host != c.baseURL.Host || u.User != nil {
		return unsupported("%s://%s is not the attested provider's origin %s://%s", u.Scheme, u.Host, c.baseURL.Scheme, c.baseURL.Host)
	}
	if req.Method != http.MethodPost || u.Path != c.basePath+"/chat/completions" {
		return unsupported("only POST %s/chat/completions is carried, not %s %s", c.basePath, req.Method, u.Path)
	}
	if c.wire == WireTLSPinnedGateway && u.Scheme != "https" {
		return unsupported("tls-pinned-gateway only sends over https")
	}
	return nil
}

// RoundTrip implements http.RoundTripper.
func (c *Client) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Body != nil {
		defer req.Body.Close()
	}
	p := c.opts.Provider
	if err := c.checkTarget(req); err != nil {
		return nil, err
	}
	if req.Body == nil {
		return nil, unsupported("the request body must be JSON text")
	}
	raw, err := io.ReadAll(req.Body)
	if err != nil {
		return nil, unsupported("the request body could not be read: %v", err)
	}
	decoded, err := decodeJSON(raw)
	payload, isObject := decoded.(map[string]any)
	if err != nil || !isObject {
		return nil, unsupported("the request body must be a JSON object")
	}
	model, ok := payload["model"].(string)
	if !ok || model == "" {
		return nil, unsupported("the request names no model")
	}
	wantedStream := payload["stream"] == true
	if c.wire == WireE2EE {
		// Refuse a request shape the codec cannot carry before attesting or sending anything.
		if checker, ok := p.E2EE().Codec.(RequestChecker); ok {
			if err := checker.CheckRequest(payload); err != nil {
				return nil, err
			}
		}
	}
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
			return nil, newError(CodeE2EEFailed, "the sealed request could not be written: %v", err)
		}
		for k, v := range wire.Headers(sealed.ClientPublicKey, key) {
			headers.Set(k, v)
		}
	} else {
		if attestation.Gateway == nil || attestation.Gateway.TLSSPKISHA256 == "" {
			return nil, unsupported("no TLS key observed in the gateway's attestation to pin to")
		}
		transport = c.pinnedFor(attestation.Gateway.TLSSPKISHA256)
	}

	out, err := http.NewRequestWithContext(ctx, http.MethodPost, req.URL.String(), bytes.NewReader(body))
	if err != nil {
		return nil, unsupported("the request could not be built: %v", err)
	}
	out.Header = headers
	requestHash := SHA256Hex(body)
	mode := c.opts.Signatures

	// The latch is checked again immediately before dispatch: a background failure while this
	// request waited on attestation stops it here.
	if err := c.latched(); err != nil {
		return nil, err
	}
	done := func() {}
	if mode == SignaturesBackground {
		done = c.track()
	}
	started := time.Now()
	resp, err := transport.RoundTrip(out)
	if err != nil {
		done()
		return nil, networkError(err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		done()
		return resp, nil
	}

	if session != nil {
		defer done()
		return c.e2eeReply(ctx, req, resp, model, attestation, codec, session, requestHash, wantedStream, mode)
	}

	if mode == SignaturesOff {
		return resp, nil
	}
	isJSON := strings.Contains(resp.Header.Get("Content-Type"), "json")
	idOf := func(b []byte) ReplyID {
		if isJSON {
			v, err := decodeJSON(b)
			if err != nil {
				return ReplyID{Problem: "the reply is not JSON"}
			}
			return JSONReplyID(v)
		}
		_, id, err := ReadReply(string(b))
		if err != nil {
			return ReplyID{Problem: err.Error()}
		}
		return id
	}
	proofOf := func(ctx context.Context, b []byte) ReplyProof {
		if compressed(resp) {
			return c.record(model, ReplyProof{Binding: BindingNone, RequestHash: requestHash, ResponseHash: SHA256Hex(b), Detail: compressedDetail})
		}
		return c.judge(ctx, model, attestation, idOf(b), requestHash, SHA256Hex(b))
	}
	if mode == SignaturesAwait {
		bytesIn, err := readAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			return nil, err
		}
		proof := proofOf(ctx, bytesIn)
		if proof.Binding.rank() < c.require.rank() {
			return nil, c.refuse(proof)
		}
		return replaceBody(resp, req, bytesIn, ""), nil
	}
	// Background: the caller reads as bytes arrive; the check reads the same bytes on its own
	// branch, so it sees the whole reply even if the caller stops early, and gives up at the
	// read deadline (binding none, "incomplete").
	bg := context.WithoutCancel(ctx)
	pr, pw := io.Pipe()
	result := make(chan teeResult, 1)
	go forward(resp.Body, pw, result)
	resp.Body = pr
	go func() {
		defer done()
		timer := time.NewTimer(max(c.deadline-time.Since(started), 0))
		defer timer.Stop()
		var proof ReplyProof
		select {
		case r := <-result:
			if r.err != nil {
				proof = c.record(model, ReplyProof{Binding: BindingNone, RequestHash: requestHash, Detail: "incomplete: the reply could not be read to its end: " + r.err.Error()})
			} else {
				proof = proofOf(bg, r.body)
			}
		case <-timer.C:
			proof = c.record(model, ReplyProof{Binding: BindingNone, RequestHash: requestHash, Detail: fmt.Sprintf("incomplete: the reply was not read to its end within %v", c.deadline)})
		}
		c.settleBackground(proof)
	}()
	return resp, nil
}

// e2eeReply reads a sealed reply whole, opens it, checks it, and only then hands it over.
func (c *Client) e2eeReply(ctx context.Context, req *http.Request, resp *http.Response, model string, attestation *Attestation, codec Codec,
	session *Session, requestHash string, wantedStream bool, mode SignatureMode) (*http.Response, error) {
	bytesIn, err := readAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		return nil, err
	}
	responseHash := SHA256Hex(bytesIn)
	if compressed(resp) {
		if mode != SignaturesOff {
			c.settleBackgroundIf(mode, c.record(model, ReplyProof{Binding: BindingNone, RequestHash: requestHash, ResponseHash: responseHash, Detail: compressedDetail}))
		}
		return nil, newError(CodeReplyUnsealed, "The reply was refused: it came compressed (%s), so it cannot be opened or bound.", resp.Header.Get("Content-Encoding"))
	}
	if !utf8.Valid(bytesIn) {
		return nil, malformedReply("it is not valid UTF-8.")
	}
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
			return nil, malformedReply("an event could not be written out again.")
		}
		opened.WriteString(line)
	}
	var deliverBody []byte
	contentType := "text/event-stream"
	if wantedStream {
		deliverBody = []byte(opened.String())
	} else {
		agg, err := AggregateSSE(events)
		if err != nil {
			return nil, err
		}
		if deliverBody, err = marshalJSON(agg); err != nil {
			return nil, malformedReply("the folded reply could not be written.")
		}
		contentType = "application/json"
	}
	deliver := func() (*http.Response, error) { return replaceBody(resp, req, deliverBody, contentType), nil }
	switch mode {
	case SignaturesOff:
		return deliver()
	case SignaturesBackground:
		bg := context.WithoutCancel(ctx)
		finish := c.track()
		go func() {
			defer finish()
			c.settleBackground(c.judge(bg, model, attestation, id, requestHash, responseHash))
		}()
		return deliver()
	}
	proof := c.judge(ctx, model, attestation, id, requestHash, responseHash)
	if proof.Binding.rank() < c.require.rank() {
		return nil, c.refuse(proof)
	}
	return deliver()
}

func (c *Client) settleBackgroundIf(mode SignatureMode, p ReplyProof) {
	if mode == SignaturesBackground {
		c.settleBackground(p)
	}
}

type teeResult struct {
	body []byte
	err  error
}

// forward copies the reply to the caller's pipe while keeping every byte for the check. If
// the caller stops reading (closes its end), the rest is still read for the check.
func forward(src io.ReadCloser, dst *io.PipeWriter, result chan<- teeResult) {
	defer src.Close()
	var buf bytes.Buffer
	toCaller := true
	chunk := make([]byte, 32<<10)
	for {
		n, err := src.Read(chunk)
		if n > 0 {
			if buf.Len() <= maxReply {
				buf.Write(chunk[:n])
			}
			if toCaller {
				if _, werr := dst.Write(chunk[:n]); werr != nil {
					toCaller = false
				}
			}
		}
		if err == io.EOF {
			dst.Close()
			if buf.Len() > maxReply {
				result <- teeResult{err: fmt.Errorf("the reply is larger than %d bytes", maxReply)}
				return
			}
			result <- teeResult{body: buf.Bytes()}
			return
		}
		if err != nil {
			dst.CloseWithError(networkError(err))
			result <- teeResult{err: err}
			return
		}
	}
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
			return nil, unsupported("the request body must be a JSON object")
		}
	default:
		data, err := marshalJSON(body)
		if err != nil {
			return nil, unsupported("the request body is not JSON-marshalable: %v", err)
		}
		v, _ := decodeJSON(data)
		m, ok := v.(map[string]any)
		if !ok {
			return nil, unsupported("the request body must be a JSON object")
		}
		payload = m
	}
	delete(payload, "stream")
	data, err := marshalJSON(payload)
	if err != nil {
		return nil, unsupported("the request body could not be written: %v", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL.Scheme+"://"+c.baseURL.Host+c.basePath+"/chat/completions", bytes.NewReader(data))
	if err != nil {
		return nil, unsupported("the request could not be built: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	text, err := readAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, &HTTPError{StatusCode: resp.StatusCode, Body: string(text)}
	}
	v, err := decodeJSON(text)
	if err != nil {
		return nil, malformedReply("it is not JSON.")
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, malformedReply("it is not a JSON object.")
	}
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
	return proof(BindingSigner, fmt.Sprintf("an attested %s enclave key signed other text (…%s): its key is alive, but this does not show it answered this request", enclave.Role, tail), signer)
}
