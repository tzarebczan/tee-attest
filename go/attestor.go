package teeattest

// The Attestor: fresh nonce, every check on every enclave, measurement policy, and a
// short-lived cache with single flight (SPEC §7). It never sends a prompt.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/errgroup"
)

// Attestation is a passing attestation.
type Attestation struct {
	Provider   string
	Model      string
	Nonce      string
	VerifiedAt time.Time
	Gateway    *VerifiedEnclave
	Models     []*VerifiedEnclave
	// Trusted are the enclaves that passed. Only these are encrypted to or accepted as signers.
	Trusted []*VerifiedEnclave
	// Report is the human-readable report.
	Report string
}

// Binding says what a reply signature proves.
type Binding string

const (
	// BindingExact: the signed hashes are of the very bytes we sent and received.
	BindingExact Binding = "exact"
	// BindingSigner: an attested enclave key signed the text the signature endpoint returned,
	// which does not commit to our bytes. It says the key is alive, not that this reply is its
	// answer; never execute tool calls on it.
	BindingSigner Binding = "signer"
	// BindingNone: no signature, or not from an attested enclave.
	BindingNone Binding = "none"
)

func (b Binding) rank() int {
	switch b {
	case BindingExact:
		return 2
	case BindingSigner:
		return 1
	}
	return 0
}

// Receipt is emitted for every attestation and every reply check.
type Receipt struct {
	Kind     string    `json:"kind"` // "attestation" or "reply"
	At       time.Time `json:"at"`
	OK       bool      `json:"ok"`
	Provider string    `json:"provider"`
	Model    string    `json:"model"`
	// attestation
	Nonce    string   `json:"nonce,omitempty"`
	Failures []string `json:"failures,omitempty"`
	Report   string   `json:"report,omitempty"`
	// reply
	ResponseID   string  `json:"response_id,omitempty"`
	Binding      Binding `json:"binding,omitempty"`
	Signer       string  `json:"signer,omitempty"`
	RequestHash  string  `json:"request_hash,omitempty"`
	ResponseHash string  `json:"response_hash,omitempty"`
	Detail       string  `json:"detail,omitempty"`
}

// AttestorOptions configures an Attestor.
type AttestorOptions struct {
	// Verifiers default to DefaultVerifiers (Intel DCAP, NVIDIA NRAS, TLS observation).
	Verifiers Verifiers
	// Policy defaults to DefaultPolicy.
	Policy *Policy
	// Measurements: allowlist / pins / decide. Default: in-memory pins.
	Measurements MeasurementPolicy
	// HTTPClient used for evidence. Default: a client with a 60s timeout.
	HTTPClient *http.Client
	// OnReceipt is called for every receipt. Its failures are not verdicts.
	OnReceipt func(Receipt)
	// ObserveGatewayTLS asks the TLS-binding question for gateways (needs a TLSObserver).
	// Default: when the verifiers can observe TLS.
	ObserveGatewayTLS *bool
}

type cached struct {
	at    time.Time
	value *Attestation
}

type flight struct {
	generation uint64
	done       chan struct{}
	value      *Attestation
	err        error
}

// Attestor verifies providers.
type Attestor struct {
	Verifiers    Verifiers
	Policy       Policy
	measurements MeasurementPolicy
	pins         PinStore
	client       *http.Client
	onReceipt    func(Receipt)
	observeTLS   bool

	mu         sync.Mutex
	cache      map[string]cached
	flights    map[string]*flight
	generation uint64
}

// NewAttestor makes an Attestor. A policy naming a trust anchor as optional, or an allow
// rule with no fields, is refused (unsupported_request).
func NewAttestor(opts AttestorOptions) (*Attestor, error) {
	a := &Attestor{Verifiers: opts.Verifiers, measurements: opts.Measurements, client: opts.HTTPClient, onReceipt: opts.OnReceipt,
		cache: map[string]cached{}, flights: map[string]*flight{}}
	if a.Verifiers == nil {
		a.Verifiers = DefaultVerifiers(VerifierOptions{})
	}
	if opts.Policy != nil {
		a.Policy = *opts.Policy
		a.Policy.AllowedTCBStatuses = slices.Clone(a.Policy.AllowedTCBStatuses)
		a.Policy.OptionalChecks = slices.Clone(a.Policy.OptionalChecks)
	} else {
		a.Policy = DefaultPolicy()
	}
	if err := ValidatePolicy(a.Policy); err != nil {
		return nil, err
	}
	if err := ValidateMeasurementPolicy(opts.Measurements); err != nil {
		return nil, err
	}
	a.measurements.Allow = slices.Clone(opts.Measurements.Allow)
	if !opts.Measurements.DisablePins {
		a.pins = opts.Measurements.Pins
		if a.pins == nil {
			a.pins = MemoryPins(nil)
		}
	}
	if a.client == nil {
		a.client = &http.Client{Timeout: 60 * time.Second}
	}
	_, canObserve := a.Verifiers.(TLSObserver)
	a.observeTLS = canObserve
	if opts.ObserveGatewayTLS != nil {
		a.observeTLS = *opts.ObserveGatewayTLS && canObserve
	}
	return a, nil
}

// Receipt emits a receipt to the sink; a sink's panic is not a verdict.
func (a *Attestor) Receipt(r Receipt) {
	if a.onReceipt == nil {
		return
	}
	defer func() { _ = recover() }()
	a.onReceipt(r)
}

// FormatAttestation renders the human report.
func FormatAttestation(provider, model, nonce string, gateway *VerifiedEnclave, models []*VerifiedEnclave, ok bool) string {
	verdict := "REJECTED"
	if ok {
		verdict = "VERIFIED"
	}
	lines := []string{fmt.Sprintf("%s %s: %s  (nonce %s…)", provider, model, verdict, sliceStr(nonce, 0, 16))}
	all := models
	if gateway != nil {
		all = append([]*VerifiedEnclave{gateway}, models...)
	}
	for _, e := range all {
		state := "REJECTED"
		if e.OK {
			state = "ok"
		}
		lines = append(lines, fmt.Sprintf("  %s %s  compose %s  %s", e.Role, e.SigningAddress, sliceStr(e.Measurements.ComposeHash, 0, 16), state))
		for _, c := range e.Checks {
			mark := "FAIL"
			if c.OK {
				mark = "pass"
			} else if c.Optional {
				mark = "skip"
			}
			lines = append(lines, fmt.Sprintf("    %s  %-15s %s", mark, c.Name, c.Detail))
		}
	}
	return strings.Join(lines, "\n")
}

// Attest verifies now, with a fresh nonce. It succeeds only when the gateway (if any) and at
// least one model enclave pass; otherwise it returns attestation_rejected or
// measurements_changed. Every attempt emits exactly one attestation receipt, including
// attempts that end in an evidence, verifier or pin-store error.
func (a *Attestor) Attest(ctx context.Context, provider Provider, model string) (*Attestation, error) {
	nonce := FreshNonce()
	att, err := a.attest(ctx, provider, model, nonce)
	if err != nil {
		var te *Error
		if !errors.As(err, &te) {
			err = wrapError(CodeEvidenceMalformed, false, err, "%s/%s: %v", provider.ID(), model, err)
			errors.As(err, &te)
		}
		if te.Code != CodeAttestationRejected && te.Code != CodeMeasurementsChanged {
			a.Receipt(Receipt{Kind: "attestation", At: time.Now().UTC(), OK: false, Provider: provider.ID(), Model: model, Nonce: nonce,
				Failures: []string{fmt.Sprintf("%s: %s", te.Code, te.Message)}, Report: te.Message})
		}
		return nil, err
	}
	return att, nil
}

func (a *Attestor) attest(ctx context.Context, provider Provider, model, nonce string) (att *Attestation, err error) {
	defer func() {
		// Malformed evidence is evidence_malformed, never a panic.
		if r := recover(); r != nil {
			att, err = nil, newError(CodeEvidenceMalformed, "%s/%s: the evidence could not be read: %v", provider.ID(), model, r)
		}
	}()
	evidence, err := provider.FetchEvidence(ctx, model, nonce, a.client)
	if err != nil {
		return nil, err
	}
	if evidence == nil {
		return nil, newError(CodeEvidenceMalformed, "%s: no evidence", provider.ID())
	}
	var gateway *VerifiedEnclave
	models := make([]*VerifiedEnclave, len(evidence.Models))
	g, gctx := errgroup.WithContext(ctx)
	if evidence.Gateway != nil {
		g.Go(func() error {
			ec := EnclaveContext{Role: RoleGateway, Nonce: nonce}
			if a.observeTLS {
				ec.TLSHost = provider.GatewayTLSHost()
			}
			var err error
			gateway, err = verifyGuarded(gctx, evidence.Gateway, ec, a.Verifiers, a.Policy)
			return err
		})
	}
	for i, raw := range evidence.Models {
		g.Go(func() error {
			var err error
			models[i], err = verifyGuarded(gctx, raw, EnclaveContext{Role: RoleModel, Nonce: nonce}, a.Verifiers, a.Policy)
			return err
		})
	}
	if err := g.Wait(); err != nil {
		return nil, err
	}
	var all []*VerifiedEnclave
	if gateway != nil {
		all = append(all, gateway)
	}
	all = append(all, models...)
	var passing []*VerifiedEnclave
	for _, e := range all {
		if e.OK {
			passing = append(passing, e)
		}
	}
	// Read, judge and (on acceptance) write the pins as one step.
	unlock := LockPins(a.pins)
	defer unlock()
	judgement, err := JudgeMeasurements(ctx, a.measurements, a.pins, provider.ID(), model, passing, nil)
	if err != nil {
		return nil, wrapError(CodeEvidenceMalformed, false, err, "the pin store failed: %v", err)
	}
	for i, e := range passing {
		v := judgement.Verdicts[i]
		e.Checks = append(e.Checks, Check{Name: CheckMeasurements, OK: v.OK, Detail: v.Detail})
		e.OK = v.OK
	}
	var trusted []*VerifiedEnclave
	anyModel := false
	for _, e := range all {
		if e.OK {
			trusted = append(trusted, e)
		}
	}
	for _, e := range models {
		anyModel = anyModel || e.OK
	}
	ok := (gateway == nil || gateway.OK) && anyModel
	report := FormatAttestation(provider.ID(), model, nonce, gateway, models, ok)
	at := time.Now().UTC()
	if !ok {
		var failures []string
		onlyMeasurements := true
		for _, e := range all {
			for _, c := range e.Checks {
				if !c.OK && !c.Optional {
					failures = append(failures, fmt.Sprintf("%s %s: %s: %s", e.Role, e.SigningAddress, c.Name, c.Detail))
					onlyMeasurements = onlyMeasurements && c.Name == CheckMeasurements
				}
			}
		}
		// Decided from the check names, never from text.
		changed := len(models) > 0 && len(failures) > 0 && onlyMeasurements
		if len(models) == 0 {
			failures = append(failures, "the provider returned no model enclave evidence")
		}
		code := CodeAttestationRejected
		if changed {
			code = CodeMeasurementsChanged
		}
		a.Receipt(Receipt{Kind: "attestation", At: at, OK: false, Provider: provider.ID(), Model: model, Nonce: nonce, Failures: failures, Report: report})
		return nil, newRejection(provider.ID(), model, failures, report, code)
	}
	// Pins are written only for an accepted attestation.
	if err := judgement.Commit(ctx); err != nil {
		return nil, wrapError(CodeEvidenceMalformed, false, err, "the pin store failed: %v", err)
	}
	a.Receipt(Receipt{Kind: "attestation", At: at, OK: true, Provider: provider.ID(), Model: model, Nonce: nonce, Failures: []string{}, Report: report})
	return &Attestation{Provider: provider.ID(), Model: model, Nonce: nonce, VerifiedAt: at, Gateway: gateway, Models: models, Trusted: trusted, Report: report}, nil
}

// verifyGuarded runs VerifyEnclave, turning a panic on hostile evidence into a failed enclave.
func verifyGuarded(ctx context.Context, raw *RawReport, ec EnclaveContext, verifiers Verifiers, policy Policy) (out *VerifiedEnclave, err error) {
	defer func() {
		if r := recover(); r != nil {
			out, err = &VerifiedEnclave{Role: ec.Role, SigningAddress: "0x?", TCBStatus: "unverified", AdvisoryIDs: []string{},
				Checks: []Check{{Name: CheckQuote, OK: false, Detail: fmt.Sprintf("evidence_malformed: the report could not be read: %v", r)}}}, nil
		}
	}()
	return VerifyEnclave(ctx, raw, ec, verifiers, policy)
}

// Clone returns a deep copy: changing it does not change what later requests trust.
func (a *Attestation) Clone() *Attestation {
	if a == nil {
		return nil
	}
	c := *a
	byPtr := map[*VerifiedEnclave]*VerifiedEnclave{}
	cp := func(e *VerifiedEnclave) *VerifiedEnclave {
		if e == nil {
			return nil
		}
		if x, ok := byPtr[e]; ok {
			return x
		}
		x := e.clone()
		byPtr[e] = x
		return x
	}
	c.Gateway = cp(a.Gateway)
	c.Models = make([]*VerifiedEnclave, len(a.Models))
	for i, e := range a.Models {
		c.Models[i] = cp(e)
	}
	c.Trusted = make([]*VerifiedEnclave, len(a.Trusted))
	for i, e := range a.Trusted {
		c.Trusted[i] = cp(e)
	}
	return &c
}

func cacheKey(p Provider, model string) string { return p.ID() + ":" + p.BaseURL() + ":" + model }

// AttestCached is Attest, reusing a passing result younger than ttl (0: never reuse a finished
// result). Concurrent callers share one in-flight attestation: lookup and flight registration
// are one step. Rejections are never cached. The flight belongs to the attestor: it finishes
// even if every caller gives up. Every caller gets its own deep copy.
func (a *Attestor) AttestCached(ctx context.Context, provider Provider, model string, ttl time.Duration) (*Attestation, error) {
	key := cacheKey(provider, model)
	a.mu.Lock()
	if hit, ok := a.cache[key]; ok && ttl > 0 && time.Since(hit.at) < ttl {
		a.mu.Unlock()
		return hit.value.Clone(), nil
	}
	f, ok := a.flights[key]
	if !ok || f.generation != a.generation {
		f = &flight{generation: a.generation, done: make(chan struct{})}
		a.flights[key] = f
		go a.fly(context.WithoutCancel(ctx), provider, model, key, f)
	}
	a.mu.Unlock()
	select {
	case <-f.done:
		if f.err != nil {
			return nil, f.err
		}
		return f.value.Clone(), nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (a *Attestor) fly(ctx context.Context, provider Provider, model, key string, f *flight) {
	value, err := a.Attest(ctx, provider, model)
	a.mu.Lock()
	// An Invalidate while this ran means its answer is not to be reused.
	if err == nil && f.generation == a.generation {
		a.cache[key] = cached{at: time.Now(), value: value.Clone()}
	}
	if a.flights[key] == f {
		delete(a.flights, key)
	}
	f.value, f.err = value, err
	a.mu.Unlock()
	close(f.done)
}

// Invalidate forgets cached results: all of them when provider is nil, else that provider's
// (every model when model is ""). An attestation already running still answers its callers
// but is neither reused nor cached.
func (a *Attestor) Invalidate(provider Provider, model string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.generation++
	if provider == nil {
		clear(a.cache)
		return
	}
	if model != "" {
		delete(a.cache, cacheKey(provider, model))
		return
	}
	prefix := provider.ID() + ":" + provider.BaseURL() + ":"
	for k := range a.cache {
		if strings.HasPrefix(k, prefix) {
			delete(a.cache, k)
		}
	}
}
