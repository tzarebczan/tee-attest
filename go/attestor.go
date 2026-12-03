package teeattest

// The Attestor: fresh nonce, every check on every enclave, measurement policy, and a
// short-lived cache with single flight (SPEC §7). It never sends a prompt.

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/errgroup"
	"golang.org/x/sync/singleflight"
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
	// BindingSigner: an attested enclave signed for this reply id, over bytes a relay re-serialized.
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

// Attestor verifies providers.
type Attestor struct {
	Verifiers    Verifiers
	Policy       Policy
	measurements MeasurementPolicy
	pins         PinStore
	client       *http.Client
	onReceipt    func(Receipt)
	observeTLS   bool

	mu    sync.Mutex
	cache map[string]cached
	group singleflight.Group
}

// NewAttestor makes an Attestor.
func NewAttestor(opts AttestorOptions) *Attestor {
	a := &Attestor{Verifiers: opts.Verifiers, measurements: opts.Measurements, client: opts.HTTPClient, onReceipt: opts.OnReceipt, cache: map[string]cached{}}
	if a.Verifiers == nil {
		a.Verifiers = DefaultVerifiers(VerifierOptions{})
	}
	if opts.Policy != nil {
		a.Policy = *opts.Policy
	} else {
		a.Policy = DefaultPolicy()
	}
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
	return a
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
// least one model enclave pass; otherwise it returns attestation_rejected or measurements_changed.
func (a *Attestor) Attest(ctx context.Context, provider Provider, model string) (*Attestation, error) {
	nonce := FreshNonce()
	evidence, err := provider.FetchEvidence(ctx, model, nonce, a.client)
	if err != nil {
		return nil, err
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
			gateway, err = VerifyEnclave(gctx, evidence.Gateway, ec, a.Verifiers, a.Policy)
			return err
		})
	}
	for i, raw := range evidence.Models {
		g.Go(func() error {
			var err error
			models[i], err = VerifyEnclave(gctx, raw, EnclaveContext{Role: RoleModel, Nonce: nonce}, a.Verifiers, a.Policy)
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
	verdicts, err := JudgeMeasurements(ctx, a.measurements, a.pins, provider.ID(), model, passing, nil)
	if err != nil {
		return nil, err
	}
	for i, e := range passing {
		e.Checks = append(e.Checks, Check{Name: CheckMeasurements, OK: verdicts[i].OK, Detail: verdicts[i].Detail})
		e.OK = verdicts[i].OK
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
		for _, e := range all {
			for _, c := range e.Checks {
				if !c.OK && !c.Optional {
					failures = append(failures, fmt.Sprintf("%s %s: %s: %s", e.Role, e.SigningAddress, c.Name, c.Detail))
				}
			}
		}
		if len(models) == 0 {
			failures = append(failures, "the provider returned no model enclave evidence")
		}
		changed := len(failures) > 0
		for _, f := range failures {
			changed = changed && strings.Contains(f, ": measurements: ")
		}
		code := CodeAttestationRejected
		if changed {
			code = CodeMeasurementsChanged
		}
		a.Receipt(Receipt{Kind: "attestation", At: at, OK: false, Provider: provider.ID(), Model: model, Nonce: nonce, Failures: failures, Report: report})
		return nil, newRejection(provider.ID(), model, failures, report, code)
	}
	a.Receipt(Receipt{Kind: "attestation", At: at, OK: true, Provider: provider.ID(), Model: model, Nonce: nonce, Failures: []string{}, Report: report})
	return &Attestation{Provider: provider.ID(), Model: model, Nonce: nonce, VerifiedAt: at, Gateway: gateway, Models: models, Trusted: trusted, Report: report}, nil
}

func cacheKey(p Provider, model string) string { return p.ID() + ":" + p.BaseURL() + ":" + model }

// AttestCached is Attest, reusing a passing result younger than ttl. Concurrent callers share
// one in-flight attestation. Rejections are never cached.
func (a *Attestor) AttestCached(ctx context.Context, provider Provider, model string, ttl time.Duration) (*Attestation, error) {
	key := cacheKey(provider, model)
	a.mu.Lock()
	hit, ok := a.cache[key]
	a.mu.Unlock()
	if ok && time.Since(hit.at) < ttl {
		return hit.value, nil
	}
	ch := a.group.DoChan(key, func() (any, error) {
		// The shared attestation must not die with the first caller's context.
		value, err := a.Attest(context.WithoutCancel(ctx), provider, model)
		if err != nil {
			return nil, err
		}
		a.mu.Lock()
		a.cache[key] = cached{at: time.Now(), value: value}
		a.mu.Unlock()
		return value, nil
	})
	select {
	case r := <-ch:
		if r.Err != nil {
			return nil, r.Err
		}
		return r.Val.(*Attestation), nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Invalidate forgets cached results: all of them when provider is nil, else that provider's
// (every model when model is "").
func (a *Attestor) Invalidate(provider Provider, model string) {
	a.mu.Lock()
	defer a.mu.Unlock()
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
