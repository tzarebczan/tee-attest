package teeattest

// Which measured software is acceptable (SPEC §6). Combinable, applied in order:
//
//	allow   published values you reviewed
//	pins    trust on first use: what the first passing check saw, then firm
//	decide  your own callback, with the final say
//
// A deployment that matches none is rejected with measurements_changed until a person accepts it.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Pin is one accepted build of an enclave.
type Pin struct {
	MrTD        string `json:"mr_td"`
	ComposeHash string `json:"compose_hash"`
	OSImageHash string `json:"os_image_hash"`
	PinnedAt    string `json:"pinned_at"`
}

// PinStore keeps pins by key "{provider}:{role}:{model}".
type PinStore interface {
	// Get returns the pins for key; ok is false when the key was never pinned.
	Get(ctx context.Context, key string) (pins []Pin, ok bool, err error)
	Set(ctx context.Context, key string, pins []Pin) error
}

// PinKey is "{provider}:{role}:{model}".
func PinKey(provider string, role Role, model string) string {
	return fmt.Sprintf("%s:%s:%s", provider, role, model)
}

type memoryPins struct {
	mu   sync.Mutex
	pins map[string][]Pin
}

// MemoryPins keeps pins for one process's lifetime.
func MemoryPins(initial map[string][]Pin) PinStore {
	m := &memoryPins{pins: map[string][]Pin{}}
	for k, v := range initial {
		m.pins[k] = append([]Pin{}, v...)
	}
	return m
}

func (m *memoryPins) Get(_ context.Context, key string) ([]Pin, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.pins[key]
	return append([]Pin{}, p...), ok, nil
}

func (m *memoryPins) Set(_ context.Context, key string, pins []Pin) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pins[key] = append([]Pin{}, pins...)
	return nil
}

type filePins struct {
	mu   sync.Mutex
	path string
}

// FilePins keeps pins in a JSON file ({key: [pin...]}). A corrupt file is an error, never
// "no pins". Writes are atomic (write then rename).
func FilePins(path string) PinStore { return &filePins{path: path} }

func (f *filePins) load() (map[string][]Pin, error) {
	data, err := os.ReadFile(f.path)
	if errors.Is(err, os.ErrNotExist) {
		return map[string][]Pin{}, nil
	}
	if err != nil {
		return nil, err
	}
	var all map[string][]Pin
	if err := json.Unmarshal(data, &all); err != nil || all == nil {
		if err == nil {
			err = errors.New("not an object")
		}
		return nil, fmt.Errorf("pin file %s is malformed (%v); fix or remove it deliberately", f.path, err)
	}
	return all, nil
}

func (f *filePins) Get(_ context.Context, key string) ([]Pin, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	all, err := f.load()
	if err != nil {
		return nil, false, err
	}
	p, ok := all[key]
	return p, ok, nil
}

func (f *filePins) Set(_ context.Context, key string, pins []Pin) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	all, err := f.load()
	if err != nil {
		return err
	}
	all[key] = append([]Pin{}, pins...)
	data, err := json.MarshalIndent(all, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(f.path), 0o755); err != nil {
		return err
	}
	tmp := f.path + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, f.path)
}

// AllowRule matches measurements; an empty field matches anything.
type AllowRule struct {
	MrTD        string `json:"mr_td,omitempty"`
	ComposeHash string `json:"compose_hash,omitempty"`
	OSImageHash string `json:"os_image_hash,omitempty"`
}

// DecideInput is what the decide callback sees.
type DecideInput struct {
	Provider     string
	Model        string
	Role         Role
	Measurements Measurements
	FirstUse     bool
}

// MeasurementPolicy says which measured software is acceptable.
type MeasurementPolicy struct {
	// Allow, when non-nil, accepts only measurements matching one rule.
	Allow []AllowRule
	// Pins is the trust-on-first-use store. Default: in-memory pins (one process's lifetime).
	Pins PinStore
	// DisablePins turns trust on first use off.
	DisablePins bool
	// AcceptNew pins new measurements instead of rejecting them. Set once, after review.
	AcceptNew bool
	// Decide has the final say: return false (or an error) to reject.
	Decide func(ctx context.Context, in DecideInput) (bool, error)
}

// MeasurementVerdict is the outcome of the measurements check for one enclave.
type MeasurementVerdict struct {
	OK     bool
	Detail string
}

func samePin(p Pin, m Measurements) bool {
	return p.MrTD == m.MrTD && p.ComposeHash == m.ComposeHash && p.OSImageHash == m.OSImageHash
}

func (r AllowRule) matches(m Measurements) bool {
	return (r.MrTD == "" || r.MrTD == m.MrTD) && (r.ComposeHash == "" || r.ComposeHash == m.ComposeHash) &&
		(r.OSImageHash == "" || r.OSImageHash == m.OSImageHash)
}

// JudgeMeasurements judges every passing enclave of one attestation. Enclaves of one model
// need not run the same build, so the first check pins every build it sees. Pins are written
// only when every judged enclave is acceptable.
func JudgeMeasurements(ctx context.Context, policy MeasurementPolicy, store PinStore, provider, model string, enclaves []*VerifiedEnclave, now func() time.Time) ([]MeasurementVerdict, error) {
	if now == nil {
		now = time.Now
	}
	loaded := map[string][]Pin{}
	firstUse := map[string]bool{}
	changed := map[string]bool{}
	verdicts := make([]MeasurementVerdict, 0, len(enclaves))
	for _, e := range enclaves {
		m := e.Measurements
		if policy.Allow != nil {
			allowed := false
			for _, rule := range policy.Allow {
				if rule.matches(m) {
					allowed = true
					break
				}
			}
			if !allowed {
				verdicts = append(verdicts, MeasurementVerdict{false, fmt.Sprintf("measurements (compose %s…) are not on the allowlist", sliceStr(m.ComposeHash, 0, 16))})
				continue
			}
		}
		detail := "accepted"
		if policy.Allow != nil {
			detail = "on the allowlist"
		}
		ok := true
		if store != nil {
			key := PinKey(provider, e.Role, model)
			if _, seen := loaded[key]; !seen {
				existing, found, err := store.Get(ctx, key)
				if err != nil {
					return nil, err
				}
				loaded[key] = append([]Pin{}, existing...)
				if !found {
					firstUse[key] = true
				}
			}
			list := loaded[key]
			matched := false
			for _, p := range list {
				if samePin(p, m) {
					matched = true
					break
				}
			}
			switch {
			case matched:
				detail = "matches pinned measurements"
			case firstUse[key] || policy.AcceptNew:
				loaded[key] = append(list, Pin{MrTD: m.MrTD, ComposeHash: m.ComposeHash, OSImageHash: m.OSImageHash, PinnedAt: now().UTC().Format(time.RFC3339Nano)})
				changed[key] = true
				if firstUse[key] {
					detail = "first use: measurements pinned"
				} else {
					detail = "new measurements accepted and pinned"
				}
			default:
				ok = false
				detail = fmt.Sprintf("the deployment changed since it was pinned (compose %s…); review it, then accept", sliceStr(m.ComposeHash, 0, 16))
			}
		}
		if ok && policy.Decide != nil {
			accepted, err := policy.Decide(ctx, DecideInput{Provider: provider, Model: model, Role: e.Role, Measurements: m, FirstUse: len(firstUse) > 0})
			switch {
			case err != nil:
				ok, detail = false, "refused by the measurement callback: "+err.Error()
			case !accepted:
				ok, detail = false, "refused by the measurement callback"
			}
		}
		verdicts = append(verdicts, MeasurementVerdict{ok, detail})
	}
	all := true
	for _, v := range verdicts {
		all = all && v.OK
	}
	if store != nil && all {
		for key := range changed {
			if err := store.Set(ctx, key, loaded[key]); err != nil {
				return nil, err
			}
		}
	}
	return verdicts, nil
}
