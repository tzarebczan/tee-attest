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
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"
)

// Pin is one accepted build of an enclave. It is written in snake_case; the camelCase
// spellings of early versions (mrTd, composeHash, osImageHash, pinnedAt) are read too.
type Pin struct {
	MrTD        string `json:"mr_td"`
	ComposeHash string `json:"compose_hash"`
	OSImageHash string `json:"os_image_hash"`
	PinnedAt    string `json:"pinned_at"`
}

// UnmarshalJSON reads either spelling (snake_case wins) and refuses a pin that lacks a
// measurement field or carries one of the wrong type, rather than reading it as empty.
func (p *Pin) UnmarshalJSON(data []byte) error {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(data, &m); err != nil || m == nil {
		return errors.New("a pin is not an object")
	}
	field := func(snake, camel string, required bool) (string, error) {
		for _, key := range []string{snake, camel} {
			raw, ok := m[key]
			if !ok {
				continue
			}
			var v string
			if !unmarshalString(raw, &v) {
				return "", fmt.Errorf("pin field %s is not a string", key)
			}
			return v, nil
		}
		if required {
			return "", fmt.Errorf("a pin has no %s", snake)
		}
		return "", nil
	}
	var out Pin
	var err error
	if out.MrTD, err = field("mr_td", "mrTd", true); err != nil {
		return err
	}
	if out.MrTD == "" {
		return errors.New("a pin has an empty mr_td")
	}
	if out.ComposeHash, err = field("compose_hash", "composeHash", true); err != nil {
		return err
	}
	if out.OSImageHash, err = field("os_image_hash", "osImageHash", true); err != nil {
		return err
	}
	if out.PinnedAt, err = field("pinned_at", "pinnedAt", false); err != nil {
		return err
	}
	*p = out
	return nil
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
// "no pins". Writes go to a uniquely named sibling temp file, renamed into place.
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
	tmp, err := os.CreateTemp(filepath.Dir(f.path), "."+filepath.Base(f.path)+".*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	_, werr := tmp.Write(append(data, '\n'))
	if werr == nil {
		werr = tmp.Sync()
	}
	if cerr := tmp.Close(); werr == nil {
		werr = cerr
	}
	if werr == nil {
		werr = os.Chmod(name, 0o644)
	}
	if werr == nil {
		werr = os.Rename(name, f.path)
	}
	if werr != nil {
		_ = os.Remove(name)
	}
	return werr
}

// AllowRule matches measurements; an empty field matches anything, but a set field never
// matches an empty (unmeasured) value. A rule with no fields is refused.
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
	// FirstUse is true when this enclave's own pin key had no pins.
	FirstUse bool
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
	// Decide has the final say for enclaves every earlier rule accepted: return false (or an
	// error) to reject. It can veto, never rescue.
	Decide func(ctx context.Context, in DecideInput) (bool, error)
}

// ValidateMeasurementPolicy refuses a policy that cannot mean what it says (unsupported_request).
func ValidateMeasurementPolicy(p MeasurementPolicy) error {
	for i, rule := range p.Allow {
		if rule.MrTD == "" && rule.ComposeHash == "" && rule.OSImageHash == "" {
			return newError(CodeUnsupportedRequest, "allow rule %d has no fields and would accept anything", i)
		}
	}
	return nil
}

// MeasurementVerdict is the outcome of the measurements check for one enclave.
type MeasurementVerdict struct {
	OK     bool
	Detail string
}

// MeasurementJudgement is the verdict on every judged enclave, and the pin writes it implies.
type MeasurementJudgement struct {
	Verdicts []MeasurementVerdict
	changed  map[string][]Pin
	store    PinStore
}

// Commit writes the pins this judgement adds. Call it only when the whole attestation is
// accepted, and under LockPins for the same store.
func (j *MeasurementJudgement) Commit(ctx context.Context) error {
	if j.store == nil {
		return nil
	}
	keys := make([]string, 0, len(j.changed))
	for k := range j.changed {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, key := range keys {
		if err := j.store.Set(ctx, key, j.changed[key]); err != nil {
			return err
		}
	}
	return nil
}

var (
	pinLocksMu sync.Mutex
	pinLocks   = map[any]*sync.Mutex{}
	anyPinLock sync.Mutex // for stores whose type cannot be a map key
)

// LockPins gives the caller exclusive use of store in this process (read, judge and write
// as one step) until the returned function is called.
func LockPins(store PinStore) (unlock func()) {
	if store == nil {
		return func() {}
	}
	l := &anyPinLock
	if reflect.ValueOf(store).Comparable() {
		pinLocksMu.Lock()
		if pinLocks[store] == nil {
			pinLocks[store] = &sync.Mutex{}
		}
		l = pinLocks[store]
		pinLocksMu.Unlock()
	}
	l.Lock()
	return l.Unlock
}

func samePin(p Pin, m Measurements) bool {
	return strings.EqualFold(p.MrTD, m.MrTD) && strings.EqualFold(p.ComposeHash, m.ComposeHash) && strings.EqualFold(p.OSImageHash, m.OSImageHash)
}

func ruleField(rule, value string) bool {
	return rule == "" || (value != "" && strings.EqualFold(strip0x(rule), value))
}

func (r AllowRule) matches(m Measurements) bool {
	return ruleField(r.MrTD, m.MrTD) && ruleField(r.ComposeHash, m.ComposeHash) && ruleField(r.OSImageHash, m.OSImageHash)
}

func orUnmeasured(s string) string {
	if s == "" {
		return "unmeasured"
	}
	return sliceStr(s, 0, 16) + "…"
}

// JudgeMeasurements judges every passing enclave of one attestation. Enclaves of one model
// need not run the same build, so the first check pins every build it sees. "First use" is
// decided per pin key. Nothing is written until Commit.
func JudgeMeasurements(ctx context.Context, policy MeasurementPolicy, store PinStore, provider, model string, enclaves []*VerifiedEnclave, now func() time.Time) (*MeasurementJudgement, error) {
	if now == nil {
		now = time.Now
	}
	loaded := map[string][]Pin{}
	firstUse := map[string]bool{}
	changed := map[string]bool{}
	verdicts := make([]MeasurementVerdict, 0, len(enclaves))
	for _, e := range enclaves {
		m := e.Measurements
		key := PinKey(provider, e.Role, model)
		if policy.Allow != nil {
			allowed := false
			for _, rule := range policy.Allow {
				if rule.matches(m) {
					allowed = true
					break
				}
			}
			if !allowed {
				verdicts = append(verdicts, MeasurementVerdict{false, fmt.Sprintf("measurements (compose %s) are not on the allowlist", orUnmeasured(m.ComposeHash))})
				continue
			}
		}
		detail := "accepted"
		if policy.Allow != nil {
			detail = "on the allowlist"
		}
		ok := true
		if store != nil {
			if _, seen := loaded[key]; !seen {
				existing, found, err := store.Get(ctx, key)
				if err != nil {
					return nil, err
				}
				loaded[key] = append([]Pin{}, existing...)
				if !found || len(existing) == 0 {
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
				detail = fmt.Sprintf("the deployment changed since it was pinned (compose %s); review it, then accept", orUnmeasured(m.ComposeHash))
			}
		}
		if ok && policy.Decide != nil {
			accepted, err := policy.Decide(ctx, DecideInput{Provider: provider, Model: model, Role: e.Role, Measurements: m, FirstUse: firstUse[key]})
			switch {
			case err != nil:
				ok, detail = false, "refused by the measurement callback: "+err.Error()
			case !accepted:
				ok, detail = false, "refused by the measurement callback"
			}
		}
		verdicts = append(verdicts, MeasurementVerdict{ok, detail})
	}
	j := &MeasurementJudgement{Verdicts: verdicts, changed: map[string][]Pin{}, store: store}
	for key := range changed {
		j.changed[key] = loaded[key]
	}
	return j, nil
}
