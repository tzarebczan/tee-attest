package teeattest

// Spec v2 behaviour of evidence, checks, measurements, pins and the attestor.

import (
	"context"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var v2Nonce = strings.Repeat("ab", 32)

func verifyModel(t *testing.T, r *RawReport, policy Policy) *VerifiedEnclave {
	t.Helper()
	return must(VerifyEnclave(context.Background(), r, EnclaveContext{Role: RoleModel, Nonce: v2Nonce}, stubVerifiers{}, policy))
}

func checkOf(t *testing.T, e *VerifiedEnclave, name string) Check {
	t.Helper()
	c, ok := e.Check(name)
	if !ok {
		t.Fatalf("no %s check in %+v", name, e.Checks)
	}
	return c
}

func TestPolicyRefusesOptionalTrustAnchors(t *testing.T) {
	for _, name := range []string{CheckQuote, CheckNoDebug, CheckNonce, CheckSignerBinding, CheckKeyBinding, CheckTLSObserved, CheckMeasurements, "Quote", "bogus"} {
		_, err := NewAttestor(AttestorOptions{Verifiers: stubVerifiers{}, Policy: &Policy{AllowedTCBStatuses: []string{"UpToDate"}, OptionalChecks: []string{name}}})
		wantCode(t, err, CodeUnsupportedRequest)
	}
	for _, name := range OptionalAllowed {
		if _, err := NewAttestor(AttestorOptions{Verifiers: stubVerifiers{}, Policy: &Policy{AllowedTCBStatuses: []string{"UpToDate"}, OptionalChecks: []string{name}}}); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	_, err := NewAttestor(AttestorOptions{Verifiers: stubVerifiers{}, Policy: &Policy{}})
	wantCode(t, err, CodeUnsupportedRequest)
	_, err = NewAttestor(AttestorOptions{Verifiers: stubVerifiers{}, Measurements: MeasurementPolicy{Allow: []AllowRule{{MrTD: "aa"}, {}}}})
	wantCode(t, err, CodeUnsupportedRequest)
}

func TestMalformedReportsFailAloneAndNeverPanic(t *testing.T) {
	f := newFakeEnclave(t, "")
	good := func() map[string]any {
		var m map[string]any
		_ = json.Unmarshal(must(json.Marshal(f.report(v2Nonce, tweak{}))), &m)
		return m
	}
	cases := map[string]func(m map[string]any){
		"missing intel_quote":           func(m map[string]any) { delete(m, "intel_quote") },
		"empty intel_quote":             func(m map[string]any) { m["intel_quote"] = "" },
		"numeric intel_quote":           func(m map[string]any) { m["intel_quote"] = 7 },
		"missing signing_address":       func(m map[string]any) { delete(m, "signing_address") },
		"short signing_address":         func(m map[string]any) { m["signing_address"] = "0x1234" },
		"object signing_address":        func(m map[string]any) { m["signing_address"] = map[string]any{} },
		"object nvidia_payload":         func(m map[string]any) { m["nvidia_payload"] = map[string]any{"nonce": v2Nonce} },
		"no nonce echo":                 func(m map[string]any) { delete(m, "request_nonce") },
		"numeric signing_public_key":    func(m map[string]any) { m["signing_public_key"] = 1 },
		"numeric tls_cert_fingerprint":  func(m map[string]any) { m["tls_cert_fingerprint"] = 1 },
		"list request_nonce":            func(m map[string]any) { m["request_nonce"] = []any{} },
		"null event log, no tcb_info":   func(m map[string]any) { m["event_log"] = nil; m["info"] = nil },
		"event log entry is a string":   func(m map[string]any) { m["event_log"] = []any{"x"} },
		"tcb_info is a number":          func(m map[string]any) { m["info"] = map[string]any{"tcb_info": 5} },
		"app_compose is a number":       func(m map[string]any) { m["info"] = map[string]any{"tcb_info": map[string]any{"app_compose": 5}} },
		"info is a string":              func(m map[string]any) { m["info"] = "x" },
		"event_log is an object":        func(m map[string]any) { m["event_log"] = map[string]any{} },
		"event_log is JSON text null":   func(m map[string]any) { m["event_log"] = "null" },
		"nvidia_payload is not JSON":    func(m map[string]any) { m["nvidia_payload"] = "{" },
		"info.compose_hash is a number": func(m map[string]any) { m["info"] = map[string]any{"compose_hash": 1} },
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			m := good()
			edit(m)
			r, err := AsReport("test", must(json.Marshal(m)))
			if err != nil {
				t.Fatal(err)
			}
			e, err := VerifyEnclave(context.Background(), r, EnclaveContext{Role: RoleModel, Nonce: v2Nonce}, stubVerifiers{}, DefaultPolicy())
			if err != nil || e.OK {
				t.Fatalf("accepted: %v %+v", err, e)
			}
		})
	}
	// A shape problem is reported as evidence_malformed on the quote check.
	m := good()
	delete(m, "intel_quote")
	e := verifyModel(t, must(AsReport("test", must(json.Marshal(m)))), DefaultPolicy())
	if len(e.Checks) != 1 || e.Checks[0].Name != CheckQuote || !strings.HasPrefix(e.Checks[0].Detail, "evidence_malformed: ") {
		t.Fatalf("%+v", e.Checks)
	}
	// A report that is not an object is malformed evidence for the whole response.
	_, err := AsReport("test", json.RawMessage(`"x"`))
	wantCode(t, err, CodeEvidenceMalformed)

	// One bad replica does not abort its siblings.
	h := setup(t, fakeOptions{}, AttestorOptions{})
	sp := &staticProvider{fakeProvider: h.server.provider, evidence: func(nonce string) *Evidence {
		broken := h.enclave.report(nonce, tweak{})
		broken.IntelQuote = ""
		return &Evidence{Models: []*RawReport{broken, h.enclave.report(nonce, tweak{})}}
	}}
	a, err := h.attestor.Attest(context.Background(), sp, "m")
	if err != nil || len(a.Trusted) != 1 || a.Models[0].OK {
		t.Fatalf("%v %+v", err, a)
	}
}

func TestAliasPrecedence(t *testing.T) {
	f := newFakeEnclave(t, "")
	m := map[string]any{}
	_ = json.Unmarshal(must(json.Marshal(f.report(v2Nonce, tweak{}))), &m)
	// The primary key field wins even when empty: the alias is not consulted.
	key := m["signing_public_key"]
	m["signing_public_key"] = ""
	m["signing_key"] = key
	e := verifyModel(t, must(AsReport("test", must(json.Marshal(m)))), DefaultPolicy())
	if c := checkOf(t, e, CheckKeyBinding); c.OK || e.OK {
		t.Fatal("alias used despite a present primary key field")
	}
	// A null primary falls back to the alias.
	m["signing_public_key"] = nil
	if e := verifyModel(t, must(AsReport("test", must(json.Marshal(m)))), DefaultPolicy()); !e.OK {
		t.Fatalf("%+v", e.Checks)
	}
	m["signing_public_key"] = key
	delete(m, "signing_key")
	m["request_nonce"] = ""
	m["nonce"] = v2Nonce
	e = verifyModel(t, must(AsReport("test", must(json.Marshal(m)))), DefaultPolicy())
	if c := checkOf(t, e, CheckNonce); c.OK {
		t.Fatal("nonce alias used despite a present request_nonce")
	}
}

func TestTLSObservedNeedsTheBoundKey(t *testing.T) {
	ctx := context.Background()
	f := newFakeEnclave(t, "")
	bound, other := strings.Repeat("ee", 32), strings.Repeat("ff", 32)
	gw := EnclaveContext{Role: RoleGateway, Nonce: v2Nonce, TLSHost: "gw.example"}
	r := f.gatewayReport(v2Nonce, bound)
	// Observed and bound: the observed key becomes the pin.
	e := must(VerifyEnclave(ctx, r, gw, tlsStub{spki: bound}, DefaultPolicy()))
	if !checkOf(t, e, CheckTLSObserved).OK || e.TLSSPKISHA256 != bound {
		t.Fatalf("%+v", e.Checks)
	}
	// Observed but not the bound key: tls-observed fails and nothing is exposed as the pin,
	// even though the relay's claimed fingerprint is the bound one.
	e = must(VerifyEnclave(ctx, r, gw, tlsStub{spki: other}, DefaultPolicy()))
	if checkOf(t, e, CheckTLSObserved).OK || checkOf(t, e, CheckSignerBinding).OK || e.TLSSPKISHA256 != "" {
		t.Fatalf("unbound observed key accepted: %+v", e.Checks)
	}
	// Not observed: tls-observed fails, no pin.
	e = must(VerifyEnclave(ctx, r, gw, stubVerifiers{}, DefaultPolicy()))
	if checkOf(t, e, CheckTLSObserved).OK || e.TLSSPKISHA256 != "" {
		t.Fatal("unobserved key accepted")
	}
	// A claimed fingerprint that is not hex is never used.
	r.TLSCertFingerprint = strings.Repeat("zz", 32)
	e = must(VerifyEnclave(ctx, r, EnclaveContext{Role: RoleGateway, Nonce: v2Nonce}, stubVerifiers{}, DefaultPolicy()))
	if checkOf(t, e, CheckSignerBinding).OK {
		t.Fatal("non-hex fingerprint bound")
	}
}

// reportWithLog replaces a fake report's event log (and the quote's RTMR3 to match it).
func reportWithLog(t *testing.T, f *fakeEnclave, events []Event, claims ReportInfo) *RawReport {
	t.Helper()
	r := f.report(v2Nonce, tweak{})
	var facts fakeFacts
	_ = json.Unmarshal(must(fromHex(r.IntelQuote)), &facts)
	facts.RtMr3 = must(ReplayRTMR3(events))
	r.IntelQuote = toHex(must(json.Marshal(facts)))
	r.EventLog = must(json.Marshal(events))
	claims.TCBInfo = r.Info.TCBInfo
	r.Info = &claims
	return r
}

func TestMeasurementsAreMeasuredOnly(t *testing.T) {
	f := newFakeEnclave(t, "")
	withoutOS := []Event{f.events[0], f.events[1]} // app-id, compose-hash; no os-image-hash
	claimed := strings.Repeat("cc", 32)
	r := reportWithLog(t, f, withoutOS, ReportInfo{OSImageHash: claimed, ComposeHash: strings.Repeat("dd", 32), AppID: "ff"})
	e := verifyModel(t, r, DefaultPolicy())
	if !e.OK || e.Measurements.OSImageHash != "" || e.Measurements.ComposeHash != ComposeHashOf(f.compose) || e.Measurements.AppID != strings.Repeat("aa", 20) {
		t.Fatalf("%+v %+v", e.Measurements, e.Checks)
	}
	// An OS-image-only allowlist is not satisfied by the relay's claim.
	h := setup(t, fakeOptions{}, AttestorOptions{})
	sp := &staticProvider{fakeProvider: h.server.provider, evidence: func(nonce string) *Evidence {
		r := reportWithLog(t, f, withoutOS, ReportInfo{OSImageHash: claimed})
		var facts fakeFacts
		_ = json.Unmarshal(must(fromHex(r.IntelQuote)), &facts)
		facts.ReportData = padRight(strip0x(f.address), 64, '0') + nonce
		r.IntelQuote = toHex(must(json.Marshal(facts)))
		r.RequestNonce = nonce
		r.NvidiaPayload = must(json.Marshal(string(must(json.Marshal(map[string]string{"nonce": nonce})))))
		return &Evidence{Models: []*RawReport{r}}
	}}
	a := must(NewAttestor(AttestorOptions{Verifiers: stubVerifiers{}, Measurements: MeasurementPolicy{DisablePins: true, Allow: []AllowRule{{OSImageHash: claimed}}}}))
	_, err := a.Attest(context.Background(), sp, "m")
	wantCode(t, err, CodeMeasurementsChanged)
	// An event present with an empty payload is the empty string.
	emptyOS := append([]Event{}, f.events...)
	emptyOS[2] = bareEvent("os-image-hash", "")
	e = verifyModel(t, reportWithLog(t, f, emptyOS, ReportInfo{OSImageHash: claimed}), DefaultPolicy())
	if !e.OK || e.Measurements.OSImageHash != "" {
		t.Fatalf("%+v", e.Measurements)
	}
	// rtmr3 failing (made optional) leaves os_image_hash, app_id and compose_hash unmeasured.
	p := DefaultPolicy()
	p.OptionalChecks = []string{CheckRTMR3, CheckCompose}
	r = f.report(v2Nonce, tweak{})
	var facts fakeFacts
	_ = json.Unmarshal(must(fromHex(r.IntelQuote)), &facts)
	facts.RtMr3 = strings.Repeat("00", 48)
	r.IntelQuote = toHex(must(json.Marshal(facts)))
	e = verifyModel(t, r, p)
	if !e.OK || e.Measurements != (Measurements{MrTD: strings.Repeat("11", 48)}) {
		t.Fatalf("%+v", e.Measurements)
	}
}

// bareEvent is an RTMR3 event with no logged digest (the replay computes it).
func bareEvent(name, payload string) Event {
	return Event{IMR: 3, EventType: 0x08000001, Event: name, EventPayload: payload}
}

func TestEventLogRules(t *testing.T) {
	ok := func(log string) bool {
		_, err := DecodeEventLog(json.RawMessage(log))
		return err == nil
	}
	entry := func(imr, typ string) string {
		return `[{"imr":` + imr + `,"event_type":` + typ + `,"digest":"","event":"x","event_payload":"0xab"}]`
	}
	for _, good := range []string{entry("3", "1"), entry("3.0", "1"), entry("0", "4294967295"), entry("1e0", "2"), `[]`, `"[]"`} {
		if !ok(good) {
			t.Errorf("refused %s", good)
		}
	}
	for _, bad := range []string{entry("3.5", "1"), entry("4", "1"), entry("-1", "1"), entry("3", "-1"), entry("3", "4294967296"), entry("3", "1.25"),
		entry(`"3"`, "1"), `null`, `"null"`, `{}`, `[null]`, `[{"imr":3,"event_type":1,"digest":"zz","event":"x","event_payload":""}]`,
		`[{"imr":3,"event_type":1,"digest":"","event":"x","event_payload":"xyz"}]`, `[{"imr":3,"event_type":1,"event":"x","event_payload":""}]`} {
		if ok(bad) {
			t.Errorf("accepted %s", bad)
		}
	}
	// A log that can be read in two ways: an event is hashed as type ":" name ":" payload, so
	// ("app-id", 3a ‖ rest) and ("app-id:", rest) extend RTMR3 with the same value.
	named := func(imr int, name, payload string) string {
		return fmt.Sprintf(`{"imr":%d,"event_type":134217729,"digest":"","event":%q,"event_payload":%q}`, imr, name, payload)
	}
	rest := strings.Repeat("11", 19)
	plain := must(ReplayRTMR3(must(DecodeEventLog(json.RawMessage("[" + named(3, "app-id", "3a"+rest) + "]")))))
	if _, err := DecodeEventLog(json.RawMessage("[" + named(3, "app-id:", rest) + "]")); err == nil || !strings.Contains(err.Error(), "colon") {
		t.Fatalf("a colon in an RTMR3 event name was accepted: %v", err)
	}
	if _, err := ReplayRTMR3([]Event{{IMR: 3, EventType: 134217729, Event: "app-id:", EventPayload: rest}}); err == nil {
		t.Fatal("ReplayRTMR3 replayed a relabelled event")
	}
	// Without the rule the relabelled event gives the same register: that is what makes it an attack.
	relabelled := sha512.Sum384(append(append([]byte{1, 0, 0, 8}, []byte(":app-id::")...), must(hex.DecodeString(rest))...))
	blind := sha512.Sum384(append(make([]byte, 48), relabelled[:]...))
	if hex.EncodeToString(blind[:]) != plain {
		t.Fatal("the two readings should extend RTMR3 with the same value")
	}
	for _, name := range []string{"app-id", "compose-hash", "os-image-hash"} {
		if ok("[" + named(3, name, "aa") + "," + named(3, name, "bb") + "]") {
			t.Errorf("accepted two %s events", name)
		}
	}
	if !ok("["+named(3, "instance-id", "aa")+","+named(3, "instance-id", "bb")+"]") || !ok("["+named(0, "a:b", "aa")+"]") {
		t.Error("refused a log that reads only one way")
	}
	// Fractional values are never truncated: imr 3.5 is not imr 3.
	events := must(DecodeEventLog(json.RawMessage(entry("3.0", "1"))))
	if events[0].IMR != 3 || events[0].EventType != 1 {
		t.Fatalf("%+v", events)
	}
	// 0x-prefixed digests are compared without the prefix.
	f := newFakeEnclave(t, "")
	ev := append([]Event{}, f.events...)
	ev[0].Digest = "0x" + strings.ToUpper(ev[0].Digest)
	if got := must(ReplayRTMR3(ev)); got != f.rtmr3 {
		t.Fatal("0x digest changed the replay")
	}
	// The empty compose file is valid and hashed like any other.
	empty := newFakeEnclave(t, "")
	empty.compose = ""
	empty.events[1] = bareEvent("compose-hash", ComposeHashOf(""))
	empty.rtmr3 = must(ReplayRTMR3(empty.events))
	r := empty.report(v2Nonce, tweak{})
	r.Info.TCBInfo = must(json.Marshal(map[string]string{"app_compose": ""}))
	e := verifyModel(t, r, DefaultPolicy())
	if !checkOf(t, e, CheckCompose).OK || e.Measurements.ComposeHash != ComposeHashOf("") {
		t.Fatalf("%+v", e.Checks)
	}
}

func TestAllowRuleNeverMatchesUnmeasured(t *testing.T) {
	rule := AllowRule{ComposeHash: strings.Repeat("aa", 32)}
	if rule.matches(Measurements{MrTD: "11"}) {
		t.Fatal("matched an empty compose hash")
	}
	if !rule.matches(Measurements{MrTD: "11", ComposeHash: strings.Repeat("aa", 32)}) {
		t.Fatal("did not match")
	}
	if !(AllowRule{MrTD: "0X" + strings.Repeat("AB", 48)}).matches(Measurements{MrTD: strings.Repeat("ab", 48)}) {
		t.Fatal("case or 0x prefix not normalised")
	}
}

func TestFirstUseIsPerKey(t *testing.T) {
	ctx := context.Background()
	m := Measurements{MrTD: "11", ComposeHash: "22", OSImageHash: "33"}
	store := MemoryPins(map[string][]Pin{PinKey("p", RoleModel, "m"): {{MrTD: "11", ComposeHash: "22", OSImageHash: "33"}}})
	var seen []DecideInput
	policy := MeasurementPolicy{Decide: func(_ context.Context, in DecideInput) (bool, error) { seen = append(seen, in); return true, nil }}
	j := must(JudgeMeasurements(ctx, policy, store, "p", "m", []*VerifiedEnclave{{Role: RoleGateway, Measurements: m}, {Role: RoleModel, Measurements: m}}, nil))
	if !j.Verdicts[0].OK || !j.Verdicts[1].OK || len(seen) != 2 || !seen[0].FirstUse || seen[1].FirstUse {
		t.Fatalf("%+v %+v", j.Verdicts, seen)
	}
	// A new model build on a pinned key is refused even though the gateway key is new.
	other := Measurements{MrTD: "99", ComposeHash: "22", OSImageHash: "33"}
	j = must(JudgeMeasurements(ctx, MeasurementPolicy{}, store, "p", "m", []*VerifiedEnclave{{Role: RoleGateway, Measurements: m}, {Role: RoleModel, Measurements: other}}, nil))
	if !j.Verdicts[0].OK || j.Verdicts[1].OK {
		t.Fatalf("%+v", j.Verdicts)
	}
}

func TestPinsWrittenOnlyOnAcceptance(t *testing.T) {
	ctx := context.Background()
	store := MemoryPins(nil)
	h := setup(t, fakeOptions{}, AttestorOptions{Measurements: MeasurementPolicy{Pins: store}})
	gw := newFakeEnclave(t, "")
	sp := &staticProvider{fakeProvider: h.server.provider, evidence: func(nonce string) *Evidence {
		bad := gw.report(nonce, tweak{debug: true}) // the gateway fails
		bad.NvidiaPayload = nil
		return &Evidence{Gateway: bad, Models: []*RawReport{h.enclave.report(nonce, tweak{})}}
	}}
	_, err := h.attestor.Attest(ctx, sp, "m")
	wantCode(t, err, CodeAttestationRejected)
	if _, found, _ := store.Get(ctx, PinKey("fake", RoleModel, "m")); found {
		t.Fatal("a model pin was written for a rejected attestation")
	}
	// Accepted: written.
	if _, err := h.attestor.Attest(ctx, h.server.provider, "m"); err != nil {
		t.Fatal(err)
	}
	if list, found, _ := store.Get(ctx, PinKey("fake", RoleModel, "m")); !found || len(list) != 1 {
		t.Fatal("no pin after acceptance")
	}
}

// slowPins widens the read-judge-write window.
type slowPins struct{ PinStore }

func (s slowPins) Get(ctx context.Context, key string) ([]Pin, bool, error) {
	time.Sleep(20 * time.Millisecond)
	return s.PinStore.Get(ctx, key)
}

func TestConcurrentFirstUseIsSerialised(t *testing.T) {
	ctx := context.Background()
	store := slowPins{MemoryPins(nil)}
	a := newFakeServer(t, newFakeEnclave(t, `{"a":1}`), fakeOptions{})
	b := newFakeServer(t, newFakeEnclave(t, `{"b":2}`), fakeOptions{})
	at := must(NewAttestor(AttestorOptions{Verifiers: stubVerifiers{}, Measurements: MeasurementPolicy{Pins: store}}))
	var wg sync.WaitGroup
	var okN, changedN atomic.Int32
	for _, srv := range []*fakeServer{a, b} {
		wg.Go(func() {
			_, err := at.Attest(ctx, srv.provider, "m")
			switch CodeOf(err) {
			case "":
				okN.Add(1)
			case CodeMeasurementsChanged:
				changedN.Add(1)
			}
		})
	}
	wg.Wait()
	if okN.Load() != 1 || changedN.Load() != 1 {
		t.Fatalf("%d accepted, %d changed: first use was not serialised", okN.Load(), changedN.Load())
	}
	list, _, _ := store.Get(ctx, PinKey("fake", RoleModel, "m"))
	if len(list) != 1 {
		t.Fatalf("%d pins", len(list))
	}
}

func TestPinFileSpellingsAndValidation(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "pins.json")
	camel := `{"fake:model:m":[{"mrTd":"11","composeHash":"22","osImageHash":"33","pinnedAt":"2026-01-01T00:00:00Z"}]}`
	if err := writeFile(path, camel); err != nil {
		t.Fatal(err)
	}
	list, ok, err := FilePins(path).Get(ctx, "fake:model:m")
	if err != nil || !ok || list[0] != (Pin{MrTD: "11", ComposeHash: "22", OSImageHash: "33", PinnedAt: "2026-01-01T00:00:00Z"}) {
		t.Fatalf("%+v %v %v", list, ok, err)
	}
	// Written back in snake_case.
	if err := FilePins(path).Set(ctx, "other", []Pin{{MrTD: "aa", ComposeHash: "bb", OSImageHash: ""}}); err != nil {
		t.Fatal(err)
	}
	text := string(must(os.ReadFile(path)))
	if !strings.Contains(text, `"mr_td": "11"`) || strings.Contains(text, "mrTd") {
		t.Fatalf("%s", text)
	}
	for _, bad := range []string{
		`{"k":[{"compose_hash":"22","os_image_hash":"33"}]}`,
		`{"k":[{"mr_td":"","compose_hash":"22","os_image_hash":"33"}]}`,
		`{"k":[{"mr_td":"11","os_image_hash":"33"}]}`,
		`{"k":[{"mr_td":"11","compose_hash":"22"}]}`,
		`{"k":[{"mr_td":11,"compose_hash":"22","os_image_hash":"33"}]}`,
		`{"k":["x"]}`,
		`{"k":{}}`,
		`[]`,
	} {
		if err := writeFile(path, bad); err != nil {
			t.Fatal(err)
		}
		if _, _, err := FilePins(path).Get(ctx, "k"); err == nil {
			t.Errorf("read as pins: %s", bad)
		}
	}
}

func TestFilePinsConcurrentWritersLeaveValidFile(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "pins.tmp") // a name ending in .tmp is never its own temp file
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			// Separate store instances, as separate attestors would have.
			_ = FilePins(path).Set(ctx, "k"+string(rune('a'+i)), []Pin{{MrTD: "11", ComposeHash: "22", OSImageHash: "33"}})
		})
	}
	wg.Wait()
	if _, _, err := FilePins(path).Get(ctx, "ka"); err != nil {
		t.Fatal(err)
	}
	entries := must(os.ReadDir(dir))
	if len(entries) != 1 {
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("leftover files: %v", names)
	}
}

func TestReceiptForEveryAttempt(t *testing.T) {
	ctx := context.Background()
	count := func(h *harness) []Receipt {
		h.mu.Lock()
		defer h.mu.Unlock()
		return append([]Receipt{}, h.receipts...)
	}
	// Evidence unavailable.
	h := setup(t, fakeOptions{}, AttestorOptions{})
	down := &fakeProvider{base: "http://127.0.0.1:1/v1", codec: NearaiV3}
	_, err := h.attestor.Attest(ctx, down, "m")
	wantCode(t, err, CodeEvidenceUnavailable)
	// Verifier unavailable.
	h2 := setup(t, fakeOptions{}, AttestorOptions{Verifiers: stubVerifiers{quoteErr: &Error{Code: CodeVerifierUnavailable, Message: "PCS down", Retryable: true}}})
	_, err = h2.attestor.Attest(ctx, h2.server.provider, "m")
	wantCode(t, err, CodeVerifierUnavailable)
	// Pin store failure.
	path := filepath.Join(t.TempDir(), "pins.json")
	_ = writeFile(path, "{not json")
	h3 := setup(t, fakeOptions{}, AttestorOptions{Measurements: MeasurementPolicy{Pins: FilePins(path)}})
	_, err = h3.attestor.Attest(ctx, h3.server.provider, "m")
	if err == nil {
		t.Fatal("corrupt pin store accepted")
	}
	// Malformed evidence (a provider answering a list).
	h4 := setup(t, fakeOptions{}, AttestorOptions{})
	_, err = h4.attestor.Attest(ctx, &staticProvider{fakeProvider: h4.server.provider, evidence: func(string) *Evidence { return nil }}, "m")
	wantCode(t, err, CodeEvidenceMalformed)
	for i, hh := range []*harness{h, h2, h3, h4} {
		rs := count(hh)
		if len(rs) != 1 || rs[0].Kind != "attestation" || rs[0].OK || len(rs[0].Failures) != 1 || rs[0].Nonce == "" {
			t.Errorf("case %d: receipts %+v", i, rs)
		}
	}
	if rs := count(h); !strings.HasPrefix(rs[0].Failures[0], "evidence_unavailable: ") {
		t.Errorf("%+v", rs)
	}
}

func TestMeasurementsChangedIsDecidedByCheckName(t *testing.T) {
	// A failed gpu check whose detail looks like a measurements line is not measurements_changed.
	h := setup(t, fakeOptions{}, AttestorOptions{Verifiers: stubVerifiers{gpu: func(string, string) (GPUVerdict, error) {
		return GPUVerdict{false, "x: measurements: y"}, nil
	}}})
	_, err := h.attestor.Attest(context.Background(), h.server.provider, "m")
	wantCode(t, err, CodeAttestationRejected)
}

func TestAttestCachedSemantics(t *testing.T) {
	ctx := context.Background()
	h := setup(t, fakeOptions{}, AttestorOptions{})
	p := h.server.provider
	// TTL 0 never reuses a finished result.
	for range 2 {
		must(h.attestor.AttestCached(ctx, p, "m", 0))
	}
	if n := h.server.calls.evidence.Load(); n != 2 {
		t.Fatalf("ttl 0: %d attestations", n)
	}
	// Returned attestations are copies: changing one changes nothing later callers trust.
	a := must(h.attestor.AttestCached(ctx, p, "m", time.Minute))
	a.Trusted[0].SigningPublicKey = "04" + strings.Repeat("00", 64)
	a.Trusted[0].SigningAddress = "0xevil"
	b := must(h.attestor.AttestCached(ctx, p, "m", time.Minute))
	if b.Trusted[0].SigningPublicKey != h.enclave.publicKey || b.Trusted[0].SigningAddress != h.enclave.address {
		t.Fatal("a caller changed the cached attestation")
	}
	if n := h.server.calls.evidence.Load(); n != 2 {
		t.Fatalf("cache: %d attestations (a young result should have been reused)", n)
	}
}

func TestInvalidateDuringFlightIsNotCached(t *testing.T) {
	ctx := context.Background()
	release := make(chan struct{})
	entered := make(chan struct{}, 4)
	h := setup(t, fakeOptions{beforeEvidence: func(n int32) {
		if n == 1 {
			entered <- struct{}{}
			<-release
		}
	}}, AttestorOptions{})
	p := h.server.provider
	done := make(chan error, 1)
	go func() {
		_, err := h.attestor.AttestCached(ctx, p, "m", time.Minute)
		done <- err
	}()
	<-entered
	h.attestor.Invalidate(nil, "")
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err) // the old flight still answers its own caller
	}
	must(h.attestor.AttestCached(ctx, p, "m", time.Minute))
	if n := h.server.calls.evidence.Load(); n != 2 {
		t.Fatalf("an invalidated flight was cached: %d attestations", n)
	}
}

func TestFlightSurvivesItsCallers(t *testing.T) {
	release := make(chan struct{})
	h := setup(t, fakeOptions{beforeEvidence: func(n int32) {
		if n == 1 {
			<-release
		}
	}}, AttestorOptions{})
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() {
		_, err := h.attestor.AttestCached(ctx, h.server.provider, "m", time.Minute)
		errc <- err
	}()
	time.Sleep(20 * time.Millisecond)
	cancel()
	if err := <-errc; !errors.Is(err, context.Canceled) {
		t.Fatalf("%v", err)
	}
	close(release)
	// The flight finished and was cached: no second attestation.
	deadline := time.Now().Add(2 * time.Second)
	for {
		must(h.attestor.AttestCached(context.Background(), h.server.provider, "m", time.Minute))
		if n := h.server.calls.evidence.Load(); n == 1 {
			break
		} else if time.Now().After(deadline) {
			t.Fatalf("%d attestations", n)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
