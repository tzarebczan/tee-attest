package universal

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"math"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tetratelabs/wazero"
)

var anyRequest = map[string]any{"provider": "tank", "evidence": map[string]any{}}

func load(t *testing.T, wasm []byte) *Engine {
	t.Helper()
	e, err := New(context.Background(), wasm)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.Close(context.Background()) })
	return e
}

// wantFailure fails the test unless err is the engine's *Error and says every part.
func wantFailure(t *testing.T, err error, parts ...string) {
	t.Helper()
	var failure *Error
	if !errors.As(err, &failure) {
		t.Fatalf("want an *Error, got %v", err)
	}
	for _, part := range parts {
		if !strings.Contains(err.Error(), part) {
			t.Errorf("the error %q does not say %q", err, part)
		}
	}
}

// wantRefused fails the test unless New refuses wasm and says every part.
func wantRefused(t *testing.T, wasm []byte, parts ...string) {
	t.Helper()
	e, err := New(context.Background(), wasm)
	if e != nil {
		t.Fatal("the module was accepted")
	}
	wantFailure(t, err, parts...)
}

// everyCall makes each kind of call on e and hands the outcomes to check, which gets a nil
// answer when the call returned none.
func everyCall(t *testing.T, e *Engine, check func(what string, answer any, err error)) {
	t.Helper()
	ctx := context.Background()
	verdict, err := e.Verify(ctx, anyRequest, nil)
	if verdict == nil {
		check("Verify", nil, err)
	} else {
		check("Verify", verdict, err)
	}
	inspection, err := e.Inspect(ctx, anyRequest, nil)
	if inspection == nil {
		check("Inspect", nil, err)
	} else {
		check("Inspect", inspection, err)
	}
	providers, err := e.Providers(ctx, nil)
	if providers == nil {
		check("Providers", nil, err)
	} else {
		check("Providers", providers, err)
	}
	raw, err := e.Call(ctx, "version", nil)
	if raw == nil {
		check("Call", nil, err)
	} else {
		check("Call", raw, err)
	}
}

func wantNoAnswer(t *testing.T, e *Engine, parts ...string) {
	t.Helper()
	everyCall(t, e, func(what string, answer any, err error) {
		t.Helper()
		if answer != nil {
			t.Errorf("%s answered %v", what, answer)
		}
		wantFailure(t, err, parts...)
	})
}

func TestTheModuleImportsNothingAndExportsOnlyTheInterface(t *testing.T) {
	wasm, err := os.ReadFile(wasmPath)
	if err != nil {
		t.Fatal(err)
	}
	imports, exports, err := surface(wasm)
	if err != nil || imports != 0 {
		t.Fatalf("%d imports (%v)", imports, err)
	}
	slices.SortFunc(exports, func(a, b export) int { return strings.Compare(a.name, b.name) })
	want := []export{{"memory", kindMemory}, {"tee_attest_alloc", kindFunction}, {"tee_attest_call", kindFunction}, {"tee_attest_free", kindFunction}}
	if !slices.Equal(exports, want) {
		t.Errorf("exports %v", exports)
	}

	// The same question put to wazero, which knows functions and memories.
	ctx := context.Background()
	runtime := wazero.NewRuntime(ctx)
	defer runtime.Close(ctx)
	compiled, err := runtime.CompileModule(ctx, wasm)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(compiled.ImportedFunctions()) + len(compiled.ImportedMemories()); n != 0 {
		t.Errorf("wazero sees %d imports", n)
	}
	if functions := slices.Sorted(maps.Keys(compiled.ExportedFunctions())); !slices.Equal(functions, []string{"tee_attest_alloc", "tee_attest_call", "tee_attest_free"}) {
		t.Errorf("exported functions %v", functions)
	}
	if memories := slices.Sorted(maps.Keys(compiled.ExportedMemories())); !slices.Equal(memories, []string{"memory"}) {
		t.Errorf("exported memories %v", memories)
	}
}

func TestAModuleThatWantsImportsIsRefused(t *testing.T) {
	// (module (import "env" "now" (func))), as in wasm/test/abi.test.js
	wantsClock := []byte{0, 97, 115, 109, 1, 0, 0, 0, 1, 4, 1, 96, 0, 0, 2, 11, 1, 3, 101, 110, 118, 3, 110, 111, 119, 0, 0}
	wantRefused(t, wantsClock, "asks for 1 import(s)")
	// The interface is all there: the import alone is the reason.
	for kind, imported := range map[string][]byte{"function": importFunction, "table": importTable, "memory": importMemory, "global": importGlobal} {
		t.Run(kind, func(t *testing.T) {
			wantRefused(t, fake{imported: imported, call: i64Const(0)}.module(), "asks for 1 import(s)")
		})
	}
}

func TestAModuleWithOtherExportsIsRefused(t *testing.T) {
	// (module (memory (export "memory") 1)), as in wasm/test/abi.test.js
	memoryOnly := []byte{0, 97, 115, 109, 1, 0, 0, 0, 5, 3, 1, 0, 1, 7, 10, 1, 6, 109, 101, 109, 111, 114, 121, 2, 0}
	wantRefused(t, memoryOnly, "does not export the engine interface (found memory)")
	oneMoreGlobal := fake{counter: true, extra: join(named("extra"), []byte{0x03, 0}), call: i64Const(0)}.module()
	wantRefused(t, oneMoreGlobal, "does not export the engine interface", "extra")
	oneMoreFunction := fake{extra: join(named("tee_attest_call_again"), []byte{kindFunction, 2}), call: i64Const(0)}.module()
	wantRefused(t, oneMoreFunction, "does not export the engine interface", "tee_attest_call_again")
	otherSignature := fake{callResult: i32, call: []byte{0x41, 0}}.module()
	wantRefused(t, otherSignature, "tee_attest_call is not the engine's")
}

func TestBytesThatAreNotAModuleAreRefused(t *testing.T) {
	for _, wasm := range [][]byte{nil, {}, []byte("not a module"), {0, 'a', 's', 'm', 1, 0, 0, 0, 0xff}} {
		wantRefused(t, wasm, "the engine module was refused")
	}
}

// A fake has to be able to pass, or the tests that want it to fail prove nothing.
func TestAFakeModuleCanAnswer(t *testing.T) {
	good := `{"ok":true,"result":"ok","provider":"tank","trust_anchors":"production","checks":[],"facts":{},"measurements":{},"engine":{"name":"fake","version":"0"}}`
	verdict, err := load(t, answering(good)).Verify(context.Background(), anyRequest, nil)
	if err != nil || !verdict.OK || string(verdict.Raw) != good {
		t.Fatalf("verdict %+v, error %v", verdict, err)
	}
}

func TestATrapIsAnErrorNeverAVerdict(t *testing.T) {
	trapping := load(t, trappingModule())
	wantNoAnswer(t, trapping, "the engine failed", "unreachable")
	// And again: the dropped instance is replaced, the answer is still an error.
	wantNoAnswer(t, trapping, "unreachable")
}

func TestAnInstanceThatTrappedIsNeverAskedAgain(t *testing.T) {
	ctx := context.Background()
	// The module is what this test takes it for: asked twice, one instance traps and then passes.
	runtime := wazero.NewRuntime(ctx)
	defer runtime.Close(ctx)
	instance, err := runtime.Instantiate(ctx, trapOnce())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := instance.ExportedFunction(exportCall).Call(ctx, 0, 0, 0, 0); err == nil {
		t.Fatal("the first call did not trap")
	}
	if got, err := instance.ExportedFunction(exportCall).Call(ctx, 0, 0, 0, 0); err != nil || uint32(got[0]>>32) != answerAt {
		t.Fatalf("the second call: %v, %v", got, err)
	}

	poisoned := load(t, trapOnce())
	for range 3 {
		verdict, err := poisoned.Verify(ctx, anyRequest, nil)
		if verdict != nil {
			t.Fatalf("a verdict from an instance that trapped: %+v", verdict)
		}
		wantFailure(t, err, "unreachable")
	}
}

func TestAnAnswerThatIsNotJSONIsAnError(t *testing.T) {
	for _, answer := range []string{"", "not json", "\xff\xfe", `{"ok":false`, `{"ok":false,"result":"attestation_rejected"} x`, "{\"ok\":false,\"result\":\"\xff\"}", "NaN"} {
		t.Run(strconv.Quote(answer), func(t *testing.T) {
			wantNoAnswer(t, load(t, answering(answer)), "the answer is not JSON")
		})
	}
}

func TestAnAnswerThatIsNotAVerdictIsAnError(t *testing.T) {
	for _, answer := range []string{
		`[]`,
		`true`,
		`null`,
		`{}`,
		`{"ok":true}`,
		`{"ok":"true","result":"ok"}`,
		`{"ok":"false","result":"attestation_rejected"}`,
		`{"ok":1,"result":"ok"}`,
		`{"ok":true,"result":"attestation_rejected"}`,
		`{"ok":false,"result":"ok"}`,
		`{"ok":true,"result":"ok","checks":"all of them"}`,
	} {
		t.Run(answer, func(t *testing.T) {
			e := load(t, answering(answer))
			verdict, err := e.Verify(context.Background(), anyRequest, nil)
			if verdict != nil {
				t.Errorf("a verdict: %+v", verdict)
			}
			wantFailure(t, err, "verify")
			// The raw call hands the JSON over as it is: only Verify reads it as a verdict.
			if raw, err := e.Call(context.Background(), "verify", nil); err != nil || string(raw) != answer {
				t.Errorf("Call: %s, %v", raw, err)
			}
		})
	}
}

func TestAnInspectionThatClaimsToBeVerifiedIsAnError(t *testing.T) {
	inspection, err := load(t, answering(`{"provider":"tank","hardware":"tdx","binding":"raw","verified":true,"summary":{},"needs":[]}`)).Inspect(context.Background(), anyRequest, nil)
	if inspection != nil {
		t.Errorf("an inspection: %+v", inspection)
	}
	wantFailure(t, err, "not an inspection")
}

func TestAnAnswerTheHostCannotReadIsAnError(t *testing.T) {
	wantNoAnswer(t, load(t, fake{call: i64Const(5)}.module()), "returned no answer")
	wantNoAnswer(t, load(t, fake{call: i64Const(65530<<32 | 100)}.module()), "outside the engine's memory")
	wantNoAnswer(t, load(t, fake{alloc: []byte{0x41, 0}, call: i64Const(0)}.module()), "out of memory")
	// i32.const 65535: the last byte of the one page.
	wantNoAnswer(t, load(t, fake{alloc: join([]byte{0x41}, sleb(65535)), call: i64Const(0)}.module()), "allocated outside its memory")
}

func TestInputThatCannotBeWrittenAsJSONIsAnError(t *testing.T) {
	// encoding/json refuses these instead of dropping them, so the engine never sees a request
	// that lost an expectation or a limit on the way.
	for _, lost := range []any{make(chan int), math.NaN(), math.Inf(1)} {
		request := map[string]any{"provider": "tank", "evidence": map[string]any{}, "policy": map[string]any{"max_age_seconds": lost}}
		verdict, err := engine(t).Verify(context.Background(), request, nil)
		if verdict != nil {
			t.Errorf("a verdict: %s", verdict.Raw)
		}
		wantFailure(t, err, "cannot be written as JSON")
	}
}

func TestInputThatIsNotACallIsAnErrorAnswerNotACrash(t *testing.T) {
	e, ctx := engine(t), context.Background()
	for _, input := range []any{json.RawMessage(`null`), json.RawMessage(`[]`), "text", map[string]any{"request": anyRequest}} {
		raw, err := e.Call(ctx, "verify", input)
		if err != nil {
			t.Fatal(err)
		}
		answer := parse(t, raw)
		if at(answer, "ok") != false || at(answer, "error", "code") != "unsupported_request" {
			t.Errorf("%v: %s", input, raw)
		}
	}
	raw, err := e.Call(ctx, "no-such-operation", nil)
	if err != nil || at(parse(t, raw), "error", "code") != "unsupported_request" {
		t.Errorf("%s, %v", raw, err)
	}
}

func TestTheTimeComesFromTheHostAndARequestCannotSetIt(t *testing.T) {
	e, ctx := engine(t), context.Background()
	v := vectorNamed(t, "nitro.json", "real-nitro-nonce")
	verdict, err := e.Verify(ctx, v.Request, v.host(t))
	if err != nil || !verdict.OK {
		t.Fatalf("at the vector's time: %+v, %v", verdict, err)
	}
	var request map[string]any
	if err := json.Unmarshal(v.Request, &request); err != nil {
		t.Fatal(err)
	}
	request["now"] = v.host(t).Now
	refused, err := e.Verify(ctx, request, v.host(t))
	if err != nil || refused.OK || refused.Result != "unsupported_request" || refused.Error == nil {
		t.Errorf("a request that carries the time: %+v, %v", refused, err)
	}
}

func TestAGenuineDocumentJudgedAtThisMachinesTimeIsNotOK(t *testing.T) {
	e, ctx := engine(t), context.Background()
	v := vectorNamed(t, "nitro.json", "real-nitro-nonce")
	// No time given: the time is now, and the document's certificates expired years ago.
	for _, host := range []*Host{nil, {}, {Now: 0}} {
		today, err := e.Verify(ctx, v.Request, host)
		if err != nil {
			t.Fatal(err)
		}
		if today.OK || today.Result != "attestation_rejected" || len(today.Checks) != 1 || today.Checks[0].Name != "quote" || today.Checks[0].OK {
			t.Errorf("host %+v: %s", host, today.Raw)
		}
	}
}

func TestHostNowDefaultsToTheClock(t *testing.T) {
	e, ctx := engine(t), context.Background()
	t.Cleanup(func() { clock = time.Now })

	v := vectorNamed(t, "nitro.json", "real-nitro-nonce")
	clock = func() time.Time { return time.Unix(v.host(t).Now, 750_000_000) }
	verdict, err := e.Verify(ctx, v.Request, nil)
	if err != nil || !verdict.OK {
		t.Fatalf("at the vector's time by the clock: %+v, %v", verdict, err)
	}

	// The rest of a host is kept when only the time is defaulted.
	custom := vectorNamed(t, "snp.json", "synthetic-milan-vcek")
	host := custom.host(t)
	if host.Anchors == nil {
		t.Fatal("synthetic-milan-vcek no longer has its own anchors")
	}
	clock = func() time.Time { return time.Unix(host.Now, 0) }
	timeless := &Host{Anchors: host.Anchors}
	verdict, err = e.Verify(ctx, custom.Request, timeless)
	if err != nil {
		t.Fatal(err)
	}
	if wrong := disagreements(custom, parse(t, verdict.Raw)); len(wrong) > 0 || verdict.TrustAnchors != "custom" {
		t.Errorf("%v, trust anchors %q", wrong, verdict.TrustAnchors)
	}
	if timeless.Now != 0 {
		t.Errorf("the caller's host was changed: Now is %d", timeless.Now)
	}
}

func TestInspectReadsWithoutVerifying(t *testing.T) {
	e, ctx := engine(t), context.Background()
	v := vectorNamed(t, "snp.json", "real-milan-inspect")
	inspection, err := e.Inspect(ctx, v.Request, v.host(t))
	if err != nil {
		t.Fatal(err)
	}
	if inspection.Verified || inspection.Hardware != "sev-snp" || inspection.Error != nil || inspection.Summary["version"] != json.Number("2") {
		t.Errorf("%s", inspection.Raw)
	}
	unreadable, err := e.Inspect(ctx, map[string]any{"provider": "nobody", "evidence": map[string]any{}}, nil)
	if err != nil || unreadable.Error == nil || unreadable.Error.Code != "unsupported_request" {
		t.Errorf("%+v, %v", unreadable, err)
	}
}

func TestProvidersListsTheRegistryAndRefusesABadHost(t *testing.T) {
	e, ctx := engine(t), context.Background()
	providers, err := e.Providers(ctx, nil)
	if err != nil || len(providers) < 8 || providers[0].ID != "near" || !providers[0].Builtin {
		t.Fatalf("%+v, %v", providers, err)
	}
	var registered struct {
		Host Host `json:"host"`
	}
	if err := json.Unmarshal(vectorNamed(t, "providers.json", "registered-provider-listed").Input, &registered); err != nil {
		t.Fatal(err)
	}
	providers, err = e.Providers(ctx, &registered.Host)
	if last := providers[len(providers)-1]; err != nil || last.ID != "acme-cloud" || last.Builtin {
		t.Fatalf("%+v, %v", providers, err)
	}
	// A host cannot take a built-in id: the engine's own reason is the error.
	registered.Host.Providers.([]any)[0].(map[string]any)["id"] = "near"
	refused, err := e.Providers(ctx, &registered.Host)
	if refused != nil {
		t.Errorf("a list: %+v", refused)
	}
	wantFailure(t, err, "providers", "near")
}

func TestCallReachesTheOtherOperations(t *testing.T) {
	e, ctx := engine(t), context.Background()
	raw, err := e.Call(ctx, "version", nil)
	if err != nil {
		t.Fatal(err)
	}
	if version := parse(t, raw); at(version, "engine", "name") != "tee-attest-core" || shown(at(version, "hardware")) != `["tdx","sev-snp","nitro"]` {
		t.Errorf("%s", raw)
	}
	v := vectorNamed(t, "bindings.json", "exporter-tls-aes-256-gcm-sha384-channel-binding")
	raw, err = e.Call(ctx, "tls13_exporter", v.input())
	if err != nil || shown(parse(t, raw)) != shown(v.Expect["value"]) {
		t.Errorf("%s, %v", raw, err)
	}
}

func TestAContextThatHasEndedGetsNoCall(t *testing.T) {
	e := engine(t)
	v := vectorNamed(t, "nitro.json", "real-nitro-nonce")
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	verdict, err := e.Verify(ended, v.Request, v.host(t))
	if verdict != nil {
		t.Fatalf("a verdict: %+v", verdict)
	}
	wantFailure(t, err, "the context ended before the call")
	if !errors.Is(err, context.Canceled) {
		t.Errorf("the error does not carry the context's: %v", err)
	}
	verdict, err = e.Verify(context.Background(), v.Request, v.host(t))
	if err != nil || !verdict.OK {
		t.Errorf("the next caller: %+v, %v", verdict, err)
	}
}

func TestOneEngineServesManyGoroutines(t *testing.T) {
	e, ctx := engine(t), context.Background()
	vectors := loadVectors(t, "bindings.json")
	var wait sync.WaitGroup
	for worker := range 8 {
		wait.Go(func() {
			for i := range 12 {
				v := vectors[(worker*5+i)%len(vectors)]
				raw, err := e.Call(ctx, v.op(), v.input())
				if err != nil {
					t.Errorf("%s: %v", v.Name, err)
					continue
				}
				var answer any
				if err := decode("test", raw, &answer); err != nil {
					t.Errorf("%s: %v", v.Name, err)
					continue
				}
				if wrong := disagreements(v, answer); len(wrong) > 0 {
					t.Errorf("%s: %v", v.Name, wrong)
				}
			}
		})
	}
	wait.Wait()
}

func TestAClosedEngineAnswersNothing(t *testing.T) {
	wasm, err := os.ReadFile(wasmPath)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	e, err := New(ctx, wasm)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Call(ctx, "version", nil); err != nil {
		t.Fatal(err)
	}
	if err := e.Close(ctx); err != nil {
		t.Fatal(err)
	}
	wantNoAnswer(t, e, "the engine is closed")
}

func TestAWorkloadDigestThatIsNotADigestIsAnError(t *testing.T) {
	compute := func(value string) (string, error) {
		return load(t, answering(`{"value":`+value+`}`)).ComputeWorkloadDigest(context.Background(), map[string]any{})
	}
	good := strings.Repeat("0a", 32)
	if digest, err := compute(strconv.Quote(good)); err != nil || digest != good {
		t.Fatalf("a digest: %q, %v", digest, err)
	}
	for _, value := range []string{
		`""`, `null`, `7`, `["` + good + `"]`,
		`"` + good[1:] + `"`, `"` + good + `0"`, `"` + strings.ToUpper(good) + `"`, `"0x` + good + `"`, `"` + good + `\n"`, `"` + strings.Repeat("zz", 32) + `"`,
	} {
		t.Run(value, func(t *testing.T) {
			digest, err := compute(value)
			if digest != "" {
				t.Errorf("a digest: %q", digest)
			}
			wantFailure(t, err, "workload_digest")
		})
	}
	if digest, err := load(t, answering(`{}`)).ComputeWorkloadDigest(context.Background(), map[string]any{}); err == nil {
		t.Errorf("an answer without a value gave %q", digest)
	}
}
