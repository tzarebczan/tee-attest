package universal

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
)

// The shared universal vectors (spec/vectors/universal) and how an answer is held against
// one: a port of wasm/test/vector-check.js.

const (
	wasmPath   = "../../wasm/pkg/tee_attest.wasm"
	vectorsDir = "../../spec/vectors/universal/"
)

// vectorFiles is each file and the least number of vectors it must hold, so an emptied file
// cannot pass.
var vectorFiles = []struct {
	name    string
	atLeast int
}{{"snp.json", 74}, {"nitro.json", 58}, {"tdx.json", 31}, {"bindings.json", 39}, {"providers.json", 42}, {"workload.json", 132}}

var errorResults = []string{"evidence_malformed", "unsupported_request", "verifier_unavailable"}

type vector struct {
	Name    string          `json:"name"`
	Op      string          `json:"op"`
	Request json.RawMessage `json:"request"`
	Host    json.RawMessage `json:"host"`
	Input   json.RawMessage `json:"input"`
	Expect  map[string]any  `json:"expect"`
}

func (v vector) op() string {
	if v.Op == "" {
		return "verify"
	}
	return v.Op
}

func (v vector) input() any {
	if v.Input != nil {
		return v.Input
	}
	input := map[string]json.RawMessage{}
	if v.Request != nil {
		input["request"] = v.Request
	}
	if v.Host != nil {
		input["host"] = v.Host
	}
	return input
}

func (v vector) result() string {
	result, _ := v.Expect["result"].(string)
	return result
}

// host is the vector's host as the typed API takes it. An unknown field fails: a host field
// the vectors use and Host lacks would otherwise be dropped without a word.
func (v vector) host(t *testing.T) *Host {
	t.Helper()
	if v.Host == nil {
		return nil
	}
	decoder := json.NewDecoder(bytes.NewReader(v.Host))
	decoder.UseNumber()
	decoder.DisallowUnknownFields()
	var host Host
	if err := decoder.Decode(&host); err != nil {
		t.Fatalf("%s: host: %v", v.Name, err)
	}
	return &host
}

// parse reads JSON into plain values. Numbers stay json.Number, so 1 and 1.0 and "1" differ.
func parse(t *testing.T, raw []byte) any {
	t.Helper()
	var value any
	if err := decode("test", raw, &value); err != nil {
		t.Fatal(err)
	}
	return value
}

// throughJSON is what a typed answer says once written back as JSON.
func throughJSON(t *testing.T, typed any) any {
	t.Helper()
	raw, err := json.Marshal(typed)
	if err != nil {
		t.Fatal(err)
	}
	return parse(t, raw)
}

func loadVectors(t *testing.T, file string) []vector {
	t.Helper()
	raw, err := os.ReadFile(vectorsDir + file)
	if err != nil {
		t.Fatal(err)
	}
	var loaded struct {
		Vectors []vector `json:"vectors"`
	}
	if err := decode("test", raw, &loaded); err != nil {
		t.Fatal(err)
	}
	for _, known := range vectorFiles {
		if known.name == file && len(loaded.Vectors) < known.atLeast {
			t.Fatalf("%s has %d vectors, expected at least %d", file, len(loaded.Vectors), known.atLeast)
		}
	}
	return loaded.Vectors
}

func vectorNamed(t *testing.T, file, name string) vector {
	t.Helper()
	for _, v := range loadVectors(t, file) {
		if v.Name == name {
			return v
		}
	}
	t.Fatalf("%s has no vector %s", file, name)
	return vector{}
}

// absent is a key that is not there. JSON null is a value and must not be taken for it.
type absent struct{}

func at(value any, path ...string) any {
	for _, key := range path {
		object, ok := value.(map[string]any)
		if !ok {
			return absent{}
		}
		if value, ok = object[key]; !ok {
			return absent{}
		}
	}
	return value
}

// shown writes a value so that equal JSON values, and only those, read the same: encoding/json
// sorts the keys of a map, and a json.Number is written as the engine or the vector wrote it.
func shown(value any) string {
	if _, missing := value.(absent); missing {
		return "nothing"
	}
	text, err := json.Marshal(value)
	if err != nil {
		return "unprintable: " + err.Error()
	}
	return string(text)
}

func outcome(check any) string {
	ok, _ := at(check, "ok").(bool)
	optional, _ := at(check, "optional").(bool)
	switch {
	case ok:
		return "pass"
	case optional:
		return "optional"
	}
	return "fail"
}

// disagreements is what answer got wrong for this vector, as text. Empty when it is what the
// vector demands.
func disagreements(v vector, answer any) []string {
	expect := v.Expect
	var wrong []string
	differ := func(what string, got, want any) {
		if shown(got) != shown(want) {
			wrong = append(wrong, fmt.Sprintf("%s: want %s, got %s", what, shown(want), shown(got)))
		}
	}
	object := func(key string) map[string]any {
		value, _ := expect[key].(map[string]any)
		return value
	}
	named := func(keys ...string) {
		for _, key := range keys {
			if want, ok := expect[key]; ok {
				differ(key, at(answer, key), want)
			}
		}
	}
	switch op := v.op(); {
	case op == "verify":
		differ("result", at(answer, "result"), expect["result"])
		differ("ok", at(answer, "ok"), v.result() == "ok")
		if want := expect["checks"]; want != nil {
			got := []any{}
			checks, _ := at(answer, "checks").([]any)
			for _, check := range checks {
				got = append(got, []any{at(check, "name"), outcome(check)})
			}
			differ("checks", got, want)
		}
		named("hardware", "binding", "trust_anchors", "workload_digest")
		if at(answer, "ok") != true {
			differ("workload_digest of a verdict that is not ok", at(answer, "workload_digest"), absent{})
		}
		for key, want := range object("facts") {
			differ("facts."+key, at(answer, "facts", key), want)
		}
		for key, want := range object("measurements") {
			differ("measurements."+key, at(answer, "measurements", key), want)
		}
		if want := expect["needs"]; want != nil {
			differ("needs", at(answer, "error", "needs"), want)
		}
		if slices.Contains(errorResults, v.result()) {
			differ("error.code", at(answer, "error", "code"), expect["result"])
			differ("checks of an error", at(answer, "checks"), []any{})
		} else {
			differ("error", at(answer, "error"), absent{})
		}
	case op == "inspect" && v.result() == "ok":
		differ("verified", at(answer, "verified"), false)
		named("hardware", "binding")
		for key, want := range object("facts") {
			differ("summary."+key, at(answer, "summary", key), want)
		}
		if want := expect["needs"]; want != nil {
			differ("needs", at(answer, "needs"), want)
		}
	case v.result() == "ok":
		want, ok := expect["value"]
		if !ok {
			want = absent{}
		}
		differ("value", answer, want)
	default:
		differ("error.code", at(answer, "error", "code"), expect["result"])
	}
	return wrong
}

func reports(wrong []string, what string) bool {
	return slices.ContainsFunc(wrong, func(line string) bool { return strings.HasPrefix(line, what) })
}

var theEngine = sync.OnceValues(func() (*Engine, error) {
	wasm, err := os.ReadFile(wasmPath)
	if err != nil {
		return nil, err
	}
	return New(context.Background(), wasm)
})

// engine is the real engine, compiled once for all tests.
func engine(t *testing.T) *Engine {
	t.Helper()
	e, err := theEngine()
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestEveryVectorGetsTheVerdictTheSpecDemands(t *testing.T) {
	e, ctx := engine(t), context.Background()
	for _, file := range vectorFiles {
		t.Run(file.name, func(t *testing.T) {
			for _, v := range loadVectors(t, file.name) {
				raw, err := e.Call(ctx, v.op(), v.input())
				if err != nil {
					t.Errorf("%s: %v", v.Name, err)
					continue
				}
				if wrong := disagreements(v, parse(t, raw)); len(wrong) > 0 {
					t.Errorf("%s:\n    %s", v.Name, strings.Join(wrong, "\n    "))
				}
			}
		})
	}
}

// The typed methods must say what the raw call says: a field that Verdict, Inspection or
// Provider dropped or changed would show here.
func TestTheTypedMethodsAgreeWithTheVectors(t *testing.T) {
	e, ctx := engine(t), context.Background()
	rejected := 0
	for _, file := range vectorFiles {
		for _, v := range loadVectors(t, file.name) {
			var answer any
			switch v.op() {
			case "verify":
				verdict, err := e.Verify(ctx, v.Request, v.host(t))
				if err != nil {
					t.Errorf("%s: %v", v.Name, err)
					continue
				}
				if verdict.OK != (v.result() == "ok") || verdict.Result != v.result() {
					t.Errorf("%s: OK %v and Result %q, want result %q", v.Name, verdict.OK, verdict.Result, v.result())
				}
				if !verdict.OK {
					rejected++
				}
				if wrong := disagreements(v, parse(t, verdict.Raw)); len(wrong) > 0 {
					t.Errorf("%s: Raw:\n    %s", v.Name, strings.Join(wrong, "\n    "))
				}
				answer = throughJSON(t, verdict)
			case "inspect":
				inspection, err := e.Inspect(ctx, v.Request, v.host(t))
				if err != nil {
					t.Errorf("%s: %v", v.Name, err)
					continue
				}
				answer = throughJSON(t, inspection)
			case "providers":
				var input struct {
					Host *Host `json:"host"`
				}
				if err := json.Unmarshal(v.Input, &input); err != nil {
					t.Fatal(err)
				}
				providers, err := e.Providers(ctx, input.Host)
				if err != nil {
					t.Errorf("%s: %v", v.Name, err)
					continue
				}
				answer = throughJSON(t, map[string]any{"providers": providers})
			default:
				continue
			}
			if wrong := disagreements(v, answer); len(wrong) > 0 {
				t.Errorf("%s:\n    %s", v.Name, strings.Join(wrong, "\n    "))
			}
		}
	}
	if rejected < 120 {
		t.Errorf("only %d failing vectors", rejected)
	}
}

func TestTheHarnessReportsAWrongExpectation(t *testing.T) {
	e, ctx := engine(t), context.Background()
	v := vectorNamed(t, "snp.json", "real-milan-vcek")
	raw, err := e.Call(ctx, "verify", v.input())
	if err != nil {
		t.Fatal(err)
	}
	if wrong := disagreements(v, parse(t, raw)); len(wrong) > 0 {
		t.Fatalf("the genuine vector: %v", wrong)
	}
	v.Expect["result"] = "attestation_rejected"
	if wrong := disagreements(v, parse(t, raw)); !reports(wrong, "result:") || !reports(wrong, "ok:") {
		t.Errorf("a wrong result was not reported: %v", wrong)
	}

	tampered := vectorNamed(t, "nitro.json", "real-nitro-tampered-payload")
	tampered.Expect["checks"] = []any{[]any{"quote", "pass"}}
	raw, err = e.Call(ctx, "verify", tampered.input())
	if err != nil {
		t.Fatal(err)
	}
	if wrong := disagreements(tampered, parse(t, raw)); !reports(wrong, "checks:") {
		t.Errorf("a wrong check was not reported: %v", wrong)
	}
}

func TestTheHarnessReportsAWorkloadDigestInAVerdictThatIsNotOK(t *testing.T) {
	v := vectorNamed(t, "workload.json", "browser-tee-tampered-layer")
	raw, err := engine(t).Call(context.Background(), "verify", v.input())
	if err != nil {
		t.Fatal(err)
	}
	answer := parse(t, raw).(map[string]any)
	if wrong := disagreements(v, answer); len(wrong) > 0 {
		t.Fatalf("the vector: %v", wrong)
	}
	for _, exposed := range []any{strings.Repeat("ab", 32), "", nil} {
		answer["workload_digest"] = exposed
		if wrong := disagreements(v, answer); !reports(wrong, "workload_digest of a verdict that is not ok:") {
			t.Errorf("%v was not reported: %v", exposed, wrong)
		}
	}
}

func TestTheHarnessTellsJSONValuesApart(t *testing.T) {
	e, ctx := engine(t), context.Background()
	v := vectorNamed(t, "snp.json", "real-milan-vcek")
	raw, err := e.Call(ctx, "verify", v.input())
	if err != nil {
		t.Fatal(err)
	}
	// edited is the answer in raw with one change made to it.
	edited := func(edit func(answer, facts map[string]any)) any {
		t.Helper()
		answer := parse(t, raw).(map[string]any)
		edit(answer, answer["facts"].(map[string]any))
		return answer
	}
	for what, answer := range map[string]any{
		"ok:":              edited(func(answer, _ map[string]any) { answer["ok"] = json.Number("1") }),
		"error:":           edited(func(answer, _ map[string]any) { answer["error"] = nil }),
		"checks:":          edited(func(answer, _ map[string]any) { answer["checks"] = answer["checks"].([]any)[1:] }),
		"trust_anchors:":   edited(func(answer, _ map[string]any) { answer["trust_anchors"] = "custom" }),
		"facts.vmpl:":      edited(func(_, facts map[string]any) { facts["vmpl"] = "0" }),
		"facts.guest_svn:": edited(func(_, facts map[string]any) { facts["guest_svn"] = json.Number("0.0") }),
		"facts.reported_tcb:": edited(func(_, facts map[string]any) {
			facts["reported_tcb"].(map[string]any)["microcode"] = json.Number("116")
		}),
	} {
		if wrong := disagreements(v, answer); !reports(wrong, what) {
			t.Errorf("%s not reported: %v", what, wrong)
		}
	}

	// A fact the vector wants null must be there and null: a missing key is not the same.
	null := vectorNamed(t, "nitro.json", "real-nitro-nonce")
	if want, ok := null.Expect["facts"].(map[string]any)["public_key"]; !ok || want != nil {
		t.Fatalf("real-nitro-nonce no longer wants a null public_key")
	}
	raw, err = e.Call(ctx, "verify", null.input())
	if err != nil {
		t.Fatal(err)
	}
	if wrong := disagreements(null, parse(t, raw)); len(wrong) > 0 {
		t.Fatalf("the genuine vector: %v", wrong)
	}
	missing := edited(func(_, facts map[string]any) { delete(facts, "public_key") })
	if wrong := disagreements(null, missing); !reports(wrong, "facts.public_key:") {
		t.Errorf("a missing fact was taken for null: %v", wrong)
	}
}

func TestComputeWorkloadDigestMatchesTheVectorsAndRefusesAMalformedManifest(t *testing.T) {
	e := engine(t)
	v := vectorNamed(t, "workload.json", "digest-fixed-value")
	var input struct {
		Manifest map[string]any `json:"manifest"`
	}
	if err := json.Unmarshal(v.Input, &input); err != nil {
		t.Fatal(err)
	}
	digest, err := e.ComputeWorkloadDigest(context.Background(), input.Manifest)
	if want := at(v.Expect, "value", "value"); err != nil || digest != want {
		t.Fatalf("want %v, got %q, %v", want, digest, err)
	}
	input.Manifest["layers"] = []any{}
	if digest, err := e.ComputeWorkloadDigest(context.Background(), input.Manifest); err == nil {
		t.Fatalf("a manifest without layers has the digest %q", digest)
	}
}
