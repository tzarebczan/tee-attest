// Package universal verifies Intel TDX, AMD SEV-SNP and AWS Nitro evidence from any provider
// with the tee-attest engine (spec/UNIVERSAL.md).
//
// The engine is one WebAssembly module, the same one every other surface runs, hosted here
// with wazero (pure Go, no cgo). The module has no imports: it cannot open a connection, read
// a clock or touch a file. The time comes from this package (Host.Now, by default this
// machine's clock) and never from a request.
//
// The module file is not part of this Go module. Read wasm/pkg/tee_attest.wasm from a
// checkout of the repository, or embed your own copy, and hand the bytes to New. The module is
// the verifier: load it only from a place you trust as much as this package.
//
// A verdict is the engine's answer and nothing else. When the engine cannot answer (the
// module cannot be loaded, it traps, its answer is not JSON) a call returns an *Error and no
// verdict. Nothing here ever makes a verdict of its own.
package universal

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
)

// Error says the engine could not answer. It is never a verdict: treat it as "not verified".
type Error struct {
	// Op is the operation that failed, or "load" for New.
	Op      string
	Message string
	// Err is the cause when there is one, for example the trap.
	Err error
}

func (e *Error) Error() string {
	if e.Err != nil {
		return fmt.Sprintf("universal: %s: %s: %v", e.Op, e.Message, e.Err)
	}
	return fmt.Sprintf("universal: %s: %s", e.Op, e.Message)
}

func (e *Error) Unwrap() error { return e.Err }

// Host is the embedding application's part of a call (UNIVERSAL §2.2). Nothing in it can come
// from a request.
type Host struct {
	// Now is the time to judge at, in Unix seconds. Zero means this machine's clock.
	Now int64 `json:"now"`
	// Anchors replaces the production trust roots. A verdict then says trust_anchors "custom".
	Anchors any `json:"anchors,omitempty"`
	// Providers registers providers next to the built-in ones (UNIVERSAL §9.3).
	Providers any `json:"providers,omitempty"`
}

var clock = time.Now

func (h *Host) at() Host {
	var at Host
	if h != nil {
		at = *h
	}
	if at.Now == 0 {
		at.Now = clock().Unix()
	}
	return at
}

// Check is one named check of a verdict (UNIVERSAL §3.1). Detail is for people.
type Check struct {
	Name     string `json:"name"`
	OK       bool   `json:"ok"`
	Optional bool   `json:"optional"`
	Detail   string `json:"detail"`
}

// AnswerError is why a request could not be judged at all. Needs lists the vendor collateral
// to fetch when the code is verifier_unavailable.
type AnswerError struct {
	Code    string           `json:"code"`
	Message string           `json:"message"`
	Needs   []map[string]any `json:"needs,omitempty"`
}

// EngineInfo names the engine that answered.
type EngineInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// Verdict is the engine's answer to verify (UNIVERSAL §3). Act on OK.
type Verdict struct {
	// OK is true only when every check that is not optional passed.
	OK bool `json:"ok"`
	// Result is ok, attestation_rejected, measurements_changed, workload_digest_missing,
	// workload_digest_mismatch, or the code of Error.
	Result       string  `json:"result"`
	Provider     string  `json:"provider"`
	Hardware     string  `json:"hardware,omitempty"`
	Binding      string  `json:"binding,omitempty"`
	TrustAnchors string  `json:"trust_anchors"`
	Checks       []Check `json:"checks"`
	// Facts is what the verified evidence says. Numbers are json.Number.
	Facts        map[string]any    `json:"facts"`
	Measurements map[string]string `json:"measurements"`
	// WorkloadDigest is the workload the evidence is bound to and the caller pinned. Set only when OK.
	WorkloadDigest string       `json:"workload_digest,omitempty"`
	Error          *AnswerError `json:"error,omitempty"`
	Engine         EngineInfo   `json:"engine"`
	// Raw is the answer as the engine wrote it.
	Raw json.RawMessage `json:"-"`
}

// Inspection is what evidence says before anything is verified, and what a verification still
// needs. Never a basis for trust: Verified is always false. Evidence that cannot be read comes
// back with Error set.
type Inspection struct {
	Provider string           `json:"provider"`
	Hardware string           `json:"hardware"`
	Binding  string           `json:"binding"`
	Verified bool             `json:"verified"`
	Summary  map[string]any   `json:"summary"`
	Needs    []map[string]any `json:"needs"`
	Error    *AnswerError     `json:"error,omitempty"`
	Raw      json.RawMessage  `json:"-"`
}

// Provider is one entry of the registry (UNIVERSAL §9).
type Provider struct {
	ID       string   `json:"id"`
	Title    string   `json:"title"`
	Status   string   `json:"status"`
	Hardware []string `json:"hardware"`
	Evidence string   `json:"evidence"`
	Bindings []string `json:"bindings"`
	Gaps     []string `json:"gaps"`
	Builtin  bool     `json:"builtin"`
}

// Engine is the compiled module and one instance of it. The instance is replaced after any
// failure.
//
// An Engine is safe for concurrent use: a mutex lets one call run at a time. For verification
// in parallel make one Engine per worker.
//
// A call that has started runs to its end. A context that has already ended gets an error
// and no call.
type Engine struct {
	mu       sync.Mutex
	runtime  wazero.Runtime
	compiled wazero.CompiledModule
	// instance is nil before the first call, after a failure and after Close.
	instance api.Module
	closed   bool
}

// New compiles the module in wasmBytes and refuses it unless it is the engine: no imports,
// and no exports but its memory and three functions.
func New(ctx context.Context, wasmBytes []byte) (*Engine, error) {
	// wazero's WithCloseOnContextDone would stop a running call when its context ends. It is
	// left off: it made the shared vectors take three times as long.
	runtime := wazero.NewRuntime(ctx)
	compiled, err := runtime.CompileModule(ctx, wasmBytes)
	if err == nil {
		err = refuseUnlessEngine(wasmBytes, compiled)
	}
	if err != nil {
		_ = runtime.Close(ctx)
		return nil, &Error{Op: "load", Message: "the engine module was refused", Err: err}
	}
	return &Engine{runtime: runtime, compiled: compiled}, nil
}

// Close releases the engine. Calls after it return an *Error.
func (e *Engine) Close(ctx context.Context) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.closed = true
	e.instance = nil
	return e.runtime.Close(ctx)
}

// Call makes one call with a JSON value in and the engine's JSON answer out. op is verify,
// inspect, providers, tls13_exporter or version. A nil input is sent as {}.
func (e *Engine) Call(ctx context.Context, op string, input any) (json.RawMessage, error) {
	encoded := []byte("{}")
	if input != nil {
		var err error
		if encoded, err = json.Marshal(input); err != nil {
			return nil, &Error{Op: op, Message: "the input cannot be written as JSON", Err: err}
		}
	}
	if uint64(len(op)) > math.MaxUint32 || uint64(len(encoded)) > math.MaxUint32 {
		return nil, &Error{Op: op, Message: "the input is too large for the engine"}
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return nil, &Error{Op: op, Message: "the engine is closed"}
	}
	if err := ctx.Err(); err != nil {
		return nil, &Error{Op: op, Message: "the context ended before the call", Err: err}
	}
	// The engine holds no instance while a call runs, so a call that does not end well, however
	// it ends, cannot leave its instance behind for the next one.
	instance := e.instance
	e.instance = nil
	if instance == nil {
		var err error
		instance, err = e.runtime.InstantiateModule(ctx, e.compiled, wazero.NewModuleConfig().WithName("").WithStartFunctions())
		if err != nil {
			return nil, &Error{Op: op, Message: "the engine could not be started", Err: err}
		}
	}
	answer, err := exchange(ctx, instance, op, encoded)
	if err != nil {
		// A trap leaves the instance in an unknown state: drop it.
		_ = instance.Close(context.WithoutCancel(ctx))
		return nil, &Error{Op: op, Message: "the engine failed", Err: err}
	}
	e.instance = instance
	return answer, nil
}

// exchange writes op and input into the instance, calls it and copies the answer out.
func exchange(ctx context.Context, instance api.Module, op string, input []byte) ([]byte, error) {
	memory := instance.ExportedMemory(exportMemory)
	alloc, free, call := instance.ExportedFunction(exportAlloc), instance.ExportedFunction(exportFree), instance.ExportedFunction(exportCall)

	place := func(data []byte) (uint64, error) {
		got, err := alloc.Call(ctx, uint64(len(data)))
		if err != nil {
			return 0, err
		}
		at := uint32(got[0])
		if at == 0 {
			return 0, errors.New("out of memory")
		}
		if !memory.Write(at, data) {
			return 0, errors.New("the engine allocated outside its memory")
		}
		return uint64(at), nil
	}
	opAt, err := place([]byte(op))
	if err != nil {
		return nil, err
	}
	inputAt, err := place(input)
	if err != nil {
		return nil, err
	}
	got, err := call.Call(ctx, opAt, uint64(len(op)), inputAt, uint64(len(input)))
	if err != nil {
		return nil, err
	}
	if _, err := free.Call(ctx, opAt, uint64(len(op))); err != nil {
		return nil, err
	}
	if _, err := free.Call(ctx, inputAt, uint64(len(input))); err != nil {
		return nil, err
	}
	at, length := uint32(got[0]>>32), uint32(got[0])
	if at == 0 {
		return nil, errors.New("the engine returned no answer")
	}
	view, ok := memory.Read(at, length)
	if !ok {
		return nil, errors.New("the answer lies outside the engine's memory")
	}
	// Read gives a view of the engine's memory, which the free below hands back to it.
	answer := bytes.Clone(view)
	if _, err := free.Call(ctx, uint64(at), uint64(length)); err != nil {
		return nil, err
	}
	if !utf8.Valid(answer) || !json.Valid(answer) {
		return nil, errors.New("the answer is not JSON")
	}
	return answer, nil
}

// decode reads raw, which Call has found to be one JSON value, into v. Numbers that land in
// an any stay json.Number.
func decode(op string, raw json.RawMessage, v any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(v); err != nil {
		return &Error{Op: op, Message: "the engine's answer is not what " + op + " answers", Err: err}
	}
	return nil
}

type requestAndHost struct {
	Request any  `json:"request"`
	Host    Host `json:"host"`
}

// Verify verifies evidence and returns the verdict. request is the JSON of UNIVERSAL §2.1: a
// map, a struct or a json.RawMessage. A nil host, or one whose Now is zero, is judged at this
// machine's time.
//
// Bad evidence and a bad request are not errors: they are verdicts whose OK is false. An
// error means the engine could not answer, and then there is no verdict.
func (e *Engine) Verify(ctx context.Context, request any, host *Host) (*Verdict, error) {
	raw, err := e.Call(ctx, "verify", requestAndHost{request, host.at()})
	if err != nil {
		return nil, err
	}
	var verdict Verdict
	if err := decode("verify", raw, &verdict); err != nil {
		return nil, err
	}
	if verdict.Result == "" || verdict.OK != (verdict.Result == "ok") {
		return nil, &Error{Op: "verify", Message: "the engine's answer is not a verdict"}
	}
	verdict.Raw = raw
	return &verdict, nil
}

// Inspect reads evidence without verifying it and lists the collateral a verification needs.
func (e *Engine) Inspect(ctx context.Context, request any, host *Host) (*Inspection, error) {
	raw, err := e.Call(ctx, "inspect", requestAndHost{request, host.at()})
	if err != nil {
		return nil, err
	}
	var inspection Inspection
	if err := decode("inspect", raw, &inspection); err != nil {
		return nil, err
	}
	if inspection.Verified {
		return nil, &Error{Op: "inspect", Message: "the engine's answer is not an inspection"}
	}
	inspection.Raw = raw
	return &inspection, nil
}

// Providers lists the providers the engine knows, with the host's own after them. A host the
// engine refuses is an error.
func (e *Engine) Providers(ctx context.Context, host *Host) ([]Provider, error) {
	var input any
	if host != nil {
		input = struct {
			Host Host `json:"host"`
		}{host.at()}
	}
	raw, err := e.Call(ctx, "providers", input)
	if err != nil {
		return nil, err
	}
	var answer struct {
		Providers []Provider   `json:"providers"`
		Error     *AnswerError `json:"error"`
	}
	if err := decode("providers", raw, &answer); err != nil {
		return nil, err
	}
	if answer.Error != nil {
		return nil, &Error{Op: "providers", Message: answer.Error.Message}
	}
	if answer.Providers == nil {
		return nil, &Error{Op: "providers", Message: "the engine's answer has no list"}
	}
	return answer.Providers, nil
}

// workloadDigestPattern is how a workload digest is written (UNIVERSAL §8.3).
var workloadDigestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ComputeWorkloadDigest gives the digest of a workload/v1 manifest (UNIVERSAL §8.3): what a
// guest binds into its evidence and a caller pins. manifest is its JSON: a map, a struct or a
// json.RawMessage. A malformed manifest is an error.
func (e *Engine) ComputeWorkloadDigest(ctx context.Context, manifest any) (string, error) {
	raw, err := e.Call(ctx, "workload_digest", map[string]any{"manifest": manifest})
	if err != nil {
		return "", err
	}
	var answer struct {
		Value string       `json:"value"`
		Error *AnswerError `json:"error"`
	}
	if err := decode("workload_digest", raw, &answer); err != nil {
		return "", err
	}
	if answer.Error != nil {
		return "", &Error{Op: "workload_digest", Message: answer.Error.Message}
	}
	if !workloadDigestPattern.MatchString(answer.Value) {
		return "", &Error{Op: "workload_digest", Message: "the engine's answer is not a digest of 64 lowercase hex characters"}
	}
	return answer.Value, nil
}
