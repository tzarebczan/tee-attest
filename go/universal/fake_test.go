package universal

import "encoding/binary"

// Modules that look like the engine and are not, written as bytes: wazero reads no text format.

const (
	i32 = 0x7f
	i64 = 0x7e

	// answerAt is where a fake module keeps the answer it gives.
	answerAt = 2048
)

func join(parts ...[]byte) []byte {
	var out []byte
	for _, part := range parts {
		out = append(out, part...)
	}
	return out
}

func uleb(n uint64) []byte { return binary.AppendUvarint(nil, n) }

// sleb is the signed LEB128 that i32.const and i64.const take.
func sleb(n int64) []byte {
	var out []byte
	for {
		low := byte(n & 0x7f)
		n >>= 7
		if (n == 0 && low&0x40 == 0) || (n == -1 && low&0x40 != 0) {
			return append(out, low)
		}
		out = append(out, low|0x80)
	}
}

func named(text string) []byte { return join(uleb(uint64(len(text))), []byte(text)) }

func section(id byte, body []byte) []byte { return join([]byte{id}, uleb(uint64(len(body))), body) }

func vec(items ...[]byte) []byte { return join(uleb(uint64(len(items))), join(items...)) }

func function(params, results []byte) []byte {
	return join([]byte{0x60}, uleb(uint64(len(params))), params, uleb(uint64(len(results))), results)
}

func body(instructions []byte) []byte {
	code := join([]byte{0}, instructions, []byte{0x0b})
	return join(uleb(uint64(len(code))), code)
}

func i64Const(n int64) []byte { return join([]byte{0x42}, sleb(n)) }

// answerOf is the packed result that points at n bytes at answerAt.
func answerOf(n int) int64 { return answerAt<<32 | int64(n) }

var (
	importFunction = []byte{0x00, 3}
	importTable    = []byte{0x01, 0x70, 0x00, 1}
	importMemory   = []byte{0x02, 0x00, 1}
	importGlobal   = []byte{0x03, i32, 0x00}
)

// fake is a module with the engine's four exports. The zero value answers nothing useful: its
// tee_attest_call must be given.
type fake struct {
	// imported is the kind and type of one import, "env" "x".
	imported []byte
	// counter adds a mutable i32 global, index 0, that starts at zero.
	counter bool
	// extra is one more export: its name, kind and index.
	extra []byte
	// alloc is the body of tee_attest_alloc. Left out, it answers 1024.
	alloc []byte
	// call is the body of tee_attest_call, and callResult its result type (i64 when left out).
	call       []byte
	callResult byte
	// data is written at answerAt.
	data []byte
}

func (f fake) module() []byte {
	callResult := f.callResult
	if callResult == 0 {
		callResult = i64
	}
	alloc := f.alloc
	if alloc == nil {
		alloc = join([]byte{0x41}, sleb(1024))
	}
	// An imported function takes index 0 and moves the module's own up by one.
	var shift byte
	if len(f.imported) > 0 && f.imported[0] == 0x00 {
		shift = 1
	}

	out := []byte{0, 'a', 's', 'm', 1, 0, 0, 0}
	out = append(out, section(1, vec(
		function([]byte{i32}, []byte{i32}),
		function([]byte{i32, i32}, nil),
		function([]byte{i32, i32, i32, i32}, []byte{callResult}),
		function(nil, []byte{i64}),
	))...)
	if f.imported != nil {
		out = append(out, section(2, vec(join(named("env"), named("x"), f.imported)))...)
	}
	out = append(out, section(3, vec([]byte{0}, []byte{1}, []byte{2}))...)
	if f.imported == nil || f.imported[0] != 0x02 {
		out = append(out, section(5, vec([]byte{0x00, 1}))...)
	}
	if f.counter {
		out = append(out, section(6, vec([]byte{i32, 0x01, 0x41, 0, 0x0b}))...)
	}
	exports := [][]byte{
		join(named(exportMemory), []byte{kindMemory, 0}),
		join(named(exportAlloc), []byte{kindFunction, shift}),
		join(named(exportFree), []byte{kindFunction, shift + 1}),
		join(named(exportCall), []byte{kindFunction, shift + 2}),
	}
	if f.extra != nil {
		exports = append(exports, f.extra)
	}
	out = append(out, section(7, vec(exports...))...)
	out = append(out, section(10, vec(body(alloc), body(nil), body(f.call)))...)
	if f.data != nil {
		segment := join([]byte{0x00, 0x41}, sleb(answerAt), []byte{0x0b}, uleb(uint64(len(f.data))), f.data)
		out = append(out, section(11, vec(segment))...)
	}
	return out
}

// answering is a fake whose every answer is text.
func answering(text string) []byte {
	return fake{call: i64Const(answerOf(len(text))), data: []byte(text)}.module()
}

// trapOnce is a fake whose instances trap on their first call and would call the evidence
// good on their second.
func trapOnce() []byte {
	verdict := `{"ok":true,"result":"ok"}`
	return fake{
		counter: true,
		// global.get 0; if; i64.const answer; return; end; i32.const 1; global.set 0; unreachable
		call: join([]byte{0x23, 0, 0x04, 0x40}, i64Const(answerOf(len(verdict))), []byte{0x0f, 0x0b, 0x41, 1, 0x24, 0, 0x00}),
		data: []byte(verdict),
	}.module()
}

// trappingModule is `trappingModule` of wasm/test/vector-check.js, byte for byte:
//
//	(module (memory (export "memory") 1)
//	  (func (export "tee_attest_alloc") (param i32) (result i32) i32.const 1024)
//	  (func (export "tee_attest_free") (param i32 i32))
//	  (func (export "tee_attest_call") (param i32 i32 i32 i32) (result i64) unreachable))
func trappingModule() []byte {
	name := func(text string) []byte { return append([]byte{byte(len(text))}, text...) }
	part := func(id byte, body []byte) []byte { return append([]byte{id, byte(len(body))}, body...) }
	types := part(1, []byte{3, 0x60, 1, 0x7f, 1, 0x7f, 0x60, 2, 0x7f, 0x7f, 0, 0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7e})
	functions := part(3, []byte{3, 0, 1, 2})
	memory := part(5, []byte{1, 0, 1})
	exports := part(7, join([]byte{4}, name("memory"), []byte{2, 0}, name("tee_attest_alloc"), []byte{0, 0}, name("tee_attest_free"), []byte{0, 1}, name("tee_attest_call"), []byte{0, 2}))
	code := part(10, []byte{3, 5, 0, 0x41, 0x80, 0x08, 0x0b, 2, 0, 0x0b, 3, 0, 0x00, 0x0b})
	return join([]byte{0, 97, 115, 109, 1, 0, 0, 0}, types, functions, memory, exports, code)
}
