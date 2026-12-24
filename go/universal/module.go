package universal

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"slices"
	"sort"
	"strings"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
)

const (
	exportMemory = "memory"
	exportAlloc  = "tee_attest_alloc"
	exportFree   = "tee_attest_free"
	exportCall   = "tee_attest_call"

	sectionImport = 2
	sectionExport = 7

	kindFunction = 0
	kindMemory   = 2
)

type signature struct{ params, results []api.ValueType }

var engineFunctions = map[string]signature{
	exportAlloc: {[]api.ValueType{api.ValueTypeI32}, []api.ValueType{api.ValueTypeI32}},
	exportFree:  {[]api.ValueType{api.ValueTypeI32, api.ValueTypeI32}, nil},
	exportCall:  {[]api.ValueType{api.ValueTypeI32, api.ValueTypeI32, api.ValueTypeI32, api.ValueTypeI32}, []api.ValueType{api.ValueTypeI64}},
}

// export is one entry of a module's export section.
type export struct {
	name string
	kind byte
}

// reader walks the bytes of a module that wazero has already decoded and validated.
type reader struct{ rest []byte }

var errTruncated = errors.New("the module ends early")

func (r *reader) byte() (byte, error) {
	if len(r.rest) == 0 {
		return 0, errTruncated
	}
	b := r.rest[0]
	r.rest = r.rest[1:]
	return b, nil
}

// u32 reads an unsigned LEB128 number, which is what encoding/binary calls a uvarint.
func (r *reader) u32() (uint32, error) {
	value, n := binary.Uvarint(r.rest)
	if n <= 0 || value > math.MaxUint32 {
		return 0, errTruncated
	}
	r.rest = r.rest[n:]
	return uint32(value), nil
}

func (r *reader) take(n uint32) ([]byte, error) {
	if uint64(n) > uint64(len(r.rest)) {
		return nil, errTruncated
	}
	taken := r.rest[:n]
	r.rest = r.rest[n:]
	return taken, nil
}

// surface counts a module's imports and lists its exports, of every kind.
//
// wazero's CompiledModule lists functions and memories only, and an imported global or an
// exported table has to be refused as well.
func surface(wasm []byte) (imports uint64, exports []export, err error) {
	r := reader{wasm}
	if _, err := r.take(8); err != nil {
		return 0, nil, err
	}
	for len(r.rest) > 0 {
		id, err := r.byte()
		if err != nil {
			return 0, nil, err
		}
		size, err := r.u32()
		if err != nil {
			return 0, nil, err
		}
		content, err := r.take(size)
		if err != nil {
			return 0, nil, err
		}
		payload := reader{content}
		switch id {
		case sectionImport:
			count, err := payload.u32()
			if err != nil {
				return 0, nil, err
			}
			imports += uint64(count)
		case sectionExport:
			count, err := payload.u32()
			if err != nil {
				return 0, nil, err
			}
			for range count {
				length, err := payload.u32()
				if err != nil {
					return 0, nil, err
				}
				name, err := payload.take(length)
				if err != nil {
					return 0, nil, err
				}
				kind, err := payload.byte()
				if err != nil {
					return 0, nil, err
				}
				if _, err := payload.u32(); err != nil {
					return 0, nil, err
				}
				exports = append(exports, export{string(name), kind})
			}
		}
	}
	return imports, exports, nil
}

// refuseUnlessEngine refuses anything that is not the engine: a module that wants imports
// could reach outside.
func refuseUnlessEngine(wasm []byte, compiled wazero.CompiledModule) error {
	imports, exports, err := surface(wasm)
	if err != nil {
		return err
	}
	if imports > 0 {
		return fmt.Errorf("the module asks for %d import(s); the engine has none", imports)
	}
	sort.Slice(exports, func(i, j int) bool { return exports[i].name < exports[j].name })
	want := []export{{exportMemory, kindMemory}, {exportAlloc, kindFunction}, {exportCall, kindFunction}, {exportFree, kindFunction}}
	if !slices.Equal(exports, want) {
		names := make([]string, len(exports))
		for i, e := range exports {
			names[i] = e.name
		}
		return fmt.Errorf("the module does not export the engine interface (found %s)", strings.Join(names, ", "))
	}
	functions := compiled.ExportedFunctions()
	for name, want := range engineFunctions {
		function, ok := functions[name]
		if !ok || !slices.Equal(function.ParamTypes(), want.params) || !slices.Equal(function.ResultTypes(), want.results) {
			return fmt.Errorf("the module's export %s is not the engine's", name)
		}
	}
	return nil
}
