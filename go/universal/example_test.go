package universal_test

import (
	"context"
	"fmt"
	"log"
	"os"
	"strings"

	"github.com/tzarebczan/tee-attest/go/universal"
)

func Example() {
	ctx := context.Background()
	wasm, err := os.ReadFile("../../wasm/pkg/tee_attest.wasm")
	if err != nil {
		log.Fatal(err)
	}
	engine, err := universal.New(ctx, wasm)
	if err != nil {
		log.Fatal(err)
	}
	defer engine.Close(ctx)

	request := map[string]any{
		"provider": "aws-nitro",
		"evidence": map[string]any{"document": "base64:AAAA"},
		"expect":   map[string]any{"nonce": strings.Repeat("11", 32)},
		"policy":   map[string]any{"measurements": "any"},
	}
	verdict, err := engine.Verify(ctx, request, nil)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(verdict.OK, verdict.Result)
	// Output: false evidence_malformed
}
