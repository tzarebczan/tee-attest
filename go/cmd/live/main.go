// Live end-to-end run against the real providers, Intel PCS and NVIDIA NRAS.
//
//	set -a; . /path/to/.env; set +a; go run ./cmd/live     (NEAR_API_KEY, VENICE_API_KEY)
//
// Every step prints PASS / FAIL / SKIP; exits 1 on any FAIL. Keys are read from the
// environment and never printed.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	teeattest "github.com/tzarebczan/tee-attest/go"
)

type result struct {
	step, status, detail string
	ms                   int64
}

var (
	results  []result
	mu       sync.Mutex
	receipts []teeattest.Receipt
)

type skip string

func (s skip) Error() string { return string(s) }

func step(name string, run func(ctx context.Context) (string, error)) {
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	detail, err := run(ctx)
	status := "PASS"
	var s skip
	switch {
	case errors.As(err, &s):
		status, detail = "SKIP", string(s)
	case err != nil:
		status, detail = "FAIL", err.Error()
	}
	if len(detail) > 500 {
		detail = detail[:500]
	}
	r := result{name, status, detail, time.Since(start).Milliseconds()}
	results = append(results, r)
	fmt.Printf("%-4s %s (%d ms)\n     %s\n", r.status, name, r.ms, r.detail)
}

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func ask(model, content string, extra map[string]any) map[string]any {
	b := map[string]any{"model": model, "messages": []any{map[string]any{"role": "user", "content": content}}, "max_tokens": 800}
	for k, v := range extra {
		b[k] = v
	}
	return b
}

func message(out map[string]any) map[string]any {
	choices, _ := out["choices"].([]any)
	if len(choices) == 0 {
		return map[string]any{}
	}
	c, _ := choices[0].(map[string]any)
	m, _ := c["message"].(map[string]any)
	return m
}

func short(v any, n int) string {
	b, _ := json.Marshal(v)
	s := string(b)
	if len(s) > n {
		s = s[:n] + "…"
	}
	return s
}

func main() {
	nearModel := env("NEAR_MODEL", "Qwen/Qwen3.8-27B")
	veniceModel := env("VENICE_MODEL", "e2ee-qwen3-8-27b")
	if os.Getenv("NEAR_API_KEY") == "" {
		fmt.Println("NEAR_API_KEY is not set")
	}
	attestor, err := teeattest.NewAttestor(teeattest.AttestorOptions{
		Verifiers: teeattest.DefaultVerifiers(teeattest.VerifierOptions{}),
		OnReceipt: func(r teeattest.Receipt) { mu.Lock(); receipts = append(receipts, r); mu.Unlock() },
	})
	if err != nil {
		fmt.Println(err)
		os.Exit(2)
	}
	near := teeattest.Near(teeattest.ProviderOptions{APIKey: os.Getenv("NEAR_API_KEY")})
	venice := teeattest.Venice(teeattest.ProviderOptions{APIKey: os.Getenv("VENICE_API_KEY")})
	attestations := func() int {
		mu.Lock()
		defer mu.Unlock()
		n := 0
		for _, r := range receipts {
			if r.Kind == "attestation" {
				n++
			}
		}
		return n
	}

	step("near: attest gateway + model enclaves (Intel DCAP from Intel PCS, NRAS JWT vs NVIDIA JWKS, TLS key observed)", func(ctx context.Context) (string, error) {
		a, err := attestor.Attest(ctx, near, nearModel)
		if err != nil {
			return "", err
		}
		if a.Gateway == nil || !a.Gateway.OK || a.Gateway.TLSSPKISHA256 == "" {
			return "", errors.New("gateway TLS binding not verified")
		}
		var names []string
		for _, c := range a.Models[0].Checks {
			names = append(names, c.Name)
		}
		var gw []string
		for _, c := range a.Gateway.Checks {
			gw = append(gw, c.Name)
		}
		return fmt.Sprintf("%d enclaves trusted (gateway + %d model); gateway checks: %s; model checks: %s; tcb %s",
			len(a.Trusted), len(a.Trusted)-1, strings.Join(gw, ","), strings.Join(names, ","), a.Models[0].TCBStatus), nil
	})

	step("near e2ee (nearai-v3): sealed chat, reply bound by enclave signature over exact bytes", func(ctx context.Context) (string, error) {
		c, err := teeattest.NewClient(teeattest.ClientOptions{Attestor: attestor, Provider: near})
		if err != nil {
			return "", err
		}
		out, err := c.ChatCompletions(ctx, ask(nearModel, "Reply with exactly the word: pong", nil))
		if err != nil {
			return "", err
		}
		if c.Last() == nil || c.Last().Binding != teeattest.BindingExact {
			return "", fmt.Errorf("binding %v", c.Last())
		}
		return fmt.Sprintf("reply %s; binding exact: %s; signer %s", short(message(out)["content"], 60), c.Last().Detail, c.Last().Signer), nil
	})

	step("near e2ee: tool definitions sealed, model's tool call returned and signature-checked", func(ctx context.Context) (string, error) {
		c, err := teeattest.NewClient(teeattest.ClientOptions{Attestor: attestor, Provider: near})
		if err != nil {
			return "", err
		}
		tools := []any{map[string]any{"type": "function", "function": map[string]any{
			"name": "get_weather", "description": "Weather for a city",
			"parameters": map[string]any{"type": "object", "properties": map[string]any{"city": map[string]any{"type": "string"}}, "required": []any{"city"}},
		}}}
		out, err := c.ChatCompletions(ctx, ask(nearModel, "What's the weather in Paris? Use the tool.", map[string]any{"tools": tools, "tool_choice": "auto"}))
		if err != nil {
			return "", err
		}
		calls, _ := message(out)["tool_calls"].([]any)
		if len(calls) == 0 {
			return "", fmt.Errorf("no tool call: %s", short(message(out), 200))
		}
		fn, _ := calls[0].(map[string]any)["function"].(map[string]any)
		if fn["name"] != "get_weather" {
			return "", fmt.Errorf("tool call %s", short(fn, 200))
		}
		if c.Last() == nil || c.Last().Binding != teeattest.BindingExact {
			return "", fmt.Errorf("binding %v", c.Last())
		}
		return fmt.Sprintf("tool call %s(%s); binding exact", fn["name"], fn["arguments"]), nil
	})

	step("near e2ee streaming via http.Client (RoundTripper), attest per-call (fresh nonce for this request)", func(ctx context.Context) (string, error) {
		before := attestations()
		c, err := teeattest.NewClient(teeattest.ClientOptions{Attestor: attestor, Provider: near, PerCall: true})
		if err != nil {
			return "", err
		}
		body, _ := json.Marshal(ask(nearModel, "Count to three.", map[string]any{"stream": true}))
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, near.BaseURL()+"/chat/completions", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		resp, err := c.HTTPClient().Do(req)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		text, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != 200 || !strings.Contains(string(text), "data: [DONE]") {
			return "", fmt.Errorf("HTTP %d, not an SSE stream", resp.StatusCode)
		}
		if attestations() != before+1 {
			return "", errors.New("did not attest for this call")
		}
		if c.Last() == nil || c.Last().Binding != teeattest.BindingExact {
			return "", fmt.Errorf("binding %v", c.Last())
		}
		return fmt.Sprintf("streamed %d opened bytes; fresh attestation + exact signature", len(text)), nil
	})

	step("near tls-pinned-gateway: TLS pinned to the attested gateway key, background signature check", func(ctx context.Context) (string, error) {
		c, err := teeattest.NewClient(teeattest.ClientOptions{Attestor: attestor, Provider: near, Wire: teeattest.WireTLSPinnedGateway, Signatures: teeattest.SignaturesBackground})
		if err != nil {
			return "", err
		}
		out, err := c.ChatCompletions(ctx, ask(nearModel, "Say hi.", nil))
		if err != nil {
			return "", err
		}
		stats := c.Settle()
		if stats.Exact != 1 {
			detail := ""
			if l := c.Last(); l != nil {
				detail = l.Detail
			}
			return "", fmt.Errorf("stats %+v: %s", stats, detail)
		}
		return fmt.Sprintf("reply %s; pinned SPKI %s…; stats %+v", short(message(out)["content"], 40), c.Attestation().Gateway.TLSSPKISHA256[:16], stats), nil
	})

	step("near tls-pinned-gateway: a wrong pin refuses to connect", func(ctx context.Context) (string, error) {
		c, err := teeattest.NewClient(teeattest.ClientOptions{Attestor: attestor, Provider: near, Wire: teeattest.WireTLSPinnedGateway,
			PinnedTransport: func(string) http.RoundTripper { return teeattest.PinnedTransport(strings.Repeat("00", 32)) }})
		if err != nil {
			return "", err
		}
		_, err = c.ChatCompletions(ctx, ask(nearModel, "Say hi.", nil))
		if err == nil {
			return "", errors.New("connected despite a wrong pin")
		}
		var te *teeattest.Error
		if !errors.As(err, &te) || te.Code != teeattest.CodeNetworkError || te.Retryable || !strings.Contains(te.Message, "TLS_PIN_MISMATCH") || !errors.Is(err, teeattest.ErrTLSPinMismatch) {
			return "", fmt.Errorf("refused, but not as a non-retryable network_error TLS_PIN_MISMATCH: %v", err)
		}
		return fmt.Sprintf("refused: %s (retryable %v)", te.Code, te.Retryable), nil
	})

	step("venice: attest model enclave", func(ctx context.Context) (string, error) {
		a, err := attestor.Attest(ctx, venice, veniceModel)
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("%d enclave trusted, signer %s, tcb %s", len(a.Trusted), a.Trusted[0].SigningAddress, a.Trusted[0].TCBStatus), nil
	})

	step("venice e2ee (dstack-v1): sealed text chat, exact signature required", func(ctx context.Context) (string, error) {
		c, err := teeattest.NewClient(teeattest.ClientOptions{Attestor: attestor, Provider: venice})
		if err != nil {
			return "", err
		}
		out, err := c.ChatCompletions(ctx, ask(veniceModel, "Reply with exactly the word: pong", nil))
		var he *teeattest.HTTPError
		if errors.As(err, &he) && he.StatusCode == 402 {
			return "", skip("Venice account has no credit (HTTP 402); attestation above still ran")
		}
		if err != nil {
			return "", err
		}
		if c.Last() == nil || c.Last().Binding != teeattest.BindingExact {
			return "", fmt.Errorf("binding %v (exact is required by default)", c.Last())
		}
		return fmt.Sprintf("reply %s; binding %s: %s", short(message(out)["content"], 40), c.Last().Binding, c.Last().Detail), nil
	})

	mu.Lock()
	for _, r := range receipts {
		if r.Kind == "attestation" && r.Provider == "near" {
			fmt.Printf("\n%s\n", r.Report)
			break
		}
	}
	mu.Unlock()
	pass, fail, skipped := 0, 0, 0
	for _, r := range results {
		switch r.status {
		case "PASS":
			pass++
		case "FAIL":
			fail++
		default:
			skipped++
		}
	}
	fmt.Printf("\n%d passed, %d failed, %d skipped\n", pass, fail, skipped)
	if fail > 0 {
		os.Exit(1)
	}
}
