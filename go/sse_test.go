package teeattest

import (
	"os"
	"testing"
)

func writeFile(path, text string) error { return os.WriteFile(path, []byte(text), 0o644) }

func TestReadReply(t *testing.T) {
	events, id, err := ReadReply("data: {\"id\":\"a\",\"choices\":[]}\r\n\r\n: comment\n\ndata: {\"id\":\"a\"}\n\ndata: [DONE]\n\n")
	if err != nil || id.ID != "a" || id.Problem != "" || len(events) != 3 || !events[2].Done {
		t.Fatalf("%v %+v %v", events, id, err)
	}
	// Empty or mixed ids leave no usable id (binding none), they are not a parse failure.
	for _, text := range []string{
		"data: {\"id\":\"a\"}\n\ndata: {\"id\":\"b\"}\n\n",
		"data: {\"id\":\"a\"}\n\ndata: {\"id\":\"\"}\n\n",
		"data: {\"id\":\"\"}\n\ndata: {\"id\":\"a\"}\n\n",
		"data: {\"id\":7}\n\n",
		"data: {\"choices\":[]}\n\n",
	} {
		_, id, err := ReadReply(text)
		if err != nil || id.ID != "" || id.Problem == "" {
			t.Errorf("%q: %+v %v", text, id, err)
		}
	}
	for _, bad := range []string{
		"data: not json\n\n",
		"data: [DONE]\n\ndata: {}\n\n",
	} {
		if _, _, err := ReadReply(bad); CodeOf(err) != CodeReplyUnsealed {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

func TestAggregate(t *testing.T) {
	events, _, err := ReadReply(`data: {"id":"x","model":"m","choices":[{"index":0,"delta":{"role":"assistant","content":"he"}}]}

data: {"id":"x","choices":[{"index":0,"delta":{"content":"llo","tool_calls":[{"index":0,"id":"c","function":{"name":"f","arguments":"{\"a\""}}]}}]}

data: {"id":"x","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":":1}"}}]},"finish_reason":"tool_calls"}],"usage":{"total_tokens":3}}

data: [DONE]
`)
	if err != nil {
		t.Fatal(err)
	}
	out := must(AggregateSSE(events))
	choice := out["choices"].([]any)[0].(map[string]any)
	msg := choice["message"].(map[string]any)
	fn := msg["tool_calls"].([]any)[0].(map[string]any)["function"].(map[string]any)
	if out["object"] != "chat.completion" || out["id"] != "x" || msg["content"] != "hello" || fn["arguments"] != `{"a":1}` || choice["finish_reason"] != "tool_calls" || out["usage"] == nil {
		t.Fatalf("%v", out)
	}
}

func TestAsksForTool(t *testing.T) {
	if AsksForTool(map[string]any{"a": []any{map[string]any{"tool_calls": []any{}}}}) {
		t.Fatal("empty list asks")
	}
	if !AsksForTool(map[string]any{"a": []any{map[string]any{"function_call": map[string]any{}}}}) {
		t.Fatal("function_call missed")
	}
}
