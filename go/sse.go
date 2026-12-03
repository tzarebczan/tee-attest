package teeattest

// Reading an OpenAI-style SSE reply exactly once, with one parser, and writing every event
// out again in one plain form, so what a caller is handed is what was checked.

import (
	"strings"
)

// ReplyEvent is one SSE event: a JSON value, or the terminal [DONE].
type ReplyEvent struct {
	Done  bool
	Value any
}

func malformedReply(why string) *Error {
	return newError(CodeReplyUnsealed, "The reply was refused: %s", why)
}

// TopID returns the string "id" of a JSON object, or "".
func TopID(v any) string {
	if m, ok := asMap(v); ok {
		if id, ok := m["id"].(string); ok {
			return id
		}
	}
	return ""
}

// ReadReply parses an SSE body into events. It refuses data that is not JSON, anything after
// [DONE], and events naming different reply ids. It returns the shared id ("" when none).
func ReadReply(text string) ([]ReplyEvent, string, error) {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	var events []ReplyEvent
	var id string
	ended := false
	var data []string
	hasData := false
	dispatch := func() error {
		if !hasData {
			return nil
		}
		payload := strings.Join(data, "\n")
		data, hasData = nil, false
		if ended {
			return malformedReply("it went on after its end.")
		}
		if payload == "[DONE]" {
			ended = true
			events = append(events, ReplyEvent{Done: true})
			return nil
		}
		value, err := decodeJSON([]byte(payload))
		if err != nil {
			return malformedReply("a part of it is not JSON.")
		}
		if eid := TopID(value); eid != "" {
			if id != "" && eid != id {
				return malformedReply("its parts name different replies.")
			}
			id = eid
		}
		events = append(events, ReplyEvent{Value: value})
		return nil
	}
	for _, line := range strings.Split(text, "\n") {
		if line == "" {
			if err := dispatch(); err != nil {
				return nil, "", err
			}
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		field, value, found := strings.Cut(line, ":")
		if found {
			value = strings.TrimPrefix(value, " ")
		}
		if field == "data" {
			data = append(data, value)
			hasData = true
		}
	}
	if err := dispatch(); err != nil {
		return nil, "", err
	}
	return events, id, nil
}

// Canonical writes one event in plain SSE form.
func Canonical(e ReplyEvent) (string, error) {
	if e.Done {
		return "data: [DONE]\n\n", nil
	}
	b, err := marshalJSON(e.Value)
	if err != nil {
		return "", err
	}
	return "data: " + string(b) + "\n\n", nil
}

// AsksForTool reports whether a value asks for a tool anywhere in it. Too deep is taken to ask.
func AsksForTool(v any) bool { return asksForTool(v, 0) }

func asksForTool(v any, depth int) bool {
	if depth > 32 {
		switch v.(type) {
		case map[string]any, []any:
			return true
		}
		return false
	}
	switch t := v.(type) {
	case []any:
		for _, x := range t {
			if asksForTool(x, depth+1) {
				return true
			}
		}
	case map[string]any:
		for k, x := range t {
			if (k == "tool_calls" || k == "function_call") && x != nil {
				if l, ok := x.([]any); !ok || len(l) > 0 {
					return true
				}
			}
			if asksForTool(x, depth+1) {
				return true
			}
		}
	}
	return false
}

// AggregateSSE folds chat-completion stream events into the one chat.completion object a
// non-streaming caller expects.
func AggregateSSE(events []ReplyEvent) map[string]any {
	type call struct {
		id        string
		name      string
		arguments string
	}
	type choice struct {
		index     int
		content   strings.Builder
		reasoning strings.Builder
		calls     map[int]*call
		callOrder []int
		finish    any
	}
	base := map[string]any{}
	var usage any
	choices := map[int]*choice{}
	var order []int
	for _, e := range events {
		if e.Done {
			continue
		}
		value, ok := asMap(e.Value)
		if !ok {
			continue
		}
		for k, v := range value {
			switch k {
			case "choices":
			case "usage":
				if v != nil {
					usage = v
				}
			default:
				base[k] = v
			}
		}
		for _, raw := range asList(value["choices"]) {
			part, ok := asMap(raw)
			if !ok {
				continue
			}
			index := intOf(part["index"])
			c := choices[index]
			if c == nil {
				c = &choice{index: index, calls: map[int]*call{}}
				choices[index] = c
				order = append(order, index)
			}
			d, _ := asMap(part["delta"])
			if s, ok := d["content"].(string); ok {
				c.content.WriteString(s)
			}
			if s, ok := d["reasoning_content"].(string); ok {
				c.reasoning.WriteString(s)
			}
			for _, rc := range asList(d["tool_calls"]) {
				tc, ok := asMap(rc)
				if !ok {
					continue
				}
				i := intOf(tc["index"])
				t := c.calls[i]
				if t == nil {
					t = &call{}
					c.calls[i] = t
					c.callOrder = append(c.callOrder, i)
				}
				if id, ok := tc["id"].(string); ok && id != "" {
					t.id = id
				}
				if fn, ok := asMap(tc["function"]); ok {
					if s, ok := fn["name"].(string); ok {
						t.name += s
					}
					if s, ok := fn["arguments"].(string); ok {
						t.arguments += s
					}
				}
			}
			if fr, ok := part["finish_reason"].(string); ok && fr != "" {
				c.finish = fr
			}
		}
	}
	out := map[string]any{}
	for k, v := range base {
		out[k] = v
	}
	out["object"] = "chat.completion"
	list := make([]any, 0, len(order))
	for _, i := range order {
		c := choices[i]
		msg := map[string]any{"role": "assistant", "content": c.content.String()}
		if c.reasoning.Len() > 0 {
			msg["reasoning_content"] = c.reasoning.String()
		}
		if len(c.callOrder) > 0 {
			calls := make([]any, 0, len(c.callOrder))
			for _, ci := range c.callOrder {
				t := c.calls[ci]
				entry := map[string]any{"type": "function", "function": map[string]any{"name": t.name, "arguments": t.arguments}}
				if t.id != "" {
					entry["id"] = t.id
				}
				calls = append(calls, entry)
			}
			msg["tool_calls"] = calls
		}
		list = append(list, map[string]any{"index": c.index, "message": msg, "finish_reason": c.finish})
	}
	out["choices"] = list
	if usage != nil {
		out["usage"] = usage
	}
	return out
}

func intOf(v any) int {
	switch t := v.(type) {
	case float64:
		return int(t)
	case int:
		return t
	case interface{ Int64() (int64, error) }:
		n, _ := t.Int64()
		return int(n)
	}
	return 0
}
