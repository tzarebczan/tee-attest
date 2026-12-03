package teeattest

// Reading an OpenAI-style SSE reply exactly once, with one parser, and writing every event
// out again in one plain form, so what a caller is handed is what was checked.

import (
	"encoding/json"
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

// ReplyID is the id a reply's signature is looked up by (SPEC §9).
type ReplyID struct {
	// ID is the id every event shares, "" when there is none to use.
	ID string
	// Problem says why there is no usable id (no id, an empty id, events naming different
	// ids); the reply's binding is then none.
	Problem string
}

// ReadReply parses an SSE body into events. It refuses data that is not JSON and anything
// after [DONE] (reply_unsealed). Events whose ids are empty or differ give no usable id.
func ReadReply(text string) ([]ReplyEvent, ReplyID, error) {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	var events []ReplyEvent
	var id ReplyID
	seen := false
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
		if m, ok := asMap(value); ok {
			if raw, present := m["id"]; present && id.Problem == "" {
				eid, isStr := raw.(string)
				switch {
				case !isStr || eid == "":
					id = ReplyID{Problem: "an event of the reply has an empty id"}
				case seen && eid != id.ID:
					id = ReplyID{Problem: "the events of the reply name different ids"}
				default:
					id.ID, seen = eid, true
				}
			}
		}
		events = append(events, ReplyEvent{Value: value})
		return nil
	}
	for _, line := range strings.Split(text, "\n") {
		if line == "" {
			if err := dispatch(); err != nil {
				return nil, ReplyID{}, err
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
		return nil, ReplyID{}, err
	}
	if id.Problem == "" && id.ID == "" {
		id.Problem = "the reply carried no id to check its signature by"
	}
	return events, id, nil
}

// JSONReplyID is the id of a JSON (non-streaming) reply.
func JSONReplyID(v any) ReplyID {
	m, ok := asMap(v)
	if !ok {
		return ReplyID{Problem: "the reply is not a JSON object"}
	}
	id, _ := m["id"].(string)
	if id == "" {
		return ReplyID{Problem: "the reply carried no id to check its signature by"}
	}
	return ReplyID{ID: id}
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
// non-streaming caller expects (SPEC §10): every event's choices[].delta or
// choices[].message contributes. A choice or tool-call index that is not a non-negative
// integer is refused (reply_unsealed).
func AggregateSSE(events []ReplyEvent) (map[string]any, error) {
	type call struct {
		id, name, arguments strings.Builder
		typ                 string
	}
	type choice struct {
		index                        int64
		content, reasoningContent    strings.Builder
		reasoning, refusal           strings.Builder
		hasContent, hasReasoningCont bool
		hasReasoning, hasRefusal     bool
		calls                        map[int64]*call
		callOrder                    []int64
		fnName, fnArgs               strings.Builder
		hasFunctionCall              bool
		audioID                      any
		audioData                    strings.Builder
		hasAudio                     bool
		toolResult                   any
		finish                       any
		role                         any
	}
	base := map[string]any{}
	var usage any
	choices := map[int64]*choice{}
	var order []int64
	indexOf := func(v any, present bool) (int64, error) {
		if !present {
			return 0, nil
		}
		n, ok := v.(json.Number)
		if !ok {
			return 0, malformedReply("an index is not a number.")
		}
		i, ok := integerOf(n, 0, 1<<31)
		if !ok {
			return 0, malformedReply("an index is not a non-negative integer.")
		}
		return i, nil
	}
	appendText := func(b *strings.Builder, has *bool, v any) {
		if s, ok := v.(string); ok {
			b.WriteString(s)
			*has = true
		}
	}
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
			rawIndex, present := part["index"]
			index, err := indexOf(rawIndex, present)
			if err != nil {
				return nil, err
			}
			c := choices[index]
			if c == nil {
				c = &choice{index: index, calls: map[int64]*call{}}
				choices[index] = c
				order = append(order, index)
			}
			for _, key := range []string{"message", "delta"} {
				d, ok := asMap(part[key])
				if !ok {
					continue
				}
				if r, ok := d["role"].(string); ok && r != "" {
					c.role = r
				}
				switch content := d["content"].(type) {
				case string:
					c.content.WriteString(content)
					c.hasContent = true
				case []any:
					for _, rp := range content {
						if p, ok := asMap(rp); ok {
							appendText(&c.content, &c.hasContent, p["text"])
						}
					}
				}
				appendText(&c.reasoningContent, &c.hasReasoningCont, d["reasoning_content"])
				appendText(&c.reasoning, &c.hasReasoning, d["reasoning"])
				appendText(&c.refusal, &c.hasRefusal, d["refusal"])
				for _, rc := range asList(d["tool_calls"]) {
					tc, ok := asMap(rc)
					if !ok {
						continue
					}
					rawI, present := tc["index"]
					i, err := indexOf(rawI, present)
					if err != nil {
						return nil, err
					}
					t := c.calls[i]
					if t == nil {
						t = &call{}
						c.calls[i] = t
						c.callOrder = append(c.callOrder, i)
					}
					if id, ok := tc["id"].(string); ok {
						t.id.WriteString(id)
					}
					if typ, ok := tc["type"].(string); ok && typ != "" {
						t.typ = typ
					}
					if fn, ok := asMap(tc["function"]); ok {
						if s, ok := fn["name"].(string); ok {
							t.name.WriteString(s)
						}
						if s, ok := fn["arguments"].(string); ok {
							t.arguments.WriteString(s)
						}
					}
				}
				if fc, ok := asMap(d["function_call"]); ok {
					c.hasFunctionCall = true
					if s, ok := fc["name"].(string); ok {
						c.fnName.WriteString(s)
					}
					if s, ok := fc["arguments"].(string); ok {
						c.fnArgs.WriteString(s)
					}
				}
				if audio, ok := asMap(d["audio"]); ok {
					c.hasAudio = true
					if id, present := audio["id"]; present && id != nil {
						c.audioID = id
					}
					if s, ok := audio["data"].(string); ok {
						c.audioData.WriteString(s)
					}
				}
				if tr, present := d["nearai_tool_result"]; present && tr != nil {
					c.toolResult = tr
				}
			}
			if fr, present := part["finish_reason"]; present && fr != nil {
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
		role := c.role
		if role == nil {
			role = "assistant"
		}
		msg := map[string]any{"role": role, "content": c.content.String()}
		if !c.hasContent && (len(c.callOrder) > 0 || c.hasFunctionCall) {
			msg["content"] = nil
		}
		if c.hasReasoningCont {
			msg["reasoning_content"] = c.reasoningContent.String()
		}
		if c.hasReasoning {
			msg["reasoning"] = c.reasoning.String()
		}
		if c.hasRefusal {
			msg["refusal"] = c.refusal.String()
		}
		if len(c.callOrder) > 0 {
			calls := make([]any, 0, len(c.callOrder))
			for _, ci := range c.callOrder {
				t := c.calls[ci]
				typ := t.typ
				if typ == "" {
					typ = "function"
				}
				entry := map[string]any{"type": typ, "function": map[string]any{"name": t.name.String(), "arguments": t.arguments.String()}}
				if t.id.Len() > 0 {
					entry["id"] = t.id.String()
				}
				calls = append(calls, entry)
			}
			msg["tool_calls"] = calls
		}
		if c.hasFunctionCall {
			msg["function_call"] = map[string]any{"name": c.fnName.String(), "arguments": c.fnArgs.String()}
		}
		if c.hasAudio {
			audio := map[string]any{"data": c.audioData.String()}
			if c.audioID != nil {
				audio["id"] = c.audioID
			}
			msg["audio"] = audio
		}
		if c.toolResult != nil {
			msg["nearai_tool_result"] = c.toolResult
		}
		list = append(list, map[string]any{"index": c.index, "message": msg, "finish_reason": c.finish})
	}
	out["choices"] = list
	if usage != nil {
		out["usage"] = usage
	}
	return out, nil
}
