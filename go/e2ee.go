package teeattest

// Field encryption codecs for dstack inference enclaves (SPEC §8). Both use the same
// envelope (crypto.go); they differ in which fields are sealed and whether each field is
// bound to its place by associated data.
//
//	dstack-v1   Venice. Message content only, no associated data. This implementation has
//	            no tools-in-text shim, so requests carrying tools or tool calls are refused,
//	            and any tool call the relay writes into a reply is refused.
//	nearai-v3   NEAR AI Cloud. Every text field, tool definitions and tool calls included,
//	            each bound to the client key and its field path by AES-GCM associated data.

import (
	"strings"
)

// SealedRequest is a request body with its fields sealed, and the session replies open with.
type SealedRequest struct {
	Body    map[string]any
	Session *Session
	// ClientPublicKey as the provider's headers spell it.
	ClientPublicKey string
}

// Codec seals requests and opens replies.
type Codec interface {
	ID() string
	Seal(payload map[string]any, modelPublicKey string) (*SealedRequest, error)
	// Opener returns a function that opens one SSE event's JSON in place. It fails on
	// anything unsealed (reply_unsealed) or anything that does not decrypt (e2ee_failed).
	Opener(session *Session) func(event any) error
}

func unsealedErr(what string) *Error {
	return newError(CodeReplyUnsealed, "The reply carried %s, so it was refused.", what)
}

func openField(v any, session *Session, aad []byte) (string, error) {
	s, ok := v.(string)
	if ok && s == "" {
		return "", nil
	}
	if !ok || !LooksEncrypted(s) {
		return "", unsealedErr("text that was not sealed to this request")
	}
	plain, err := Open(s, session.SecretKey, aad)
	if err != nil {
		return "", wrapError(CodeE2EEFailed, false, err, "A reply field did not decrypt under this request's key.")
	}
	return plain, nil
}

func openFields(o map[string]any, session *Session, fields ...string) error {
	if o == nil {
		return nil
	}
	for _, f := range fields {
		if v, ok := o[f]; ok && v != nil {
			plain, err := openField(v, session, nil)
			if err != nil {
				return err
			}
			o[f] = plain
		}
	}
	return nil
}

func eachChoiceHolder(event any, fn func(holder map[string]any) error) error {
	ev, _ := asMap(event)
	for _, raw := range asList(ev["choices"]) {
		choice, ok := asMap(raw)
		if !ok {
			continue
		}
		for _, key := range []string{"message", "delta"} {
			if holder, ok := asMap(choice[key]); ok {
				if err := fn(holder); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// ---------- dstack-v1 (Venice) ----------

type dstackV1 struct{}

// DstackV1 is Venice's codec: message content only, no associated data.
var DstackV1 Codec = dstackV1{}

func (dstackV1) ID() string { return "dstack-v1" }

func (dstackV1) Seal(payload map[string]any, modelPublicKey string) (*SealedRequest, error) {
	body := cloneJSON(payload).(map[string]any)
	refuse := func(what string) error {
		return newError(CodeUnsupportedRequest, "%s would travel readable on the dstack-v1 wire (the tools-in-text shim is TypeScript-only)", what)
	}
	if l := asList(body["tools"]); len(l) > 0 {
		return nil, refuse("tool definitions")
	}
	if l := asList(body["functions"]); len(l) > 0 {
		return nil, refuse("function definitions")
	}
	for _, raw := range asList(body["messages"]) {
		m, ok := asMap(raw)
		if !ok {
			return nil, newError(CodeUnsupportedRequest, "a message is not an object")
		}
		if AsksForTool(map[string]any{"tool_calls": m["tool_calls"], "function_call": m["function_call"]}) {
			return nil, refuse("tool calls")
		}
		delete(m, "reasoning_content")
		delete(m, "reasoning")
		delete(m, "reasoning_details")
		content, present := m["content"]
		if !present || content == nil {
			continue
		}
		var text string
		switch c := content.(type) {
		case string:
			text = c
		case []any:
			parts := make([]string, 0, len(c))
			for _, rp := range c {
				part, _ := asMap(rp)
				if typ, _ := part["type"].(string); typ != "" && typ != "text" {
					return nil, newError(CodeUnsupportedRequest, "a %s message part cannot be sealed on this wire", typ)
				}
				t, _ := part["text"].(string)
				parts = append(parts, t)
			}
			text = strings.Join(parts, "\n")
		default:
			return nil, newError(CodeUnsupportedRequest, "message content must be text")
		}
		sealed, err := Seal(text, modelPublicKey, nil)
		if err != nil {
			return nil, wrapError(CodeE2EEFailed, false, err, "could not seal a message: %v", err)
		}
		m["content"] = sealed
	}
	body["stream"] = true
	session, err := NewSession()
	if err != nil {
		return nil, err
	}
	return &SealedRequest{Body: body, Session: session, ClientPublicKey: session.PublicKeyHex}, nil
}

func (dstackV1) Opener(session *Session) func(any) error {
	return func(event any) error {
		// Only the model's sealed text is the model's; a tool call the relay wrote is not.
		if AsksForTool(event) {
			return unsealedErr("a tool call outside the sealed text")
		}
		return eachChoiceHolder(event, func(h map[string]any) error {
			return openFields(h, session, "content", "reasoning_content", "reasoning", "refusal")
		})
	}
}

// ---------- nearai-v3 (NEAR AI Cloud) ----------

type nearaiV3 struct{}

// NearaiV3 is NEAR AI Cloud's codec (x-encryption-version: 3).
var NearaiV3 Codec = nearaiV3{}

func (nearaiV3) ID() string { return "nearai-v3" }

// V3RequestAAD returns the associated data sealing one request field: base ‖ 0x00 ‖ label,
// where base = "nearai-e2ee-request-v3" ‖ 0x01 ‖ client(04‖x‖y).
func V3RequestAAD(clientPublicKey04 []byte, label string) []byte {
	aad := append([]byte("nearai-e2ee-request-v3"), 1)
	aad = append(aad, clientPublicKey04...)
	aad = append(aad, 0)
	return append(aad, label...)
}

func (nearaiV3) Seal(payload map[string]any, modelPublicKey string) (*SealedRequest, error) {
	session, err := NewSession()
	if err != nil {
		return nil, err
	}
	client, _ := fromHex(session.PublicKeyHex)
	var sealErr error
	seal := func(text, label string) string {
		out, err := Seal(text, modelPublicKey, V3RequestAAD(client, label))
		if err != nil && sealErr == nil {
			sealErr = wrapError(CodeE2EEFailed, false, err, "could not seal %s: %v", label, err)
		}
		return out
	}
	sealField := func(o map[string]any, field, label string) {
		if s, ok := o[field].(string); ok {
			o[field] = seal(s, label)
		}
	}
	sealCall := func(fn map[string]any, path string, args bool) {
		sealField(fn, "name", path+".name")
		if args {
			sealField(fn, "arguments", path+".arguments")
		}
	}
	body := cloneJSON(payload).(map[string]any)
	for _, raw := range asList(body["messages"]) {
		m, ok := asMap(raw)
		if !ok {
			continue
		}
		switch c := m["content"].(type) {
		case string:
			m["content"] = seal(c, "messages[].content")
		case []any:
			text, err := marshalJSON(c)
			if err != nil {
				return nil, err
			}
			m["content"] = seal(string(text), "messages[].content")
		}
		for _, f := range []string{"reasoning_content", "reasoning", "name", "refusal"} {
			sealField(m, f, "messages[]."+f)
		}
		delete(m, "reasoning_details")
		if audio, ok := asMap(m["audio"]); ok {
			sealField(audio, "data", "messages[].audio.data")
		}
		for _, rc := range asList(m["tool_calls"]) {
			if call, ok := asMap(rc); ok {
				if fn, ok := asMap(call["function"]); ok {
					sealCall(fn, "messages[].tool_calls[].function", true)
				}
			}
		}
		if fc, ok := asMap(m["function_call"]); ok {
			sealCall(fc, "messages[].function_call", true)
		}
	}
	for _, rt := range asList(body["tools"]) {
		tool, _ := asMap(rt)
		fn, ok := asMap(tool["function"])
		if !ok {
			continue
		}
		sealField(fn, "name", "tools[].function.name")
		sealField(fn, "description", "tools[].function.description")
		if params, ok := fn["parameters"]; ok {
			text, err := marshalJSON(params)
			if err != nil {
				return nil, err
			}
			fn["parameters"] = seal(string(text), "tools[].function.parameters")
		}
	}
	if tc, ok := asMap(body["tool_choice"]); ok {
		if fn, ok := asMap(tc["function"]); ok {
			sealField(fn, "name", "tool_choice.function.name")
		}
	}
	if fc, ok := asMap(body["function_call"]); ok {
		sealCall(fc, "function_call", false)
	}
	if sealErr != nil {
		return nil, sealErr
	}
	body["stream"] = true
	return &SealedRequest{Body: body, Session: session, ClientPublicKey: session.PublicKeyHex[2:]}, nil
}

func (nearaiV3) Opener(session *Session) func(any) error {
	openMessage := func(m map[string]any) error {
		if parts, ok := m["content"].([]any); ok {
			for _, rp := range parts {
				if part, ok := asMap(rp); ok {
					if err := openFields(part, session, "text"); err != nil {
						return err
					}
				}
			}
		} else if err := openFields(m, session, "content"); err != nil {
			return err
		}
		if err := openFields(m, session, "reasoning_content", "reasoning", "refusal"); err != nil {
			return err
		}
		if audio, ok := asMap(m["audio"]); ok {
			if err := openFields(audio, session, "data"); err != nil {
				return err
			}
		}
		for _, rc := range asList(m["tool_calls"]) {
			if call, ok := asMap(rc); ok {
				if fn, ok := asMap(call["function"]); ok {
					if err := openFields(fn, session, "name", "arguments"); err != nil {
						return err
					}
				}
			}
		}
		if fc, ok := asMap(m["function_call"]); ok {
			if err := openFields(fc, session, "name", "arguments"); err != nil {
				return err
			}
		}
		if tr, ok := asMap(m["nearai_tool_result"]); ok {
			if err := openFields(tr, session, "output"); err != nil {
				return err
			}
		}
		return nil
	}
	return func(event any) error { return eachChoiceHolder(event, openMessage) }
}
