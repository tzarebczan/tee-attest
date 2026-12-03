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
	"fmt"
	"slices"
	"strconv"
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

// RequestChecker is implemented by codecs that can refuse a request shape before anything is
// attested or sent (both built-in codecs do; Seal checks again).
type RequestChecker interface {
	CheckRequest(payload map[string]any) error
}

// CheckRequest implements RequestChecker (SPEC §8.2).
func (dstackV1) CheckRequest(payload map[string]any) error { return checkV1Request(payload) }

// CheckRequest implements RequestChecker (SPEC §8.3).
func (nearaiV3) CheckRequest(payload map[string]any) error { return checkV3Request(payload) }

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
	plain, err := session.Open(s, aad)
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

// eachChoiceHolder calls fn for every choices[].message and choices[].delta of one event.
// A wrong-shaped container is refused (reply_unsealed), never passed through.
func eachChoiceHolder(event any, fn func(holder map[string]any) error) error {
	ev, ok := asMap(event)
	if !ok {
		return unsealedErr("an event that is not an object")
	}
	rawChoices, present := ev["choices"]
	if !present || rawChoices == nil {
		return nil
	}
	choices, ok := rawChoices.([]any)
	if !ok {
		return unsealedErr("choices that are not a list")
	}
	for _, raw := range choices {
		choice, ok := asMap(raw)
		if !ok {
			return unsealedErr("a choice that is not an object")
		}
		for _, key := range []string{"message", "delta"} {
			v, present := choice[key]
			if !present || v == nil {
				continue
			}
			holder, ok := asMap(v)
			if !ok {
				return unsealedErr("a " + key + " that is not an object")
			}
			if err := fn(holder); err != nil {
				return err
			}
		}
	}
	return nil
}

// ---------- outbound request shapes (SPEC §8.2, §8.3) ----------

func refuseField(codec, field, why string) error {
	return newError(CodeUnsupportedRequest, "%s %s on the %s wire, so the request was not sent", field, why, codec)
}

// commonTopLevel are the top-level keys both codecs carry (SPEC §8.2).
var commonTopLevel = []string{"model", "messages", "stream", "stream_options", "temperature", "top_p", "max_tokens",
	"max_completion_tokens", "n", "stop", "seed", "presence_penalty", "frequency_penalty", "logit_bias", "logprobs",
	"top_logprobs", "user", "reasoning_effort", "response_format"}

func isString(v any) bool { _, ok := v.(string); return ok }

func optionalString(v any) bool { return v == nil || isString(v) }

func onlyKeys(m map[string]any, allowed ...string) string {
	for k := range m {
		if !slices.Contains(allowed, k) {
			return k
		}
	}
	return ""
}

// checkCommonRequest checks what both codecs share: the top-level keys, response_format and
// the message list's shape. extra are the codec's further top-level keys.
func checkCommonRequest(codec string, body map[string]any, extra ...string) ([]map[string]any, error) {
	allowed := append(slices.Clone(commonTopLevel), extra...)
	keys := make([]string, 0, len(body))
	for k := range body {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		if !slices.Contains(allowed, k) {
			return nil, refuseField(codec, strconv.Quote(k), "is not carried")
		}
	}
	if rf, present := body["response_format"]; present && rf != nil {
		m, ok := asMap(rf)
		typ, _ := m["type"].(string)
		if !ok || len(m) != 1 || (typ != "text" && typ != "json_object") {
			return nil, refuseField(codec, "response_format", `may only be {"type":"text"} or {"type":"json_object"} (a schema would travel readable)`)
		}
	}
	if v, present := body["stream"]; present && v != nil {
		if _, ok := v.(bool); !ok {
			return nil, refuseField(codec, "stream", "is not a boolean")
		}
	}
	if v, present := body["stream_options"]; present && v != nil {
		if _, ok := asMap(v); !ok {
			return nil, refuseField(codec, "stream_options", "is not an object")
		}
	}
	rawMessages, ok := body["messages"].([]any)
	if !ok {
		return nil, refuseField(codec, "messages", "is not a list")
	}
	messages := make([]map[string]any, len(rawMessages))
	for i, raw := range rawMessages {
		m, ok := asMap(raw)
		if !ok {
			return nil, refuseField(codec, fmt.Sprintf("messages[%d]", i), "is not an object")
		}
		messages[i] = m
	}
	return messages, nil
}

func checkCall(codec, path string, v any, withID bool) error {
	call, ok := asMap(v)
	if !ok {
		return refuseField(codec, path, "is not an object")
	}
	if withID {
		if k := onlyKeys(call, "id", "type", "function"); k != "" {
			return refuseField(codec, path+"."+k, "is not carried")
		}
		if typ, _ := call["type"].(string); typ != "function" || !optionalString(call["id"]) {
			return refuseField(codec, path, `must be {id, type: "function", function: {name, arguments}}`)
		}
		fn, ok := asMap(call["function"])
		if !ok {
			return refuseField(codec, path+".function", "is not an object")
		}
		call, path = fn, path+".function"
	}
	if k := onlyKeys(call, "name", "arguments"); k != "" {
		return refuseField(codec, path+"."+k, "is not carried")
	}
	if !optionalString(call["name"]) || !optionalString(call["arguments"]) {
		return refuseField(codec, path, "name and arguments must be strings")
	}
	return nil
}

// checkV3Request refuses anything nearai-v3 would not seal or carry (SPEC §8.3).
func checkV3Request(body map[string]any) error {
	const codec = "nearai-v3"
	messages, err := checkCommonRequest(codec, body, "tools", "tool_choice", "parallel_tool_calls", "function_call")
	if err != nil {
		return err
	}
	roles := []string{"system", "developer", "user", "assistant", "tool", "function"}
	for i, m := range messages {
		at := fmt.Sprintf("messages[%d]", i)
		if k := onlyKeys(m, "role", "content", "name", "refusal", "reasoning_content", "reasoning", "audio", "tool_calls", "tool_call_id", "function_call"); k != "" {
			return refuseField(codec, at+"."+k, "is not carried")
		}
		if role, _ := m["role"].(string); !slices.Contains(roles, role) {
			return refuseField(codec, at+".role", "is not one of "+strings.Join(roles, ", "))
		}
		switch m["content"].(type) {
		case nil, string, []any:
		default:
			return refuseField(codec, at+".content", "is not text or a list of parts")
		}
		for _, f := range []string{"name", "refusal", "reasoning_content", "reasoning", "tool_call_id"} {
			if !optionalString(m[f]) {
				return refuseField(codec, at+"."+f, "is not a string")
			}
		}
		if a, present := m["audio"]; present && a != nil {
			audio, ok := asMap(a)
			if !ok || onlyKeys(audio, "id", "data") != "" || !optionalString(audio["id"]) || !optionalString(audio["data"]) {
				return refuseField(codec, at+".audio", "must be {id?, data?}")
			}
		}
		if tc, present := m["tool_calls"]; present && tc != nil {
			calls, ok := tc.([]any)
			if !ok {
				return refuseField(codec, at+".tool_calls", "is not a list")
			}
			for j, c := range calls {
				if err := checkCall(codec, fmt.Sprintf("%s.tool_calls[%d]", at, j), c, true); err != nil {
					return err
				}
			}
		}
		if fc, present := m["function_call"]; present && fc != nil {
			if err := checkCall(codec, at+".function_call", fc, false); err != nil {
				return err
			}
		}
	}
	if t, present := body["tools"]; present && t != nil {
		tools, ok := t.([]any)
		if !ok {
			return refuseField(codec, "tools", "is not a list")
		}
		for i, raw := range tools {
			at := fmt.Sprintf("tools[%d]", i)
			tool, ok := asMap(raw)
			if !ok || onlyKeys(tool, "type", "function") != "" || tool["type"] != "function" {
				return refuseField(codec, at, `must be {type: "function", function: {...}}`)
			}
			fn, ok := asMap(tool["function"])
			if !ok {
				return refuseField(codec, at+".function", "is not an object")
			}
			if k := onlyKeys(fn, "name", "description", "parameters", "strict"); k != "" {
				return refuseField(codec, at+".function."+k, "is not carried")
			}
			if !isString(fn["name"]) || !optionalString(fn["description"]) {
				return refuseField(codec, at+".function", "name (and description) must be strings")
			}
			if st, present := fn["strict"]; present && st != nil {
				if _, ok := st.(bool); !ok {
					return refuseField(codec, at+".function.strict", "is not a boolean")
				}
			}
		}
	}
	if tc, present := body["tool_choice"]; present && tc != nil {
		switch v := tc.(type) {
		case string:
			if v != "auto" && v != "none" && v != "required" {
				return refuseField(codec, "tool_choice", `may only be "auto", "none", "required" or a named function`)
			}
		case map[string]any:
			fn, ok := asMap(v["function"])
			if onlyKeys(v, "type", "function") != "" || v["type"] != "function" || !ok || onlyKeys(fn, "name") != "" || !isString(fn["name"]) {
				return refuseField(codec, "tool_choice", `must be {type: "function", function: {name}}`)
			}
		default:
			return refuseField(codec, "tool_choice", "is not a string or an object")
		}
	}
	if v, present := body["parallel_tool_calls"]; present && v != nil {
		if _, ok := v.(bool); !ok {
			return refuseField(codec, "parallel_tool_calls", "is not a boolean")
		}
	}
	if fc, present := body["function_call"]; present && fc != nil {
		switch v := fc.(type) {
		case string:
			if v != "auto" && v != "none" {
				return refuseField(codec, "function_call", `may only be "auto", "none" or {name}`)
			}
		case map[string]any:
			if onlyKeys(v, "name") != "" || !isString(v["name"]) {
				return refuseField(codec, "function_call", "must be {name}")
			}
		default:
			return refuseField(codec, "function_call", "is not a string or an object")
		}
	}
	return nil
}

// checkV1Request refuses anything dstack-v1 would not seal or carry (SPEC §8.2, without the
// tools-in-text shim).
func checkV1Request(body map[string]any) error {
	const codec = "dstack-v1"
	for _, k := range []string{"tools", "tool_choice", "parallel_tool_calls", "functions", "function_call"} {
		if _, present := body[k]; present {
			return refuseField(codec, k, "would travel readable (the tools-in-text shim is TypeScript-only; use NEAR for tools)")
		}
	}
	messages, err := checkCommonRequest(codec, body)
	if err != nil {
		return err
	}
	roles := []string{"system", "developer", "user", "assistant"}
	for i, m := range messages {
		at := fmt.Sprintf("messages[%d]", i)
		for _, k := range []string{"tool_calls", "tool_call_id", "function_call", "name", "audio", "refusal"} {
			if _, present := m[k]; present {
				return refuseField(codec, at+"."+k, "would travel readable")
			}
		}
		if k := onlyKeys(m, "role", "content", "reasoning_content", "reasoning", "reasoning_details"); k != "" {
			return refuseField(codec, at+"."+k, "is not carried")
		}
		if role, _ := m["role"].(string); !slices.Contains(roles, role) {
			return refuseField(codec, at+".role", "is not one of "+strings.Join(roles, ", ")+" (tool messages need the tools-in-text shim)")
		}
		switch c := m["content"].(type) {
		case nil, string:
		case []any:
			for j, rp := range c {
				part, ok := asMap(rp)
				if !ok || part["type"] != "text" || !isString(part["text"]) || onlyKeys(part, "type", "text") != "" {
					return refuseField(codec, fmt.Sprintf("%s.content[%d]", at, j), "is not a text part (only text can be sealed on this wire)")
				}
			}
		default:
			return refuseField(codec, at+".content", "is not text")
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
	if err := checkV1Request(payload); err != nil {
		return nil, err
	}
	body := cloneJSON(payload).(map[string]any)
	for _, raw := range asList(body["messages"]) {
		m := raw.(map[string]any)
		delete(m, "reasoning_content")
		delete(m, "reasoning")
		delete(m, "reasoning_details")
		var text string
		switch c := m["content"].(type) {
		case nil:
			continue
		case string:
			text = c
		case []any:
			parts := make([]string, 0, len(c))
			for _, rp := range c {
				parts = append(parts, rp.(map[string]any)["text"].(string))
			}
			text = strings.Join(parts, "\n")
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
	if err := checkV3Request(payload); err != nil {
		return nil, err
	}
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
	object := func(m map[string]any, key string) (map[string]any, bool, error) {
		v, present := m[key]
		if !present || v == nil {
			return nil, false, nil
		}
		o, ok := asMap(v)
		if !ok {
			return nil, false, unsealedErr(key + " that is not an object")
		}
		return o, true, nil
	}
	openMessage := func(m map[string]any) error {
		switch c := m["content"].(type) {
		case nil, string:
			if err := openFields(m, session, "content"); err != nil {
				return err
			}
		case []any:
			for _, rp := range c {
				part, ok := asMap(rp)
				if !ok || !isString(part["text"]) {
					return unsealedErr("a content part without text")
				}
				if err := openFields(part, session, "text"); err != nil {
					return err
				}
			}
		default:
			return unsealedErr("content that is not text")
		}
		if err := openFields(m, session, "reasoning_content", "reasoning", "refusal"); err != nil {
			return err
		}
		if audio, ok, err := object(m, "audio"); err != nil {
			return err
		} else if ok {
			if err := openFields(audio, session, "data"); err != nil {
				return err
			}
		}
		if rc, present := m["tool_calls"]; present && rc != nil {
			calls, ok := rc.([]any)
			if !ok {
				return unsealedErr("tool_calls that are not a list")
			}
			for _, raw := range calls {
				call, ok := asMap(raw)
				if !ok {
					return unsealedErr("a tool call that is not an object")
				}
				fn, ok := asMap(call["function"])
				if !ok {
					return unsealedErr("a tool call whose function is not an object")
				}
				if err := openFields(fn, session, "name", "arguments"); err != nil {
					return err
				}
			}
		}
		if fc, ok, err := object(m, "function_call"); err != nil {
			return err
		} else if ok {
			if err := openFields(fc, session, "name", "arguments"); err != nil {
				return err
			}
		}
		if tr, ok, err := object(m, "nearai_tool_result"); err != nil {
			return err
		} else if ok {
			if err := openFields(tr, session, "output"); err != nil {
				return err
			}
		}
		return nil
	}
	return func(event any) error { return eachChoiceHolder(event, openMessage) }
}
