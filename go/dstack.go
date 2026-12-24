package teeattest

// dstack measured-boot helpers: the runtime event log and the app compose hash (SPEC §5.8, §5.9).

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

// Event is one dstack event-log entry.
type Event struct {
	IMR          int    `json:"imr"`
	EventType    uint32 `json:"event_type"`
	Digest       string `json:"digest"`
	Event        string `json:"event"`
	EventPayload string `json:"event_payload"`
}

// DecodeEventLog accepts the log as a JSON array, or as a JSON string holding one (SPEC §5.9):
// `null` is malformed; imr and event_type are JSON numbers with no fractional part,
// 0 ≤ imr ≤ 3 and 0 ≤ event_type < 2^32; digest and event_payload are hex strings, an
// optional 0x prefix ignored.
func DecodeEventLog(raw json.RawMessage) ([]Event, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) > 0 && raw[0] == '"' {
		var text string
		if err := json.Unmarshal(raw, &text); err != nil {
			return nil, err
		}
		raw = bytes.TrimSpace(json.RawMessage(text))
	}
	if len(raw) == 0 || raw[0] != '[' {
		return nil, errors.New("the event log is not a list")
	}
	var items []json.RawMessage
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, errors.New("the event log is not a list")
	}
	events := make([]Event, 0, len(items))
	for i, rawItem := range items {
		var item map[string]json.RawMessage
		if err := json.Unmarshal(rawItem, &item); err != nil || item == nil {
			return nil, fmt.Errorf("event %d in the log is not an object", i)
		}
		imr, okIMR := jsonInteger(item["imr"], 0, 3)
		typ, okType := jsonInteger(item["event_type"], 0, 1<<32-1)
		var e Event
		ok := okIMR && okType && unmarshalString(item["digest"], &e.Digest) && unmarshalString(item["event"], &e.Event) &&
			unmarshalString(item["event_payload"], &e.EventPayload)
		if !ok {
			return nil, fmt.Errorf("event %d in the log is malformed", i)
		}
		if _, err := fromHex(e.Digest); err != nil {
			return nil, fmt.Errorf("event %d digest is not hex", i)
		}
		if _, err := fromHex(e.EventPayload); err != nil {
			return nil, fmt.Errorf("event %d payload is not hex", i)
		}
		e.IMR = int(imr)
		e.EventType = uint32(typ)
		events = append(events, e)
	}
	if err := unambiguous(events); err != nil {
		return nil, err
	}
	return events, nil
}

// measuredEvents are the names whose RTMR3 payloads are read as measured values.
var measuredEvents = []string{"compose-hash", "os-image-hash", "app-id"}

// unambiguous refuses a log whose RTMR3 events can be read in two ways (SPEC §5.8). An event
// is hashed as type ":" name ":" payload, so a name with a colon in it has the digest of
// another name with another payload: such a log could be relabelled without changing RTMR3.
// A second event for a value the verifier reads is refused too.
func unambiguous(events []Event) error {
	seen := map[string]int{}
	for _, e := range events {
		if e.IMR != 3 {
			continue
		}
		if strings.Contains(e.Event, ":") {
			return fmt.Errorf("the RTMR3 event name %q contains a colon, so the log can be read in two ways", e.Event)
		}
		seen[e.Event]++
	}
	for _, name := range measuredEvents {
		if seen[name] > 1 {
			return fmt.Errorf("the log has more than one RTMR3 event named %q", name)
		}
	}
	return nil
}

// jsonInteger reads a JSON number with no fractional part (1.0 is integral; 1.5 is not)
// within [lo, hi].
func jsonInteger(raw json.RawMessage, lo, hi int64) (int64, bool) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || !(raw[0] == '-' || raw[0] >= '0' && raw[0] <= '9') {
		return 0, false
	}
	var n json.Number
	if err := json.Unmarshal(raw, &n); err != nil {
		return 0, false
	}
	return integerOf(n, lo, hi)
}

// integerOf accepts a json.Number whose value is an integer within [lo, hi].
func integerOf(n json.Number, lo, hi int64) (int64, bool) {
	if i, err := n.Int64(); err == nil {
		return i, i >= lo && i <= hi
	}
	r, ok := new(big.Rat).SetString(string(n))
	if !ok || !r.IsInt() || !r.Num().IsInt64() {
		return 0, false
	}
	i := r.Num().Int64()
	return i, i >= lo && i <= hi
}

func unmarshalString(raw json.RawMessage, into *string) bool {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || raw[0] != '"' {
		return false
	}
	return json.Unmarshal(raw, into) == nil
}

// ReplayRTMR3 recomputes RTMR3 from the log. Every digest is recomputed; a logged digest
// that disagrees is an error, never trusted.
func ReplayRTMR3(events []Event) (string, error) {
	if err := unambiguous(events); err != nil {
		return "", err
	}
	rtmr := make([]byte, 48)
	for _, e := range events {
		if e.IMR != 3 {
			continue
		}
		payload, err := fromHex(e.EventPayload)
		if err != nil {
			return "", fmt.Errorf("event %q payload is not hex", e.Event)
		}
		h := sha512.New384()
		var typ [4]byte
		binary.LittleEndian.PutUint32(typ[:], e.EventType)
		h.Write(typ[:])
		h.Write([]byte(":"))
		h.Write([]byte(e.Event))
		h.Write([]byte(":"))
		h.Write(payload)
		digest := h.Sum(nil)
		if strip0x(e.Digest) != "" && strip0x(e.Digest) != toHex(digest) {
			return "", fmt.Errorf("event log digest mismatch for RTMR3 event %q", e.Event)
		}
		next := sha512.Sum384(append(rtmr, digest...))
		rtmr = next[:]
	}
	return toHex(rtmr), nil
}

// EventValue returns the payload of a named RTMR3 event ("compose-hash", "os-image-hash", "app-id").
func EventValue(events []Event, name string) (string, bool) {
	for _, e := range events {
		if e.IMR == 3 && e.Event == name {
			return e.EventPayload, true
		}
	}
	return "", false
}

// ComposeHashOf is sha256(utf8(app_compose)) hex.
func ComposeHashOf(appCompose string) string {
	sum := sha256.Sum256([]byte(appCompose))
	return toHex(sum[:])
}
