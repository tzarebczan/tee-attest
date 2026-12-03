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

// DecodeEventLog accepts the log as a JSON array, or as a JSON string holding one.
func DecodeEventLog(raw json.RawMessage) ([]Event, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) > 0 && raw[0] == '"' {
		var text string
		if err := json.Unmarshal(raw, &text); err != nil {
			return nil, err
		}
		raw = json.RawMessage(text)
	}
	var items []map[string]json.RawMessage
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, errors.New("the event log is not a list")
	}
	events := make([]Event, 0, len(items))
	for _, item := range items {
		var e Event
		var imr, typ float64
		ok := unmarshalStrict(item["imr"], &imr) && unmarshalStrict(item["event_type"], &typ) &&
			unmarshalStrict(item["digest"], &e.Digest) && unmarshalStrict(item["event"], &e.Event) &&
			unmarshalStrict(item["event_payload"], &e.EventPayload)
		if !ok {
			return nil, errors.New("an event in the log is malformed")
		}
		e.IMR = int(imr)
		e.EventType = uint32(int64(typ))
		events = append(events, e)
	}
	return events, nil
}

func unmarshalStrict(raw json.RawMessage, into any) bool {
	if len(raw) == 0 || string(raw) == "null" {
		return false
	}
	return json.Unmarshal(raw, into) == nil
}

// ReplayRTMR3 recomputes RTMR3 from the log. Every digest is recomputed; a logged digest
// that disagrees is an error, never trusted.
func ReplayRTMR3(events []Event) (string, error) {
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
		if e.Digest != "" && strings.ToLower(e.Digest) != toHex(digest) {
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
