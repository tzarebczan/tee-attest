package teeattest

// Every check on one enclave's evidence (SPEC §5). A provider's own "verified: true"
// is never read. Check names are stable across languages:
//
//	quote           Intel's signature chain on the TDX quote is genuine (DCAP)
//	tcb             the platform's TCB status is one the policy accepts
//	no-debug        the TD is not a debug enclave
//	nonce           the quote commits to the nonce we just made
//	signer-binding  the quote commits to the signing address (gateway: and its TLS key)
//	key-binding     the key we encrypt to is the key behind that bound address
//	tls-observed    gateway: the TLS key bound is the key we actually saw on the wire
//	rtmr3           the runtime event log replays to the quote's RTMR3
//	compose         the app compose hash is bound in MRCONFIGID and the event log
//	gpu             NVIDIA evidence carries our nonce and passes NRAS
//	measurements    the measured software is acceptable (allowlist, pins, callback)

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// Role of an enclave: a model enclave or the provider's gateway.
type Role string

const (
	RoleModel   Role = "model"
	RoleGateway Role = "gateway"
)

// Check names (SPEC §5).
const (
	CheckQuote         = "quote"
	CheckTCB           = "tcb"
	CheckNoDebug       = "no-debug"
	CheckNonce         = "nonce"
	CheckSignerBinding = "signer-binding"
	CheckKeyBinding    = "key-binding"
	CheckTLSObserved   = "tls-observed"
	CheckRTMR3         = "rtmr3"
	CheckCompose       = "compose"
	CheckGPU           = "gpu"
	CheckMeasurements  = "measurements"
)

// RawReport is one dstack enclave's evidence (SPEC §3). Other fields are ignored.
//
// Decoded from JSON, the primary field wins over its alias even when empty
// (signing_public_key over signing_key, request_nonce over nonce), and a field of the wrong
// type makes the report malformed: it then fails its own checks without aborting its siblings.
type RawReport struct {
	SigningAddress     string          `json:"signing_address"`
	SigningAlgo        string          `json:"signing_algo,omitempty"`
	SigningPublicKey   string          `json:"signing_public_key,omitempty"`
	SigningKey         string          `json:"signing_key,omitempty"`
	RequestNonce       string          `json:"request_nonce,omitempty"`
	Nonce              string          `json:"nonce,omitempty"`
	IntelQuote         string          `json:"intel_quote"`
	NvidiaPayload      json.RawMessage `json:"nvidia_payload,omitempty"`
	EventLog           json.RawMessage `json:"event_log,omitempty"`
	TLSCertFingerprint string          `json:"tls_cert_fingerprint,omitempty"`
	Info               *ReportInfo     `json:"info,omitempty"`

	decoded   bool   // set by UnmarshalJSON: aliases below are resolved
	key       string // the resolved encryption key field
	echoed    string // the resolved nonce echo
	hasEcho   bool
	malformed string // why the report cannot be judged, "" when it can
}

// ReportInfo carries the report's claims and the tcb_info (compose file, maybe the event log).
type ReportInfo struct {
	AppID       string          `json:"app_id,omitempty"`
	ComposeHash string          `json:"compose_hash,omitempty"`
	OSImageHash string          `json:"os_image_hash,omitempty"`
	TCBInfo     json.RawMessage `json:"tcb_info,omitempty"`
}

// UnmarshalJSON decodes a report, recording (rather than failing on) wrong-typed fields.
func (r *RawReport) UnmarshalJSON(data []byte) error {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(data, &m); err != nil || m == nil {
		return errors.New("an enclave report is not an object")
	}
	*r = RawReport{decoded: true}
	bad := func(why string) {
		if r.malformed == "" {
			r.malformed = why
		}
	}
	// str reads an optional string field: present is false for a missing or null field.
	str := func(key string) (string, bool) {
		raw, ok := m[key]
		if !ok || isNullRaw(raw) {
			return "", false
		}
		var v string
		if !unmarshalString(raw, &v) {
			bad(key + " is not a string")
			return "", false
		}
		return v, true
	}
	r.SigningAddress, _ = str("signing_address")
	r.SigningAlgo, _ = str("signing_algo")
	r.IntelQuote, _ = str("intel_quote")
	r.TLSCertFingerprint, _ = str("tls_cert_fingerprint")
	var hasPrimary bool
	r.SigningPublicKey, hasPrimary = str("signing_public_key")
	r.SigningKey, _ = str("signing_key")
	r.key = r.SigningKey
	if hasPrimary {
		r.key = r.SigningPublicKey
	}
	var hasRequestNonce, hasNonce bool
	r.RequestNonce, hasRequestNonce = str("request_nonce")
	r.Nonce, hasNonce = str("nonce")
	r.echoed, r.hasEcho = r.Nonce, hasNonce
	if hasRequestNonce {
		r.echoed, r.hasEcho = r.RequestNonce, true
	}
	if raw, ok := m["nvidia_payload"]; ok && !isNullRaw(raw) {
		r.NvidiaPayload = raw
	}
	if raw, ok := m["event_log"]; ok && !isNullRaw(raw) {
		r.EventLog = raw
	}
	if raw, ok := m["info"]; ok && !isNullRaw(raw) {
		var info map[string]json.RawMessage
		if json.Unmarshal(raw, &info) == nil && info != nil {
			r.Info = &ReportInfo{TCBInfo: info["tcb_info"]}
			// Claims only: shown in details, never used for policy or pins. A wrong type is ignored.
			_ = unmarshalString(info["app_id"], &r.Info.AppID)
			_ = unmarshalString(info["compose_hash"], &r.Info.ComposeHash)
			_ = unmarshalString(info["os_image_hash"], &r.Info.OSImageHash)
		}
	}
	return nil
}

var addressPattern = regexp.MustCompile(`^(0x)?[0-9a-fA-F]{40}$`)

// shapeProblem says why a report cannot be judged at all (SPEC §3 shape rules), or "".
func (r *RawReport) shapeProblem() string {
	if r.malformed != "" {
		return r.malformed
	}
	if !addressPattern.MatchString(r.SigningAddress) {
		return "signing_address is missing or not an address"
	}
	if r.IntelQuote == "" {
		return "intel_quote is missing"
	}
	if p := bytes.TrimSpace(r.NvidiaPayload); len(p) > 0 && string(p) != "null" && p[0] != '"' {
		return "nvidia_payload is not JSON text"
	}
	if _, has := r.echo(); !has {
		return "the report does not echo a nonce"
	}
	return ""
}

// encryptionKey is the key field, the primary name winning over its alias.
func (r *RawReport) encryptionKey() string {
	if r.decoded {
		return r.key
	}
	if r.SigningPublicKey != "" {
		return r.SigningPublicKey
	}
	return r.SigningKey
}

// echo is the echoed nonce, the primary name winning over its alias.
func (r *RawReport) echo() (string, bool) {
	if r.decoded {
		return r.echoed, r.hasEcho
	}
	if r.RequestNonce != "" {
		return r.RequestNonce, true
	}
	return r.Nonce, r.Nonce != ""
}

// NvidiaPayloadText returns the GPU evidence as the text to post to NRAS, or "" when absent
// (or not JSON text, which makes the report malformed).
func (r *RawReport) NvidiaPayloadText() string {
	raw := bytes.TrimSpace(r.NvidiaPayload)
	if len(raw) == 0 || raw[0] != '"' {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	return ""
}

// Check is one named result.
type Check struct {
	Name     string `json:"name"`
	OK       bool   `json:"ok"`
	Optional bool   `json:"optional,omitempty"` // failed, but the policy marked it optional
	Detail   string `json:"detail"`
}

// Measurements recorded for an enclave (SPEC §5).
type Measurements struct {
	MrTD        string `json:"mr_td"`
	ComposeHash string `json:"compose_hash"`
	OSImageHash string `json:"os_image_hash"`
	AppID       string `json:"app_id"`
}

// VerifiedEnclave is the outcome of every check on one enclave.
type VerifiedEnclave struct {
	Role           Role
	SigningAddress string // 0x + 40 lowercase hex
	// SigningPublicKey is the encryption target (04‖x‖y hex), "" when not published.
	SigningPublicKey string
	// TLSSPKISHA256 is set for a gateway whose observed TLS key was bound in its quote.
	TLSSPKISHA256 string
	TCBStatus     string
	AdvisoryIDs   []string
	Measurements  Measurements
	Checks        []Check
	OK            bool
}

// Check returns the named check, if present.
func (e *VerifiedEnclave) Check(name string) (Check, bool) {
	for _, c := range e.Checks {
		if c.Name == name {
			return c, true
		}
	}
	return Check{}, false
}

// Policy decides which results are acceptable.
type Policy struct {
	AllowedTCBStatuses []string // default ["UpToDate"]; must not be empty
	RequireGPU         bool     // default true
	// OptionalChecks may fail without rejecting the enclave. Only tcb, rtmr3, compose and gpu
	// may be optional; naming a trust anchor is refused (unsupported_request).
	OptionalChecks []string
}

// DefaultPolicy is SPEC's default policy.
func DefaultPolicy() Policy {
	return Policy{AllowedTCBStatuses: []string{"UpToDate"}, RequireGPU: true}
}

// OptionalAllowed are the only checks a policy may mark optional (SPEC §5). The others are
// the trust anchors.
var OptionalAllowed = []string{CheckTCB, CheckRTMR3, CheckCompose, CheckGPU}

// ValidatePolicy refuses a policy that would let a trust anchor fail (unsupported_request).
func ValidatePolicy(p Policy) error {
	for _, name := range p.OptionalChecks {
		if !slices.Contains(OptionalAllowed, name) {
			return newError(CodeUnsupportedRequest, "the %q check cannot be optional (only %s may be)", name, strings.Join(OptionalAllowed, ", "))
		}
	}
	if len(p.AllowedTCBStatuses) == 0 {
		return newError(CodeUnsupportedRequest, "AllowedTCBStatuses must list at least one status")
	}
	return nil
}

// EnclaveContext says what an enclave is expected to be.
type EnclaveContext struct {
	Role  Role
	Nonce string
	// TLSHost is set for a gateway whose TLS key the caller will pin: observe it there.
	TLSHost string
}

func maybeJSONObject(raw json.RawMessage) (map[string]json.RawMessage, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	if raw[0] == '"' {
		var text string
		if err := json.Unmarshal(raw, &text); err != nil {
			return nil, err
		}
		raw = json.RawMessage(text)
	}
	var out map[string]json.RawMessage
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func isNullRaw(raw json.RawMessage) bool {
	t := bytes.TrimSpace(raw)
	return len(t) == 0 || string(t) == "null"
}

func isHex64(s string) bool { return len(s) == 64 && isLowerHex(s) }

func shortHex(s string) string {
	if !isLowerHex(s) {
		return "(not hex)"
	}
	return sliceStr(s, 0, 16) + "…"
}

// VerifyEnclave runs every check. It never fails for a bad enclave (it returns the failed
// checks; a malformed report fails its quote check with an evidence_malformed detail); it
// returns an error only for verifier_unavailable.
func VerifyEnclave(ctx context.Context, raw *RawReport, ec EnclaveContext, verifiers Verifiers, policy Policy) (*VerifiedEnclave, error) {
	var checks []Check
	add := func(name string, ok bool, detail string) {
		checks = append(checks, Check{Name: name, OK: ok, Detail: detail, Optional: !ok && slices.Contains(policy.OptionalChecks, name)})
	}
	finish := func(out *VerifiedEnclave) *VerifiedEnclave {
		out.Checks = checks
		out.OK = true
		for _, c := range checks {
			if !c.OK && !c.Optional {
				out.OK = false
			}
		}
		if out.AdvisoryIDs == nil {
			out.AdvisoryIDs = []string{}
		}
		return out
	}
	if raw == nil {
		raw = &RawReport{malformed: "the report is missing"}
	}
	if bad := raw.shapeProblem(); bad != "" {
		// Not a check on a verifiable enclave: it cannot be judged at all.
		checks = append(checks, Check{Name: CheckQuote, OK: false, Detail: "evidence_malformed: " + bad})
		address := "0x?"
		if addressPattern.MatchString(raw.SigningAddress) {
			address = "0x" + strip0x(raw.SigningAddress)
		}
		return finish(&VerifiedEnclave{Role: ec.Role, SigningAddress: address, TCBStatus: "unverified"}), nil
	}
	nonce := strings.ToLower(ec.Nonce)
	address := strip0x(raw.SigningAddress)
	publicKey := NormalisePublicKey(raw.encryptionKey())
	out := &VerifiedEnclave{Role: ec.Role, SigningAddress: "0x" + address, SigningPublicKey: publicKey}

	facts, err := verifiers.TDXQuote(ctx, raw.IntelQuote)
	if err != nil {
		if CodeOf(err) == CodeVerifierUnavailable {
			return nil, err
		}
		add(CheckQuote, false, "Intel's check of the quote failed: "+err.Error())
		out.TCBStatus = "unverified"
		return finish(out), nil
	}
	reportData := toHex(facts.ReportData)
	mrConfigID := toHex(facts.MrConfigID)
	add(CheckQuote, true, "Intel DCAP signature chain verified")
	tcbDetail := "TCB status " + facts.TCBStatus
	if len(facts.AdvisoryIDs) > 0 {
		tcbDetail += ", advisories " + strings.Join(facts.AdvisoryIDs, ",")
	}
	add(CheckTCB, slices.Contains(policy.AllowedTCBStatuses, facts.TCBStatus), tcbDetail)
	if facts.DebugEnabled {
		add(CheckNoDebug, false, "a DEBUG enclave")
	} else {
		add(CheckNoDebug, true, "debug bit clear")
	}

	echoed, _ := raw.echo()
	add(CheckNonce, len(nonce) == 64 && strings.ToLower(echoed) == nonce && sliceStr(reportData, 64, 128) == nonce,
		"our nonce is in the quote's report data")

	// report_data[0..32]: the signing address, zero padded; or, for a TLS-bound gateway,
	// sha256(address ‖ sha256(TLS SPKI)).
	claimedFp := ""
	if raw.TLSCertFingerprint != "" {
		claimedFp = strip0x(raw.TLSCertFingerprint)
	}
	boundToFp := func(fp string) bool {
		if len(address) != 40 || !isHex64(fp) || !isLowerHex(address) {
			return false
		}
		a, _ := fromHex(address)
		f, _ := fromHex(fp)
		sum := sha256.Sum256(append(a, f...))
		return sliceStr(reportData, 0, 64) == toHex(sum[:])
	}
	if ec.Role == RoleGateway && (ec.TLSHost != "" || claimedFp != "") {
		observed, didObserve := "", false
		if ec.TLSHost != "" {
			if obs, ok := verifiers.(TLSObserver); ok {
				spki, err := obs.TLSSPKI(ctx, ec.TLSHost)
				if err != nil {
					return nil, err
				}
				observed, didObserve = strings.ToLower(spki), true
			}
		}
		fp, which := claimedFp, "claimed"
		if didObserve {
			fp, which = observed, "observed"
		}
		bound := boundToFp(fp)
		add(CheckSignerBinding, bound, fmt.Sprintf("signing address and %s TLS key %s bound in report data", which, shortHex(fp)))
		if ec.TLSHost != "" {
			// Observed is not enough: the key we saw must be the one the quote commits to.
			// Only then is it exposed as the pin.
			good := didObserve && bound
			switch {
			case good:
				out.TLSSPKISHA256 = observed
				add(CheckTLSObserved, true, fmt.Sprintf("the key %s presented to us is the bound one", ec.TLSHost))
			case !didObserve:
				add(CheckTLSObserved, false, "the TLS key could not be observed here")
			default:
				add(CheckTLSObserved, false, fmt.Sprintf("%s presented %s, which the quote does not bind", ec.TLSHost, shortHex(observed)))
			}
		}
	} else {
		add(CheckSignerBinding, len(address) == 40 && isLowerHex(address) && sliceStr(reportData, 0, 64) == padRight(address, 64, '0'),
			fmt.Sprintf("signing address 0x%s bound in report data", address))
	}
	if ec.Role == RoleModel {
		keyBound := false
		if publicKey != "" {
			pk, _ := fromHex(publicKey)
			if derived, err := EthAddress(pk); err == nil {
				keyBound = strip0x(derived) == address
			}
		}
		detail := "the encryption key is the key behind the bound address"
		if publicKey == "" {
			detail = "the enclave published no encryption key"
		}
		add(CheckKeyBinding, keyBound, detail)
	}

	// Only measured values fill measurements (SPEC §5): the report's info.* fields are claims,
	// shown in details, never used for policy or pins.
	var info ReportInfo
	if raw.Info != nil {
		info = *raw.Info
	}
	var composeHash, osImageHash, appID string
	logErr := func() error {
		tcbInfo, err := maybeJSONObject(info.TCBInfo)
		if err != nil {
			return fmt.Errorf("tcb_info is not JSON: %w", err)
		}
		logRaw := raw.EventLog
		if isNullRaw(logRaw) && tcbInfo != nil {
			logRaw = tcbInfo["event_log"]
		}
		events, err := DecodeEventLog(logRaw)
		if err != nil {
			return err
		}
		replayed, err := ReplayRTMR3(events)
		if err != nil {
			return err
		}
		replayOK := replayed == toHex(facts.RtMr3)
		add(CheckRTMR3, replayOK, "event log replays to the quote's RTMR3")
		logged, hasLogged := EventValue(events, "compose-hash")
		if replayOK {
			if v, ok := EventValue(events, "os-image-hash"); ok {
				osImageHash = strip0x(v)
			}
			if v, ok := EventValue(events, "app-id"); ok {
				appID = strip0x(v)
			}
		}
		var appCompose string
		hasCompose := tcbInfo != nil && unmarshalString(tcbInfo["app_compose"], &appCompose)
		computed := ""
		if hasCompose {
			computed = ComposeHashOf(appCompose)
		}
		composeOK := hasCompose && hasLogged && computed == strip0x(logged) && mrConfigID == padRight("01"+computed, 96, '0')
		if replayOK && composeOK {
			composeHash = computed
		}
		shown := "missing"
		if hasCompose {
			shown = shortHex(computed)
		}
		detail := fmt.Sprintf("app compose hash %s bound in MRCONFIGID and RTMR3", shown)
		if !composeOK && info.ComposeHash != "" {
			detail += "; the report claims " + shortHex(strip0x(info.ComposeHash))
		}
		add(CheckCompose, composeOK, detail)
		return nil
	}()
	if logErr != nil {
		add(CheckRTMR3, false, "event log check failed: "+logErr.Error())
		add(CheckCompose, false, "no replayable event log, so the compose hash is unbound")
	}

	payload := raw.NvidiaPayloadText()
	if ec.Role == RoleModel && (policy.RequireGPU || payload != "") {
		if payload == "" {
			add(CheckGPU, false, "no GPU evidence in the report")
		} else {
			verdict, err := verifiers.GPUEvidence(ctx, payload, nonce)
			if err != nil {
				if CodeOf(err) == CodeVerifierUnavailable {
					return nil, err
				}
				add(CheckGPU, false, err.Error())
			} else {
				add(CheckGPU, verdict.Pass, verdict.Detail)
			}
		}
	}

	out.TCBStatus = facts.TCBStatus
	out.AdvisoryIDs = append([]string{}, facts.AdvisoryIDs...)
	out.Measurements = Measurements{MrTD: toHex(facts.MrTD), ComposeHash: composeHash, OSImageHash: osImageHash, AppID: appID}
	return finish(out), nil
}

// clone deep-copies a verified enclave.
func (e *VerifiedEnclave) clone() *VerifiedEnclave {
	if e == nil {
		return nil
	}
	c := *e
	c.AdvisoryIDs = slices.Clone(e.AdvisoryIDs)
	c.Checks = slices.Clone(e.Checks)
	return &c
}
