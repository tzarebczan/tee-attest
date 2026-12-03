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
	"fmt"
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
}

// ReportInfo carries the report's claims and the tcb_info (compose file, maybe the event log).
type ReportInfo struct {
	AppID       string          `json:"app_id,omitempty"`
	ComposeHash string          `json:"compose_hash,omitempty"`
	OSImageHash string          `json:"os_image_hash,omitempty"`
	TCBInfo     json.RawMessage `json:"tcb_info,omitempty"`
}

// NvidiaPayloadText returns the GPU evidence as the text to post to NRAS, or "" when absent.
func (r *RawReport) NvidiaPayloadText() string {
	raw := bytes.TrimSpace(r.NvidiaPayload)
	if len(raw) == 0 || string(raw) == "null" {
		return ""
	}
	if raw[0] == '"' {
		var s string
		if json.Unmarshal(raw, &s) == nil {
			return s
		}
		return ""
	}
	return string(raw)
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
	AllowedTCBStatuses []string // default ["UpToDate"]
	RequireGPU         bool     // default true
	OptionalChecks     []string // checks that may fail without rejecting the enclave
}

// DefaultPolicy is SPEC's default policy.
func DefaultPolicy() Policy {
	return Policy{AllowedTCBStatuses: []string{"UpToDate"}, RequireGPU: true}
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

// VerifyEnclave runs every check. It never fails for a bad enclave (it returns the failed
// checks); it returns an error only for verifier_unavailable.
func VerifyEnclave(ctx context.Context, raw *RawReport, ec EnclaveContext, verifiers Verifiers, policy Policy) (*VerifiedEnclave, error) {
	var checks []Check
	add := func(name string, ok bool, detail string) {
		checks = append(checks, Check{Name: name, OK: ok, Detail: detail, Optional: !ok && slices.Contains(policy.OptionalChecks, name)})
	}
	nonce := strings.ToLower(ec.Nonce)
	address := strip0x(raw.SigningAddress)
	pkField := raw.SigningPublicKey
	if pkField == "" {
		pkField = raw.SigningKey
	}
	publicKey := NormalisePublicKey(pkField)
	out := &VerifiedEnclave{Role: ec.Role, SigningAddress: "0x" + address, SigningPublicKey: publicKey}
	finish := func() *VerifiedEnclave {
		out.Checks = checks
		out.OK = true
		for _, c := range checks {
			if !c.OK && !c.Optional {
				out.OK = false
			}
		}
		return out
	}

	facts, err := verifiers.TDXQuote(ctx, raw.IntelQuote)
	if err != nil {
		if CodeOf(err) == CodeVerifierUnavailable {
			return nil, err
		}
		add(CheckQuote, false, "Intel's check of the quote failed: "+err.Error())
		out.TCBStatus = "unverified"
		out.AdvisoryIDs = []string{}
		return finish(), nil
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

	echoed := raw.RequestNonce
	if echoed == "" {
		echoed = raw.Nonce
	}
	add(CheckNonce, len(nonce) == 64 && strings.ToLower(echoed) == nonce && sliceStr(reportData, 64, 128) == nonce,
		"our nonce is in the quote's report data")

	// report_data[0..32]: the signing address, zero padded; or, for a TLS-bound gateway,
	// sha256(address ‖ sha256(TLS SPKI)).
	claimedFp := ""
	if raw.TLSCertFingerprint != "" {
		claimedFp = strip0x(raw.TLSCertFingerprint)
	}
	boundToFp := func(fp string) bool {
		if len(address) != 40 || len(fp) != 64 || !isLowerHex(fp) || !isLowerHex(address) {
			return false
		}
		a, _ := fromHex(address)
		f, _ := fromHex(fp)
		sum := sha256.Sum256(append(a, f...))
		return sliceStr(reportData, 0, 64) == toHex(sum[:])
	}
	if ec.Role == RoleGateway && (ec.TLSHost != "" || claimedFp != "") {
		observed := ""
		if ec.TLSHost != "" {
			if obs, ok := verifiers.(TLSObserver); ok {
				spki, err := obs.TLSSPKI(ctx, ec.TLSHost)
				if err != nil {
					return nil, err
				}
				observed = spki
			}
		}
		fp := observed
		if fp == "" {
			fp = claimedFp
		}
		add(CheckSignerBinding, boundToFp(fp), fmt.Sprintf("signing address and TLS key %s… bound in report data", sliceStr(fp, 0, 16)))
		if ec.TLSHost != "" {
			if observed != "" {
				out.TLSSPKISHA256 = observed
				add(CheckTLSObserved, true, fmt.Sprintf("the key %s presented to us is the bound one", ec.TLSHost))
			} else {
				add(CheckTLSObserved, false, "the TLS key could not be observed here")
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

	var info ReportInfo
	if raw.Info != nil {
		info = *raw.Info
	}
	composeHash := strip0x(info.ComposeHash)
	if info.ComposeHash == "" {
		composeHash = sliceStr(mrConfigID, 2, 66)
	}
	osImageHash := strip0x(info.OSImageHash)
	appID := strip0x(info.AppID)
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
		add(CheckRTMR3, replayed == toHex(facts.RtMr3), "event log replays to the quote's RTMR3")
		// Values taken from a replayed log are measured; the report's own fields are only claims.
		logged, hasLogged := EventValue(events, "compose-hash")
		if v, ok := EventValue(events, "os-image-hash"); ok {
			osImageHash = v
		}
		if v, ok := EventValue(events, "app-id"); ok {
			appID = v
		}
		var appCompose string
		if tcbInfo != nil {
			_ = json.Unmarshal(tcbInfo["app_compose"], &appCompose)
		}
		computed := ""
		if appCompose != "" {
			computed = ComposeHashOf(appCompose)
			composeHash = computed
		}
		shown := "missing"
		if computed != "" {
			shown = computed[:16]
		}
		add(CheckCompose, computed != "" && hasLogged && computed == logged && mrConfigID == padRight("01"+computed, 96, '0'),
			fmt.Sprintf("app compose hash %s bound in MRCONFIGID and RTMR3", shown))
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
	return finish(), nil
}
