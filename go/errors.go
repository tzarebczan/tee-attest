package teeattest

import (
	"errors"
	"fmt"
	"strings"
)

// Code is a stable error code shared by every implementation (SPEC §11).
type Code string

// Error codes. Infrastructure failures are Retryable; rejections are not.
const (
	CodeEvidenceUnavailable  Code = "evidence_unavailable"
	CodeEvidenceMalformed    Code = "evidence_malformed"
	CodeVerifierUnavailable  Code = "verifier_unavailable"
	CodeAttestationRejected  Code = "attestation_rejected"
	CodeMeasurementsChanged  Code = "measurements_changed"
	CodeSignatureUnavailable Code = "signature_unavailable"
	CodeSignatureMismatch    Code = "signature_mismatch"
	CodeE2EEFailed           Code = "e2ee_failed"
	CodeReplyUnsealed        Code = "reply_unsealed"
	CodeTransportStopped     Code = "transport_stopped"
	CodeUnsupportedRequest   Code = "unsupported_request"
	// CodeNetworkError: the inference request itself failed (DNS, connect, TLS, a broken body).
	// The original error is the cause. A TLS pin mismatch is reported here, says
	// TLS_PIN_MISMATCH, wraps ErrTLSPinMismatch, and is not retryable.
	CodeNetworkError Code = "network_error"
)

// Error is every failure this package reports. Use errors.As to read Code.
type Error struct {
	Code      Code
	Message   string
	Retryable bool
	// Failures and Report are set for attestation_rejected / measurements_changed:
	// one line per failed check, and the human-readable report.
	Failures []string
	Report   string
	Err      error
}

func (e *Error) Error() string { return fmt.Sprintf("%s: %s", e.Code, e.Message) }
func (e *Error) Unwrap() error { return e.Err }

// Is lets errors.Is(err, &Error{Code: X}) match by code.
func (e *Error) Is(target error) bool {
	var t *Error
	if errors.As(target, &t) {
		return t.Code == e.Code && t.Message == ""
	}
	return false
}

func newError(code Code, format string, args ...any) *Error {
	return &Error{Code: code, Message: fmt.Sprintf(format, args...)}
}

func wrapError(code Code, retryable bool, cause error, format string, args ...any) *Error {
	return &Error{Code: code, Message: fmt.Sprintf(format, args...), Retryable: retryable, Err: cause}
}

// CodeOf returns the Code of err if it is (or wraps) an *Error, else "".
func CodeOf(err error) Code {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

func newRejection(provider, model string, failures []string, report string, code Code) *Error {
	return &Error{
		Code:     code,
		Message:  fmt.Sprintf("TEE attestation rejected for %s/%s: %s", provider, model, strings.Join(failures, "; ")),
		Failures: failures,
		Report:   report,
	}
}

// networkError wraps a failure of the inference request itself. Errors that are already an
// *Error (a refusal before any connection) keep their code.
func networkError(cause error) error {
	var te *Error
	if errors.As(cause, &te) {
		return cause
	}
	if errors.Is(cause, ErrTLSPinMismatch) {
		return &Error{Code: CodeNetworkError, Retryable: false, Err: cause,
			Message: "TLS_PIN_MISMATCH: the server's key is not the one the gateway attested"}
	}
	return &Error{Code: CodeNetworkError, Retryable: true, Err: cause, Message: "the inference request failed: " + cause.Error()}
}
