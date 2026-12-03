package teeattest

// The outside facts verification rests on, as replaceable interfaces:
//
//	TDXQuote     is this Intel TDX quote genuine, and what is the platform's TCB status? (Intel DCAP)
//	GPUEvidence  is this NVIDIA GPU evidence genuine and bound to our nonce? (NVIDIA NRAS)
//	TLSSPKI      which public key does a host actually present? (optional TLSObserver)
//
// Tests replace these; nothing else touches the network to decide a verdict.

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"strings"
	"time"
)

// QuoteFacts are what Intel DCAP verification of a quote yields (SPEC §4).
type QuoteFacts struct {
	TCBStatus    string
	AdvisoryIDs  []string
	DebugEnabled bool
	ReportData   []byte // 64
	MrTD         []byte // 48
	MrConfigID   []byte // 48
	RtMr3        []byte // 48
}

// GPUVerdict is NRAS's verdict on GPU evidence.
type GPUVerdict struct {
	Pass   bool
	Detail string
}

// Verifiers verify the hardware evidence.
type Verifiers interface {
	// TDXQuote verifies a TDX quote (hex). It returns an *Error with code verifier_unavailable
	// only when collateral cannot be had; any other error is a bad quote.
	TDXQuote(ctx context.Context, quoteHex string) (QuoteFacts, error)
	// GPUEvidence verifies the provider's nvidia_payload text against our nonce.
	// It returns an error only for verifier_unavailable.
	GPUEvidence(ctx context.Context, payload, nonce string) (GPUVerdict, error)
}

// TLSObserver is implemented by verifiers that can see a host's TLS key (server runtimes).
type TLSObserver interface {
	// TLSSPKI returns the SHA-256 (hex) of the SubjectPublicKeyInfo host presents on port 443.
	TLSSPKI(ctx context.Context, host string) (string, error)
}

// Outside services. The defaults trust no inference provider for collateral.
const (
	IntelPCSURL = "https://api.trustedservices.intel.com"
	NRASURL     = "https://nras.attestation.nvidia.com/v3/attest/gpu"
	NRASIssuer  = "https://nras.attestation.nvidia.com"
	NRASJWKSURL = "https://nras.attestation.nvidia.com/.well-known/jwks.json"
)

// VerifierOptions configures DefaultVerifiers.
type VerifierOptions struct {
	DCAP DCAPOptions
	NRAS NRASOptions
	// DisableTLSObserver makes the verifiers unable to observe TLS keys.
	DisableTLSObserver bool
}

type defaultVerifiers struct {
	dcap *DCAPVerifier
	nras *NRASVerifier
}

func (v *defaultVerifiers) TDXQuote(ctx context.Context, q string) (QuoteFacts, error) {
	return v.dcap.TDXQuote(ctx, q)
}
func (v *defaultVerifiers) GPUEvidence(ctx context.Context, p, n string) (GPUVerdict, error) {
	return v.nras.GPUEvidence(ctx, p, n)
}

type observingVerifiers struct{ *defaultVerifiers }

func (observingVerifiers) TLSSPKI(ctx context.Context, host string) (string, error) {
	return ObserveTLSSPKI(ctx, host)
}

// DefaultVerifiers returns Intel DCAP (collateral from Intel's PCS), NVIDIA NRAS (tokens checked
// against NVIDIA's JWKS) and, unless disabled, TLS key observation.
func DefaultVerifiers(opts VerifierOptions) Verifiers {
	base := &defaultVerifiers{dcap: NewDCAPVerifier(opts.DCAP), nras: NewNRASVerifier(opts.NRAS)}
	if opts.DisableTLSObserver {
		return base
	}
	return observingVerifiers{base}
}

// SPKISHA256 hashes a DER SubjectPublicKeyInfo.
func SPKISHA256(spkiDER []byte) string {
	sum := sha256.Sum256(spkiDER)
	return hex.EncodeToString(sum[:])
}

// ObserveTLSSPKI connects to host:443 (normal certificate verification) and returns the
// SHA-256 of the leaf's SPKI. Failure is verifier_unavailable.
func ObserveTLSSPKI(ctx context.Context, host string) (string, error) {
	addr := host
	if _, _, err := net.SplitHostPort(host); err != nil {
		addr = net.JoinHostPort(host, "443")
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	dialer := &tls.Dialer{Config: &tls.Config{ServerName: strings.Split(addr, ":")[0], MinVersion: tls.VersionTLS12}}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return "", wrapError(CodeVerifierUnavailable, true, err, "%s: %v", host, err)
	}
	defer conn.Close()
	state := conn.(*tls.Conn).ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return "", newError(CodeVerifierUnavailable, "no certificate from %s", host)
	}
	return SPKISHA256(state.PeerCertificates[0].RawSubjectPublicKeyInfo), nil
}

// ErrTLSPinMismatch is the cause of the network_error a pinned transport reports when the
// server presents another key.
var ErrTLSPinMismatch = errors.New("TLS_PIN_MISMATCH: the key is not the one bound in the gateway's attestation")

// PinnedTransport returns a RoundTripper whose TLS handshakes only complete when the server's
// leaf SPKI SHA-256 equals spkiSHA256 (normal certificate verification still applies). It is
// built from fixed settings: no proxy, no inherited dial hooks or global transport, HTTPS
// only (a plain http:// request is refused before any connection). A RoundTripper never
// follows redirects.
func PinnedTransport(spkiSHA256 string) http.RoundTripper {
	return pinnedTransportWithRoots(spkiSHA256, nil)
}

// pinnedTransportWithRoots is PinnedTransport verifying certificates against roots (nil: the
// system's). Tests pass their own root.
func pinnedTransportWithRoots(spkiSHA256 string, roots *x509.CertPool) http.RoundTripper {
	want := strings.ToLower(spkiSHA256)
	dialer := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
	t := &http.Transport{
		Proxy:       nil,
		DialContext: dialer.DialContext,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs:    roots,
			VerifyConnection: func(cs tls.ConnectionState) error {
				if len(cs.PeerCertificates) == 0 || SPKISHA256(cs.PeerCertificates[0].RawSubjectPublicKeyInfo) != want {
					return ErrTLSPinMismatch
				}
				return nil
			},
		},
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 5 * time.Minute,
		ExpectContinueTimeout: time.Second,
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConns:          16,
	}
	return &pinnedTransport{inner: t}
}

type pinnedTransport struct{ inner *http.Transport }

func (p *pinnedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL == nil || req.URL.Scheme != "https" {
		if req.Body != nil {
			req.Body.Close()
		}
		return nil, newError(CodeUnsupportedRequest, "the TLS-pinned wire only speaks https, not %v", req.URL)
	}
	return p.inner.RoundTrip(req)
}

// CloseIdleConnections closes idle pinned connections.
func (p *pinnedTransport) CloseIdleConnections() { p.inner.CloseIdleConnections() }
