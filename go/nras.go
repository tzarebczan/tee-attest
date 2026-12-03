package teeattest

// NVIDIA Remote Attestation Service. Every returned token is checked here against
// NVIDIA's published JWKS (ES384, fixed issuer), the overall result must be true, and
// the token's nonce (when present) must be ours.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// NRASOptions configures the NRAS verifier.
type NRASOptions struct {
	URL        string // default NRASURL
	JWKSURL    string // default NRASJWKSURL
	HTTPClient *http.Client
	// JWKSTTL: the key set is reused this long. Default 1h.
	JWKSTTL time.Duration
}

// NRASVerifier verifies NVIDIA GPU evidence.
type NRASVerifier struct {
	opts   NRASOptions
	client *http.Client
	mu     sync.Mutex
	keys   map[string]*ecdsa.PublicKey
	keysAt time.Time
}

// NewNRASVerifier makes an NRAS verifier.
func NewNRASVerifier(opts NRASOptions) *NRASVerifier {
	if opts.URL == "" {
		opts.URL = NRASURL
	}
	if opts.JWKSURL == "" {
		opts.JWKSURL = NRASJWKSURL
	}
	if opts.JWKSTTL == 0 {
		opts.JWKSTTL = time.Hour
	}
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 60 * time.Second}
	}
	return &NRASVerifier{opts: opts, client: client}
}

func nrasUnavailable(err error, format string, args ...any) error {
	return wrapError(CodeVerifierUnavailable, true, err, format, args...)
}

// GPUEvidence implements Verifiers.
func (v *NRASVerifier) GPUEvidence(ctx context.Context, payload, nonce string) (GPUVerdict, error) {
	var evidence struct {
		Nonce string `json:"nonce"`
	}
	if err := json.Unmarshal([]byte(payload), &evidence); err != nil {
		return GPUVerdict{false, "GPU evidence is not JSON"}, nil
	}
	if strings.ToLower(evidence.Nonce) != nonce {
		return GPUVerdict{false, "GPU evidence nonce is not ours"}, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, v.opts.URL, strings.NewReader(payload))
	if err != nil {
		return GPUVerdict{}, err
	}
	req.Header.Set("content-type", "application/json")
	req.Header.Set("accept", "application/json")
	resp, err := v.client.Do(req)
	if err != nil {
		return GPUVerdict{}, nrasUnavailable(err, "NRAS unreachable: %v", err)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	resp.Body.Close()
	if err != nil {
		return GPUVerdict{}, nrasUnavailable(err, "NRAS unreachable: %v", err)
	}
	if resp.StatusCode >= 500 || resp.StatusCode == 429 {
		return GPUVerdict{}, nrasUnavailable(nil, "NRAS HTTP %d", resp.StatusCode)
	}
	if resp.StatusCode != 200 {
		return GPUVerdict{false, fmt.Sprintf("NRAS rejected the evidence (HTTP %d)", resp.StatusCode)}, nil
	}
	tokens, err := nrasTokens(body)
	if err != nil {
		return GPUVerdict{false, "NRAS response was not understood"}, nil
	}
	var overall jwt.MapClaims
	for i, token := range tokens {
		claims, err := v.verifyToken(ctx, token)
		if err != nil {
			if CodeOf(err) == CodeVerifierUnavailable {
				return GPUVerdict{}, err
			}
			return GPUVerdict{false, "an NRAS token's signature did not verify against NVIDIA's keys: " + err.Error()}, nil
		}
		if i == 0 {
			overall = claims
		}
	}
	if result, _ := overall["x-nvidia-overall-att-result"].(bool); !result {
		return GPUVerdict{false, "NRAS overall result is not true"}, nil
	}
	tokenNonce, hasNonce := overall["eat_nonce"].(string)
	if hasNonce && strings.ToLower(tokenNonce) != nonce {
		return GPUVerdict{false, "NRAS token nonce is not ours"}, nil
	}
	detail := fmt.Sprintf("NRAS overall result true; %d token(s) signed by NVIDIA", len(tokens))
	if hasNonce {
		detail += ", nonce bound"
	}
	return GPUVerdict{true, detail}, nil
}

// nrasTokens reads [["JWT", overall], {"GPU-0": token, ...}] into [overall, detached...].
func nrasTokens(body []byte) ([]string, error) {
	var parsed []json.RawMessage
	if err := json.Unmarshal(body, &parsed); err != nil || len(parsed) == 0 {
		return nil, errors.New("not a list")
	}
	var head []any
	if err := json.Unmarshal(parsed[0], &head); err != nil || len(head) < 2 {
		return nil, errors.New("no overall token")
	}
	overall, ok := head[1].(string)
	if !ok {
		return nil, errors.New("no overall token")
	}
	tokens := []string{overall}
	if len(parsed) > 1 {
		dec := json.NewDecoder(bytes.NewReader(parsed[1]))
		var detached map[string]any
		if err := dec.Decode(&detached); err == nil {
			for _, t := range detached {
				if s, ok := t.(string); ok {
					tokens = append(tokens, s)
				}
			}
		}
	}
	return tokens, nil
}

func (v *NRASVerifier) verifyToken(ctx context.Context, token string) (jwt.MapClaims, error) {
	claims := jwt.MapClaims{}
	var keyErr error
	_, err := jwt.ParseWithClaims(token, claims, func(t *jwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		key, err := v.key(ctx, kid)
		if err != nil {
			keyErr = err
		}
		return key, err
	}, jwt.WithValidMethods([]string{"ES384"}), jwt.WithIssuer(NRASIssuer), jwt.WithLeeway(60*time.Second), jwt.WithExpirationRequired())
	if keyErr != nil && CodeOf(keyErr) == CodeVerifierUnavailable {
		return nil, keyErr
	}
	if err != nil {
		return nil, err
	}
	return claims, nil
}

func (v *NRASVerifier) key(ctx context.Context, kid string) (*ecdsa.PublicKey, error) {
	v.mu.Lock()
	keys, fresh := v.keys, time.Since(v.keysAt) < v.opts.JWKSTTL
	v.mu.Unlock()
	if k, ok := keys[kid]; ok && fresh {
		return k, nil
	}
	keys, err := v.fetchJWKS(ctx)
	if err != nil {
		return nil, err
	}
	v.mu.Lock()
	v.keys, v.keysAt = keys, time.Now()
	v.mu.Unlock()
	if k, ok := keys[kid]; ok {
		return k, nil
	}
	if kid == "" && len(keys) == 1 {
		for _, k := range keys {
			return k, nil
		}
	}
	return nil, fmt.Errorf("no NVIDIA key with kid %q", kid)
}

func (v *NRASVerifier) fetchJWKS(ctx context.Context) (map[string]*ecdsa.PublicKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.opts.JWKSURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := v.client.Do(req)
	if err != nil {
		return nil, nrasUnavailable(err, "NVIDIA JWKS unavailable: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil || resp.StatusCode != 200 {
		return nil, nrasUnavailable(err, "NVIDIA JWKS unavailable: HTTP %d", resp.StatusCode)
	}
	return ParseJWKS(body)
}

// ParseJWKS reads the EC P-384 keys of a JWK set, by kid.
func ParseJWKS(body []byte) (map[string]*ecdsa.PublicKey, error) {
	var set struct {
		Keys []struct {
			Kty, Crv, Kid, X, Y string
		} `json:"keys"`
	}
	if err := json.Unmarshal(body, &set); err != nil {
		return nil, fmt.Errorf("JWKS is not JSON: %w", err)
	}
	keys := map[string]*ecdsa.PublicKey{}
	for _, k := range set.Keys {
		if k.Kty != "EC" || k.Crv != "P-384" {
			continue
		}
		x, err1 := base64.RawURLEncoding.DecodeString(strings.TrimRight(k.X, "="))
		y, err2 := base64.RawURLEncoding.DecodeString(strings.TrimRight(k.Y, "="))
		if err1 != nil || err2 != nil {
			continue
		}
		pub := &ecdsa.PublicKey{Curve: elliptic.P384(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
		if !pub.Curve.IsOnCurve(pub.X, pub.Y) { //nolint:staticcheck // validating a JWK point
			continue
		}
		keys[k.Kid] = pub
	}
	if len(keys) == 0 {
		return nil, errors.New("JWKS holds no P-384 keys")
	}
	return keys, nil
}
