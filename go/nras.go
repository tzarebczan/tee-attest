package teeattest

// NVIDIA Remote Attestation Service (SPEC §4). The response must have NRAS's exact shape;
// every returned token is checked against NVIDIA's published JWKS, fetched from NVIDIA's own
// URL over TLS (ES384, the key named by the token's kid, fixed issuer, exp required); the
// overall result must be true and its eat_nonce must be ours.

import (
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
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/sync/singleflight"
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
	opts    NRASOptions
	client  *http.Client
	mu      sync.Mutex
	keys    *jwks
	keysAt  time.Time
	fetches singleflight.Group
}

// jwks is a parsed key set: keys by kid, and the kids published more than once.
type jwks struct {
	byKid     map[string]*ecdsa.PublicKey
	ambiguous map[string]bool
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
		return GPUVerdict{}, nrasUnavailable(err, "NRAS request: %v", err)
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
	return v.judgeNRAS(ctx, body, nonce)
}

// judgeNRAS checks NRAS's answer: its exact shape, every token, the overall result and nonce.
func (v *NRASVerifier) judgeNRAS(ctx context.Context, body []byte, nonce string) (GPUVerdict, error) {
	tokens, err := nrasTokens(body)
	if err != nil {
		return GPUVerdict{false, "NRAS response was not understood: " + err.Error()}, nil
	}
	keys, err := v.keySet(ctx)
	if err != nil {
		return GPUVerdict{}, err
	}
	var overall jwt.MapClaims
	for i, token := range tokens {
		claims, err := verifyNRASToken(token, keys)
		if err != nil {
			which := "detached"
			if i == 0 {
				which = "overall"
			}
			return GPUVerdict{false, fmt.Sprintf("the %s NRAS token did not verify against NVIDIA's keys: %v", which, err)}, nil
		}
		if i == 0 {
			overall = claims
		}
	}
	if result, _ := overall["x-nvidia-overall-att-result"].(bool); !result {
		return GPUVerdict{false, "NRAS overall result is not true"}, nil
	}
	tokenNonce, isString := overall["eat_nonce"].(string)
	if !isString {
		return GPUVerdict{false, "the NRAS token carries no eat_nonce string"}, nil
	}
	if strings.ToLower(tokenNonce) != nonce {
		return GPUVerdict{false, "NRAS token nonce is not ours"}, nil
	}
	return GPUVerdict{true, fmt.Sprintf("NRAS overall result true; %d token(s) signed by NVIDIA, nonce bound", len(tokens))}, nil
}

// nrasTokens reads exactly [["JWT", overall], {"GPU-0": token, ...}] into [overall, detached...]:
// a two-element array whose first element is ["JWT", <string>] and whose second is an object
// of at least one entry, every value a string. Anything else is refused.
func nrasTokens(body []byte) ([]string, error) {
	var parsed []json.RawMessage
	if err := json.Unmarshal(body, &parsed); err != nil || len(parsed) != 2 {
		return nil, errors.New("not a two-element list")
	}
	var head []json.RawMessage
	if err := json.Unmarshal(parsed[0], &head); err != nil || len(head) != 2 {
		return nil, errors.New(`the first element is not ["JWT", token]`)
	}
	var tag, overall string
	if !unmarshalString(head[0], &tag) || tag != "JWT" || !unmarshalString(head[1], &overall) || overall == "" {
		return nil, errors.New(`the first element is not ["JWT", token]`)
	}
	var detached map[string]json.RawMessage
	if err := json.Unmarshal(parsed[1], &detached); err != nil || detached == nil {
		return nil, errors.New("the detached tokens are not an object")
	}
	if len(detached) == 0 {
		return nil, errors.New("there are no detached tokens")
	}
	names := make([]string, 0, len(detached))
	for name := range detached {
		names = append(names, name)
	}
	slices.Sort(names)
	tokens := []string{overall}
	for _, name := range names {
		var token string
		if !unmarshalString(detached[name], &token) || token == "" {
			return nil, fmt.Errorf("the detached entry %q is not a token string", name)
		}
		tokens = append(tokens, token)
	}
	return tokens, nil
}

// verifyNRASToken checks one token: ES384, the key named by its kid (exactly one), NRAS's
// issuer, a present and unexpired exp.
func verifyNRASToken(token string, keys *jwks) (jwt.MapClaims, error) {
	claims := jwt.MapClaims{}
	_, err := jwt.ParseWithClaims(token, claims, func(t *jwt.Token) (any, error) {
		kid, ok := t.Header["kid"].(string)
		switch {
		case !ok || kid == "":
			return nil, errors.New("the token names no kid")
		case keys.ambiguous[kid]:
			return nil, fmt.Errorf("NVIDIA's key set publishes kid %q more than once", kid)
		}
		key, found := keys.byKid[kid]
		if !found {
			return nil, fmt.Errorf("no NVIDIA key with kid %q", kid)
		}
		return key, nil
	}, jwt.WithValidMethods([]string{"ES384"}), jwt.WithIssuer(NRASIssuer), jwt.WithLeeway(60*time.Second), jwt.WithExpirationRequired())
	if err != nil {
		return nil, err
	}
	return claims, nil
}

// keySet returns NVIDIA's key set, fetched at most once per TTL; concurrent misses share one
// fetch. A key set that cannot be fetched or parsed is verifier_unavailable.
func (v *NRASVerifier) keySet(ctx context.Context) (*jwks, error) {
	v.mu.Lock()
	keys, fresh := v.keys, v.keys != nil && time.Since(v.keysAt) < v.opts.JWKSTTL
	v.mu.Unlock()
	if fresh {
		return keys, nil
	}
	ch := v.fetches.DoChan("jwks", func() (any, error) {
		fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 60*time.Second)
		defer cancel()
		keys, err := v.fetchJWKS(fctx)
		if err != nil {
			return nil, err
		}
		v.mu.Lock()
		v.keys, v.keysAt = keys, time.Now()
		v.mu.Unlock()
		return keys, nil
	})
	select {
	case r := <-ch:
		if r.Err != nil {
			return nil, r.Err
		}
		return r.Val.(*jwks), nil
	case <-ctx.Done():
		return nil, nrasUnavailable(ctx.Err(), "NVIDIA JWKS unavailable: %v", ctx.Err())
	}
}

func (v *NRASVerifier) fetchJWKS(ctx context.Context) (*jwks, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.opts.JWKSURL, nil)
	if err != nil {
		return nil, nrasUnavailable(err, "NVIDIA JWKS request: %v", err)
	}
	resp, err := v.client.Do(req)
	if err != nil {
		return nil, nrasUnavailable(err, "NVIDIA JWKS unavailable: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, nrasUnavailable(err, "NVIDIA JWKS unavailable: %v", err)
	}
	if resp.StatusCode != 200 {
		return nil, nrasUnavailable(nil, "NVIDIA JWKS unavailable: HTTP %d", resp.StatusCode)
	}
	keys, err := parseJWKS(body)
	if err != nil {
		return nil, nrasUnavailable(err, "NVIDIA JWKS unusable: %v", err)
	}
	return keys, nil
}

// ParseJWKS reads the EC P-384 keys of a JWK set, by kid. A kid published more than once is
// left out (a token naming it cannot be verified).
func ParseJWKS(body []byte) (map[string]*ecdsa.PublicKey, error) {
	set, err := parseJWKS(body)
	if err != nil {
		return nil, err
	}
	return set.byKid, nil
}

func parseJWKS(body []byte) (*jwks, error) {
	var set struct {
		Keys []struct {
			Kty, Crv, Kid, X, Y string
		} `json:"keys"`
	}
	if err := json.Unmarshal(body, &set); err != nil {
		return nil, fmt.Errorf("JWKS is not JSON: %w", err)
	}
	out := &jwks{byKid: map[string]*ecdsa.PublicKey{}, ambiguous: map[string]bool{}}
	seen := map[string]int{}
	for _, k := range set.Keys {
		seen[k.Kid]++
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
		out.byKid[k.Kid] = pub
	}
	for kid, n := range seen {
		if n > 1 {
			out.ambiguous[kid] = true
			delete(out.byKid, kid)
		}
	}
	if len(out.byKid) == 0 && len(out.ambiguous) == 0 {
		return nil, errors.New("JWKS holds no P-384 keys")
	}
	return out, nil
}
