package teeattest

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type nrasFake struct {
	key      *ecdsa.PrivateKey
	jwks     atomic.Value // string
	jwksCode atomic.Int32
	jwksHits atomic.Int32
	answer   atomic.Value // string
	nrasCode atomic.Int32
	srv      *httptest.Server
	verifier *NRASVerifier
}

func jwk(kid string, pub *ecdsa.PublicKey) map[string]string {
	pad := func(b []byte) string {
		out := make([]byte, 48)
		copy(out[48-len(b):], b)
		return base64.RawURLEncoding.EncodeToString(out)
	}
	return map[string]string{"kty": "EC", "crv": "P-384", "kid": kid, "x": pad(pub.X.Bytes()), "y": pad(pub.Y.Bytes())}
}

func newNRASFake(t *testing.T) *nrasFake {
	t.Helper()
	f := &nrasFake{key: must(ecdsa.GenerateKey(elliptic.P384(), rand.Reader))}
	f.jwks.Store(string(must(json.Marshal(map[string]any{"keys": []any{jwk("k1", &f.key.PublicKey)}}))))
	f.jwksCode.Store(200)
	f.nrasCode.Store(200)
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/jwks" {
			f.jwksHits.Add(1)
			w.WriteHeader(int(f.jwksCode.Load()))
			_, _ = io.WriteString(w, f.jwks.Load().(string))
			return
		}
		w.WriteHeader(int(f.nrasCode.Load()))
		_, _ = io.WriteString(w, f.answer.Load().(string))
	}))
	t.Cleanup(f.srv.Close)
	f.verifier = NewNRASVerifier(NRASOptions{URL: f.srv.URL + "/nras", JWKSURL: f.srv.URL + "/jwks", HTTPClient: f.srv.Client()})
	return f
}

func (f *nrasFake) token(t *testing.T, header map[string]any, claims jwt.MapClaims) string {
	t.Helper()
	tok := jwt.NewWithClaims(jwt.SigningMethodES384, claims)
	tok.Header["kid"] = "k1"
	for k, v := range header {
		if v == nil {
			delete(tok.Header, k)
		} else {
			tok.Header[k] = v
		}
	}
	return must(tok.SignedString(f.key))
}

func (f *nrasFake) claims(nonce string) jwt.MapClaims {
	return jwt.MapClaims{"iss": NRASIssuer, "exp": time.Now().Add(time.Hour).Unix(), "eat_nonce": nonce, "x-nvidia-overall-att-result": true}
}

func (f *nrasFake) run(t *testing.T, answer string) (GPUVerdict, error) {
	t.Helper()
	f.answer.Store(answer)
	return f.verifier.GPUEvidence(context.Background(), `{"nonce":"`+v2Nonce+`"}`, v2Nonce)
}

func nrasAnswer(overall string, detached map[string]any) string {
	return string(must(json.Marshal([]any{[]any{"JWT", overall}, detached})))
}

func TestNRASAcceptsAndRefuses(t *testing.T) {
	f := newNRASFake(t)
	good := f.token(t, nil, f.claims(v2Nonce))
	detached := f.token(t, nil, jwt.MapClaims{"iss": NRASIssuer, "exp": time.Now().Add(time.Hour).Unix()})
	if v, err := f.run(t, nrasAnswer(good, map[string]any{"GPU-0": detached})); err != nil || !v.Pass {
		t.Fatalf("%+v %v", v, err)
	}
	noNonce := f.claims(v2Nonce)
	delete(noNonce, "eat_nonce")
	numNonce := f.claims(v2Nonce)
	numNonce["eat_nonce"] = 5
	noExp := f.claims(v2Nonce)
	delete(noExp, "exp")
	falseResult := f.claims(v2Nonce)
	falseResult["x-nvidia-overall-att-result"] = false
	otherIssuer := f.claims(v2Nonce)
	otherIssuer["iss"] = "https://example.test"
	other := must(ecdsa.GenerateKey(elliptic.P384(), rand.Reader))
	forged := jwt.NewWithClaims(jwt.SigningMethodES384, f.claims(v2Nonce))
	forged.Header["kid"] = "k1"
	for name, answer := range map[string]string{
		"not a list":             `{"JWT":"x"}`,
		"three elements":         `[["JWT","` + good + `"],{"GPU-0":"` + detached + `"},1]`,
		"wrong tag":              `[["JWS","` + good + `"],{"GPU-0":"` + detached + `"}]`,
		"no detached":            nrasAnswer(good, map[string]any{}),
		"detached null":          `[["JWT","` + good + `"],null]`,
		"detached not a string":  nrasAnswer(good, map[string]any{"GPU-0": 5}),
		"detached empty string":  nrasAnswer(good, map[string]any{"GPU-0": ""}),
		"eat_nonce missing":      nrasAnswer(f.token(t, nil, noNonce), map[string]any{"GPU-0": detached}),
		"eat_nonce not a string": nrasAnswer(f.token(t, nil, numNonce), map[string]any{"GPU-0": detached}),
		"eat_nonce not ours":     nrasAnswer(f.token(t, nil, f.claims(strings.Repeat("cd", 32))), map[string]any{"GPU-0": detached}),
		"exp missing":            nrasAnswer(f.token(t, nil, noExp), map[string]any{"GPU-0": detached}),
		"overall false":          nrasAnswer(f.token(t, nil, falseResult), map[string]any{"GPU-0": detached}),
		"other issuer":           nrasAnswer(f.token(t, nil, otherIssuer), map[string]any{"GPU-0": detached}),
		"no kid":                 nrasAnswer(f.token(t, map[string]any{"kid": nil}, f.claims(v2Nonce)), map[string]any{"GPU-0": detached}),
		"unknown kid":            nrasAnswer(f.token(t, map[string]any{"kid": "k9"}, f.claims(v2Nonce)), map[string]any{"GPU-0": detached}),
		"detached bad kid":       nrasAnswer(good, map[string]any{"GPU-0": f.token(t, map[string]any{"kid": "k9"}, f.claims(""))}),
		"signed by another key":  nrasAnswer(must(forged.SignedString(other)), map[string]any{"GPU-0": detached}),
	} {
		v, err := f.run(t, answer)
		if err != nil || v.Pass {
			t.Errorf("%s: %+v %v", name, v, err)
		}
	}
	// One fetch served every token: unknown kids do not refetch inside the TTL.
	if n := f.jwksHits.Load(); n != 1 {
		t.Fatalf("%d JWKS fetches", n)
	}
}

func TestNRASDuplicateKidIsRefused(t *testing.T) {
	f := newNRASFake(t)
	f.jwks.Store(string(must(json.Marshal(map[string]any{"keys": []any{jwk("k1", &f.key.PublicKey), jwk("k1", &f.key.PublicKey)}}))))
	v, err := f.run(t, nrasAnswer(f.token(t, nil, f.claims(v2Nonce)), map[string]any{"GPU-0": f.token(t, nil, f.claims(""))}))
	if err != nil || v.Pass || !strings.Contains(v.Detail, "more than once") {
		t.Fatalf("%+v %v", v, err)
	}
}

func TestNRASKeySetFailuresAreUnavailable(t *testing.T) {
	for name, set := range map[string]func(*nrasFake){
		"unparsable": func(f *nrasFake) { f.jwks.Store("not json") },
		"no P-384":   func(f *nrasFake) { f.jwks.Store(`{"keys":[{"kty":"RSA","kid":"r"}]}`) },
		"HTTP 500":   func(f *nrasFake) { f.jwksCode.Store(500) },
		"HTTP 404":   func(f *nrasFake) { f.jwksCode.Store(404) },
	} {
		f := newNRASFake(t)
		set(f)
		_, err := f.run(t, nrasAnswer(f.token(t, nil, f.claims(v2Nonce)), map[string]any{"GPU-0": f.token(t, nil, f.claims(""))}))
		if CodeOf(err) != CodeVerifierUnavailable {
			t.Errorf("%s: %v", name, err)
		}
	}
	f := newNRASFake(t)
	f.nrasCode.Store(503)
	if _, err := f.run(t, "x"); CodeOf(err) != CodeVerifierUnavailable {
		t.Fatalf("NRAS 503: %v", err)
	}
	f.nrasCode.Store(400)
	if v, err := f.run(t, "x"); err != nil || v.Pass {
		t.Fatalf("NRAS 400: %+v %v", v, err)
	}
}
