package teeattest

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

type cryptoVectors struct {
	EthAddress []struct {
		PublicKey string `json:"public_key"`
		Address   string `json:"address"`
	} `json:"eth_address"`
	EIP191 []struct {
		Text, Signature, Signer string
	} `json:"eip191"`
	E2EE []struct {
		Codec           string `json:"codec"`
		RecipientSecret string `json:"recipient_secret"`
		ClientPublicKey string `json:"client_public_key"`
		Field           string `json:"field"`
		AADHex          string `json:"aad_hex"`
		Plaintext       string `json:"plaintext"`
		Ciphertext      string `json:"ciphertext"`
	} `json:"e2ee"`
	E2EEMustFail []struct {
		Why             string `json:"why"`
		RecipientSecret string `json:"recipient_secret"`
		AADHex          string `json:"aad_hex"`
		Ciphertext      string `json:"ciphertext"`
	} `json:"e2ee_must_fail"`
}

func loadVector(t *testing.T, name string, into any) {
	t.Helper()
	data, err := os.ReadFile("../spec/vectors/" + name)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, into); err != nil {
		t.Fatal(err)
	}
}

func TestVectorEthAddress(t *testing.T) {
	var v cryptoVectors
	loadVector(t, "crypto.json", &v)
	if len(v.EthAddress) == 0 {
		t.Fatal("no vectors")
	}
	for _, c := range v.EthAddress {
		got, err := EthAddress(must(fromHex(NormalisePublicKey(c.PublicKey))))
		if err != nil || got != c.Address {
			t.Errorf("address of %s…: got %s (%v), want %s", c.PublicKey[:16], got, err, c.Address)
		}
	}
}

func TestVectorEIP191(t *testing.T) {
	var v cryptoVectors
	loadVector(t, "crypto.json", &v)
	for _, c := range v.EIP191 {
		got, err := RecoverEIP191Signer(c.Text, c.Signature)
		if err != nil || got != c.Signer {
			t.Errorf("signer: got %s (%v), want %s", got, err, c.Signer)
		}
	}
}

func TestVectorE2EEOpen(t *testing.T) {
	var v cryptoVectors
	loadVector(t, "crypto.json", &v)
	for _, c := range v.E2EE {
		var aad []byte
		if c.AADHex != "" {
			aad = must(fromHex(c.AADHex))
		}
		if c.Codec == "nearai-v3" {
			// The AAD is the v3 request layout for this field and client key.
			if want := V3RequestAAD(must(fromHex(c.ClientPublicKey)), c.Field); toHex(want) != c.AADHex {
				t.Errorf("v3 aad layout differs: %s", toHex(want))
			}
		}
		got, err := Open(c.Ciphertext, must(fromHex(c.RecipientSecret)), aad)
		if err != nil || got != c.Plaintext {
			t.Errorf("%s: got %q (%v), want %q", c.Codec, got, err, c.Plaintext)
		}
	}
}

func TestVectorE2EEMustFail(t *testing.T) {
	var v cryptoVectors
	loadVector(t, "crypto.json", &v)
	if len(v.E2EEMustFail) == 0 {
		t.Fatal("no vectors")
	}
	for _, c := range v.E2EEMustFail {
		if _, err := Open(c.Ciphertext, must(fromHex(c.RecipientSecret)), must(fromHex(c.AADHex))); err == nil {
			t.Errorf("%s: opened", c.Why)
		}
	}
}

// testKey is a raw secp256k1 key pair for tests that play the enclave.
type testKey struct {
	SecretKey    []byte
	PublicKeyHex string
}

func newTestKey(t testing.TB) testKey {
	t.Helper()
	priv, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	return testKey{SecretKey: priv.Serialize(), PublicKeyHex: toHex(priv.PubKey().SerializeUncompressed())}
}

func TestE2EERoundTripAndTamper(t *testing.T) {
	s := newTestKey(t)
	sealed := must(Seal("secret prompt", s.PublicKeyHex, nil))
	if !LooksEncrypted(sealed) {
		t.Fatal("does not look sealed")
	}
	if got := must(Open(sealed, s.SecretKey, nil)); got != "secret prompt" {
		t.Fatalf("got %q", got)
	}
	flipped := sealed[:len(sealed)-2] + map[bool]string{true: "01", false: "00"}[strings.HasSuffix(sealed, "00")]
	if _, err := Open(flipped, s.SecretKey, nil); err == nil {
		t.Fatal("tampered message opened")
	}
	aad := []byte("label")
	sealed = must(Seal("x", s.PublicKeyHex[2:], aad))
	if _, err := Open(sealed, s.SecretKey, []byte("other")); err == nil {
		t.Fatal("opened under the wrong AAD")
	}
	if got := must(Open(sealed, s.SecretKey, aad)); got != "x" {
		t.Fatal(got)
	}
}

func TestSignRecover(t *testing.T) {
	s := newTestKey(t)
	sig := SignEIP191("hello", s.SecretKey)
	got := must(RecoverEIP191Signer("hello", sig))
	want := must(EthAddress(must(fromHex(s.PublicKeyHex))))
	if got != want {
		t.Fatalf("%s != %s", got, want)
	}
	// v as 0/1 is accepted too.
	raw := must(fromHex(sig))
	raw[64] -= 27
	if got2 := must(RecoverEIP191Signer("hello", toHex(raw))); got2 != want {
		t.Fatal("v=0/1 not accepted")
	}
}

func TestEIP191RecoveryIDsAndHighS(t *testing.T) {
	s := newTestKey(t)
	want := must(EthAddress(must(fromHex(s.PublicKeyHex))))
	sig := must(fromHex(SignEIP191("hello", s.SecretKey)))
	for _, bad := range []byte{2, 3, 26, 29, 30, 35, 36, 255} {
		raw := append([]byte{}, sig...)
		raw[64] = bad
		if _, err := RecoverEIP191Signer("hello", toHex(raw)); err == nil {
			t.Errorf("v=%d accepted", bad)
		}
	}
	// High s: s' = N - s with the parity flipped is the same signature, and is accepted.
	var sc secp256k1.ModNScalar
	sc.SetByteSlice(sig[32:64])
	sc.Negate()
	if !sc.IsOverHalfOrder() {
		t.Fatal("test signature was not low-s")
	}
	high := append([]byte{}, sig...)
	sc.PutBytesUnchecked(high[32:64])
	high[64] = 27 + ((sig[64] - 27) ^ 1)
	if got, err := RecoverEIP191Signer("hello", toHex(high)); err != nil || got != want {
		t.Fatalf("high-s: %s %v", got, err)
	}
	// Without the parity flip it recovers someone else (or nothing), never the signer.
	high[64] = sig[64]
	if got, _ := RecoverEIP191Signer("hello", toHex(high)); got == want {
		t.Fatal("high-s without parity flip recovered the signer")
	}
}

func TestSessionDoesNotPrintItsSecret(t *testing.T) {
	s := must(NewSession())
	secretHex := toHex(s.secret)
	for _, out := range []string{fmt.Sprintf("%v", s), fmt.Sprintf("%+v", *s), fmt.Sprintf("%#v", s), fmt.Sprintf("%x", *s), fmt.Sprint(s)} {
		if strings.Contains(out, secretHex) || strings.Contains(out, "secret") || !strings.Contains(out, s.PublicKeyHex) {
			t.Fatalf("session printed as %q", out)
		}
	}
	p := Near(ProviderOptions{APIKey: "sk-very-secret"})
	if out := fmt.Sprintf("%v %+v %#v", p, p, p); strings.Contains(out, "sk-very-secret") {
		t.Fatalf("provider printed its key: %s", out)
	}
}
