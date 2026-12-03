package teeattest

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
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

func TestE2EERoundTripAndTamper(t *testing.T) {
	s := must(NewSession())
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
	s := must(NewSession())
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
