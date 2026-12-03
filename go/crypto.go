package teeattest

// Signature recovery and the secp256k1 envelope used by dstack inference
// enclaves (SPEC §8.1):
//
//	ECDH(secp256k1) -> HKDF-SHA256(info "ecdsa_encryption") -> AES-256-GCM
//	wire, lowercase hex: ephemeral public key (65) | nonce (12) | ciphertext+tag

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"strconv"
	"unicode/utf8"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	secpecdsa "github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"golang.org/x/crypto/sha3"
)

// E2EEMinHex is the length in hex of the shortest sealed message (65 + 12 + 16 bytes).
const E2EEMinHex = 186

func keccak256(parts ...[]byte) []byte {
	h := sha3.NewLegacyKeccak256()
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

// EthAddress is the Ethereum address ("0x" + 40 hex) of an uncompressed secp256k1 key (65 bytes, 04‖x‖y).
func EthAddress(publicKey []byte) (string, error) {
	if len(publicKey) != 65 || publicKey[0] != 4 {
		return "", errors.New("not an uncompressed secp256k1 key")
	}
	return "0x" + toHex(keccak256(publicKey[1:])[12:]), nil
}

// NormalisePublicKey turns a provider's key field (128 hex x‖y, or 130 hex 04‖x‖y, optional 0x)
// into 04‖x‖y lowercase hex, or "" when it is neither.
func NormalisePublicKey(value string) string {
	clean := strip0x(value)
	if !isLowerHex(clean) {
		return ""
	}
	switch {
	case len(clean) == 128:
		return "04" + clean
	case len(clean) == 130 && clean[:2] == "04":
		return clean
	}
	return ""
}

func eip191Digest(text string) []byte {
	msg := []byte(text)
	return keccak256([]byte("\x19Ethereum Signed Message:\n"+strconv.Itoa(len(msg))), msg)
}

// RecoverEIP191Signer recovers the signer address of an EIP-191 personal message.
// signature is r‖s‖v hex (65 bytes), v 27/28 or 0/1.
func RecoverEIP191Signer(text, signature string) (string, error) {
	raw, err := fromHex(signature)
	if err != nil {
		return "", err
	}
	if len(raw) != 65 {
		return "", errors.New("signature is not 65 bytes")
	}
	v := raw[64]
	if v >= 27 {
		v -= 27
	}
	if v > 1 {
		return "", errors.New("signature recovery id out of range")
	}
	compact := make([]byte, 65)
	compact[0] = 27 + v
	copy(compact[1:], raw[:64])
	pub, _, err := secpecdsa.RecoverCompact(compact, eip191Digest(text))
	if err != nil {
		return "", fmt.Errorf("signature does not recover: %w", err)
	}
	return EthAddress(pub.SerializeUncompressed())
}

// SignEIP191 signs as an enclave would (tests and fixtures). Returns r‖s‖v hex with v 27/28.
func SignEIP191(text string, secretKey []byte) string {
	priv := secp256k1.PrivKeyFromBytes(secretKey)
	compact := secpecdsa.SignCompact(priv, eip191Digest(text), false)
	out := make([]byte, 65)
	copy(out, compact[1:])
	out[64] = compact[0]
	return toHex(out)
}

// Session is a fresh key pair for one request: replies are sealed to its public half.
type Session struct {
	SecretKey    []byte
	PublicKeyHex string // 04‖x‖y
}

// NewSession makes a fresh E2EE key pair.
func NewSession() (*Session, error) {
	priv, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		return nil, err
	}
	return &Session{SecretKey: priv.Serialize(), PublicKeyHex: toHex(priv.PubKey().SerializeUncompressed())}, nil
}

func deriveKey(secret []byte, peer []byte) ([]byte, error) {
	pub, err := secp256k1.ParsePubKey(peer)
	if err != nil {
		return nil, err
	}
	priv := secp256k1.PrivKeyFromBytes(secret)
	shared := secp256k1.GenerateSharedSecret(priv, pub) // x coordinate
	return hkdf.Key(sha256.New, shared, nil, "ecdsa_encryption", 32)
}

func gcmFor(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// Seal encrypts plaintext to an enclave key (hex, 128 or 130 chars) with optional associated data.
// A fresh ephemeral key and nonce are used per message.
func Seal(plaintext, recipientPublicKeyHex string, aad []byte) (string, error) {
	recipient := NormalisePublicKey(recipientPublicKeyHex)
	if recipient == "" {
		return "", errors.New("not a secp256k1 public key")
	}
	peer, _ := fromHex(recipient)
	eph, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		return "", err
	}
	ephPublic := eph.PubKey().SerializeUncompressed()
	key, err := deriveKey(eph.Serialize(), peer)
	eph.Zero()
	if err != nil {
		return "", err
	}
	aead, err := gcmFor(key)
	clear(key)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	out := append([]byte{}, ephPublic...)
	out = append(out, nonce...)
	out = aead.Seal(out, nonce, []byte(plaintext), aad)
	return toHex(out), nil
}

// LooksEncrypted reports whether value has the shape of a sealed message.
func LooksEncrypted(value string) bool {
	return len(value) >= E2EEMinHex && len(value)%2 == 0 && isLowerHex(value) && value[:2] == "04"
}

// Open decrypts a message sealed to secretKey. It fails if the message was tampered with,
// the associated data differs, or the plaintext is not UTF-8.
func Open(payloadHex string, secretKey []byte, aad []byte) (string, error) {
	payload, err := fromHex(payloadHex)
	if err != nil {
		return "", err
	}
	if len(payload) < 65+12+16 || payload[0] != 4 {
		return "", errors.New("not a sealed message")
	}
	key, err := deriveKey(secretKey, payload[:65])
	if err != nil {
		return "", err
	}
	aead, err := gcmFor(key)
	clear(key)
	if err != nil {
		return "", err
	}
	plain, err := aead.Open(nil, payload[65:77], payload[77:], aad)
	if err != nil {
		return "", errors.New("message authentication failed")
	}
	if !utf8.Valid(plain) {
		return "", errors.New("plaintext is not UTF-8")
	}
	return string(plain), nil
}
