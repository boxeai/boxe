package personauth

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
)

// KeySize is the session key's size: AES-256.
const KeySize = 32

// Sealer encrypts and authenticates the values the gateway hands to the
// browser (login state, the login ticket, the session cookie) with a key
// only boxe-ingress holds. Each value is bound by its additional data to
// its purpose and, where it has one, its hostname, so a value made for one
// purpose or one Sandbox's hostname never opens as another.
type Sealer struct {
	aead cipher.AEAD
}

// NewSealer makes a Sealer from a 32-byte key.
func NewSealer(key []byte) (*Sealer, error) {
	if len(key) != KeySize {
		return nil, fmt.Errorf("session key must be %d bytes, got %d", KeySize, len(key))
	}
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	a, err := cipher.NewGCM(b)
	if err != nil {
		return nil, err
	}
	return &Sealer{aead: a}, nil
}

const sealVersion = 1

var errSealed = errors.New("sealed value does not open")

func aad(purpose, host string) []byte {
	return []byte(fmt.Sprintf("boxe-ingress/v%d\x00%s\x00%s", sealVersion, purpose, host))
}

// Seal encodes v as JSON and seals it for purpose and host, as unpadded
// base64url (cookie- and URL-safe).
func (s *Sealer) Seal(purpose, host string, v any) (string, error) {
	pt, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	out := append([]byte{sealVersion}, nonce...)
	out = s.aead.Seal(out, nonce, pt, aad(purpose, host))
	return base64.RawURLEncoding.EncodeToString(out), nil
}

// Open reverses Seal; any value not sealed by this key for exactly this
// purpose and host is refused.
func (s *Sealer) Open(purpose, host, sealed string, v any) error {
	b, err := base64.RawURLEncoding.DecodeString(sealed)
	if err != nil || len(b) < 1+s.aead.NonceSize()+s.aead.Overhead() || b[0] != sealVersion {
		return errSealed
	}
	n := s.aead.NonceSize()
	pt, err := s.aead.Open(nil, b[1:1+n], b[1+n:], aad(purpose, host))
	if err != nil {
		return errSealed
	}
	if err := json.Unmarshal(pt, v); err != nil {
		return errSealed
	}
	return nil
}
