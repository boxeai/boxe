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
//
// It seals with one key and opens with that key or any other it holds, so
// the key can rotate without logging anyone out: a new key is first only
// opened with, then seals, and the old one is kept for opening until every
// value it sealed has expired.
type Sealer struct {
	aead cipher.AEAD
	// others open values only.
	others []cipher.AEAD
}

// NewSealer makes a Sealer that seals with key and also opens values
// sealed with any of others. Every key is 32 bytes.
func NewSealer(key []byte, others ...[]byte) (*Sealer, error) {
	a, err := gcm(key)
	if err != nil {
		return nil, err
	}
	s := &Sealer{aead: a}
	for i, k := range others {
		o, err := gcm(k)
		if err != nil {
			return nil, fmt.Errorf("opening key %d: %w", i+1, err)
		}
		s.others = append(s.others, o)
	}
	return s, nil
}

func gcm(key []byte) (cipher.AEAD, error) {
	if len(key) != KeySize {
		return nil, fmt.Errorf("session key must be %d bytes, got %d", KeySize, len(key))
	}
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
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

// Open reverses Seal; any value not sealed by one of the Sealer's keys for
// exactly this purpose and host is refused.
func (s *Sealer) Open(purpose, host, sealed string, v any) error {
	b, err := base64.RawURLEncoding.DecodeString(sealed)
	if err != nil || len(b) < 1+s.aead.NonceSize()+s.aead.Overhead() || b[0] != sealVersion {
		return errSealed
	}
	n := s.aead.NonceSize()
	var pt []byte
	for _, a := range append([]cipher.AEAD{s.aead}, s.others...) {
		if pt, err = a.Open(nil, b[1:1+n], b[1+n:], aad(purpose, host)); err == nil {
			break
		}
	}
	if err != nil {
		return errSealed
	}
	if err := json.Unmarshal(pt, v); err != nil {
		return errSealed
	}
	return nil
}
