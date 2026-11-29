// Copyright 2026 The Agent Substrate Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Derived from github.com/agent-substrate/substrate
// internal/localjwtauthority/localjwtauthority.go and thumbprint.go.
// Modified for boxe: RS256 only (the phase 3 simulator verifies only RS256,
// docs/findings/P3.G-simulator.md); no file-polling RefreshingPool (the pool
// lives in a Secret that boxe-identity watches, see secret.go); no
// first-key fallback when no key is active; each key records when it stopped
// signing, and Retire refuses a key whose tokens may still be unexpired.

// Package sandboxtoken is the Sandbox Token: its claims, its RS256 signing
// key pool with rotation, its verification, and the OIDC discovery document
// and JWKS that publish the keys, to docs/contracts/sandbox-token.md.
package sandboxtoken

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"
)

const (
	// Algorithm is the only JWS algorithm boxe signs or accepts.
	Algorithm = "RS256"
	// KeyBits is the size of a generated signing key.
	KeyBits = 4096
	// MinKeyBits is the smallest RSA key a pool may hold.
	MinKeyBits = 2048
)

// Key is one signing key of a pool.
type Key struct {
	// ID is the JWS kid: by default the unpadded base64url SHA-256 of the
	// public key's PKIX DER encoding (Thumbprint).
	ID string
	// SigningKey is the private key. It never leaves boxe-identity and the
	// pool Secret.
	SigningKey *rsa.PrivateKey
	// CreatedAt is when the key was generated.
	CreatedAt time.Time
	// SignedUntil is when the key last stopped being the active key; zero if
	// it is active or has never been. Tokens it signed expire by
	// SignedUntil + MaxLifetime.
	SignedUntil time.Time
}

// Pool is a set of signing keys, one of which signs. All are published in
// the JWKS, so tokens signed by a key that no longer signs keep verifying
// until the key is retired.
//
// Rotation:
//
//  1. Add a new key. It is published but does not sign.
//  2. Wait until relying parties have refetched the JWKS.
//  3. Activate it. The previous key stops signing and records SignedUntil.
//  4. Retire the previous key once every token it signed has expired:
//     Retire refuses before SignedUntil + MaxLifetime + NotBeforeSkew.
type Pool struct {
	Keys []*Key
	// Active is the ID of the key that signs.
	Active string
}

// ActiveKey returns the key that signs.
func (p *Pool) ActiveKey() (*Key, error) {
	if p == nil || len(p.Keys) == 0 {
		return nil, errors.New("pool has no keys")
	}
	if k := p.key(p.Active); k != nil {
		return k, nil
	}
	return nil, fmt.Errorf("active key %q not in the pool", p.Active)
}

func (p *Pool) key(id string) *Key {
	if i := p.index(id); i >= 0 {
		return p.Keys[i]
	}
	return nil
}

func (p *Pool) index(id string) int {
	return slices.IndexFunc(p.Keys, func(k *Key) bool { return k.ID == id })
}

// Add adds k without activating it.
func (p *Pool) Add(k *Key) error {
	if err := checkKey(k); err != nil {
		return err
	}
	if p.index(k.ID) >= 0 {
		return fmt.Errorf("key %q already in the pool", k.ID)
	}
	p.Keys = append(p.Keys, k)
	return nil
}

// Activate makes key id the one that signs, recording now as the previous
// active key's SignedUntil.
func (p *Pool) Activate(id string, now time.Time) error {
	k := p.key(id)
	if k == nil {
		return fmt.Errorf("key %q not in the pool", id)
	}
	if id == p.Active {
		return nil
	}
	if prev := p.key(p.Active); prev != nil {
		prev.SignedUntil = now.UTC()
	}
	k.SignedUntil = time.Time{}
	p.Active = id
	return nil
}

// RetireAfter is the earliest time key id may be retired: zero for a key that
// has never signed, the end of every token it signed otherwise.
func (k *Key) RetireAfter() time.Time {
	if k.SignedUntil.IsZero() {
		return time.Time{}
	}
	return k.SignedUntil.Add(MaxLifetime + NotBeforeSkew)
}

// Retire removes key id, which must not be active. Unless force is set it
// refuses while tokens the key signed may be unexpired (see RetireAfter).
// A key that was active before SignedUntil was recorded (zero SignedUntil
// but not new) cannot be told apart from one that never signed, so callers
// should only ever change the active key with Activate.
func (p *Pool) Retire(id string, now time.Time, force bool) error {
	i := p.index(id)
	if i < 0 {
		return fmt.Errorf("key %q not in the pool", id)
	}
	if id == p.Active {
		return fmt.Errorf("key %q is the active key; activate another first", id)
	}
	if after := p.Keys[i].RetireAfter(); !force && now.Before(after) {
		return fmt.Errorf("key %q may have signed tokens valid until %s; retire after that, or force", id, after.UTC().Format(time.RFC3339))
	}
	p.Keys = slices.Delete(p.Keys, i, i+1)
	return nil
}

func checkKey(k *Key) error {
	if k == nil || k.SigningKey == nil {
		return errors.New("key has no signing key")
	}
	if k.ID == "" {
		return errors.New("key has no ID")
	}
	if bits := k.SigningKey.N.BitLen(); bits < MinKeyBits {
		return fmt.Errorf("key %q is %d-bit RSA, want at least %d", k.ID, bits, MinKeyBits)
	}
	return nil
}

// GenerateKey generates an RSA signing key of bits bits (KeyBits in
// production) whose ID is its Thumbprint.
func GenerateKey(bits int, now time.Time) (*Key, error) {
	if bits < MinKeyBits {
		return nil, fmt.Errorf("RSA key size %d is below %d", bits, MinKeyBits)
	}
	priv, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		return nil, fmt.Errorf("while generating key: %w", err)
	}
	id, err := Thumbprint(&priv.PublicKey)
	if err != nil {
		return nil, err
	}
	return &Key{ID: id, SigningKey: priv, CreatedAt: now.UTC().Truncate(time.Second)}, nil
}

// NewPool returns a pool holding key k, active.
func NewPool(k *Key) (*Pool, error) {
	p := &Pool{}
	if err := p.Add(k); err != nil {
		return nil, err
	}
	p.Active = k.ID
	return p, nil
}

// Thumbprint is the unpadded base64url SHA-256 of a public key's PKIX
// (SubjectPublicKeyInfo) DER encoding.
func Thumbprint(pub crypto.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", fmt.Errorf("while encoding the public key: %w", err)
	}
	sum := sha256.Sum256(der)
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

type serializedPool struct {
	Keys   []*serializedKey
	Active string
}

type serializedKey struct {
	ID              string
	Algorithm       string
	SigningKeyPKCS8 []byte
	CreatedAt       time.Time
	SignedUntil     time.Time `json:",omitzero"`
}

// Marshal serialises the pool, private keys included.
func Marshal(p *Pool) ([]byte, error) {
	if err := p.validate(); err != nil {
		return nil, err
	}
	wire := &serializedPool{Active: p.Active}
	for _, k := range p.Keys {
		der, err := x509.MarshalPKCS8PrivateKey(k.SigningKey)
		if err != nil {
			return nil, fmt.Errorf("key %q: while serialising to PKCS#8: %w", k.ID, err)
		}
		wire.Keys = append(wire.Keys, &serializedKey{
			ID: k.ID, Algorithm: Algorithm, SigningKeyPKCS8: der, CreatedAt: k.CreatedAt, SignedUntil: k.SignedUntil,
		})
	}
	return json.Marshal(wire)
}

// Unmarshal parses a pool written by Marshal and checks that it is usable:
// every key is RSA of at least MinKeyBits for RS256, IDs are unique, and the
// active key exists.
func Unmarshal(b []byte) (*Pool, error) {
	wire := &serializedPool{}
	if err := json.Unmarshal(b, wire); err != nil {
		return nil, fmt.Errorf("while unmarshaling JSON: %w", err)
	}
	p := &Pool{Active: wire.Active}
	for _, w := range wire.Keys {
		if w.Algorithm != Algorithm {
			return nil, fmt.Errorf("key %q: algorithm %q, want %s", w.ID, w.Algorithm, Algorithm)
		}
		parsed, err := x509.ParsePKCS8PrivateKey(w.SigningKeyPKCS8)
		if err != nil {
			return nil, fmt.Errorf("key %q: while parsing: %w", w.ID, err)
		}
		rk, ok := parsed.(*rsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("key %q: %T is not an RSA key", w.ID, parsed)
		}
		p.Keys = append(p.Keys, &Key{ID: w.ID, SigningKey: rk, CreatedAt: w.CreatedAt, SignedUntil: w.SignedUntil})
	}
	if err := p.validate(); err != nil {
		return nil, err
	}
	return p, nil
}

func (p *Pool) validate() error {
	seen := map[string]bool{}
	for _, k := range p.Keys {
		if err := checkKey(k); err != nil {
			return err
		}
		if seen[k.ID] {
			return fmt.Errorf("duplicate key ID %q", k.ID)
		}
		seen[k.ID] = true
	}
	_, err := p.ActiveKey()
	return err
}
