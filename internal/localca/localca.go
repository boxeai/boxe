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

// Derived from github.com/agent-substrate/substrate internal/localca/localca.go.
// Modified for boxe: the file-polling RefreshingPool is dropped (boxe keeps
// pool state in a Secret that the signer watches; see secret.go), the active
// CA is exposed so a signer can cap leaf lifetimes at the root's expiry, the
// pre-ActiveForSigning fallback is removed, and a trust-bundle PEM helper,
// name-constrained roots (GenerateConstrainedCA) and the rotation
// timestamps AddedAt and RetiredAt (internal/carotation) are added.

// Package localca implements a pool of local CAs whose state is serialised
// into a Kubernetes Secret.
//
// A pool holds one or more CAs. One is active for signing; the others are
// still trusted for verification. That makes the pool rotatable without
// restarts:
//
//  1. (Steady state) The pool has one CA, active for signing.
//  2. (Publish new root) Add a new CA, inactive. Its root is published in the
//     trust bundle next to the old one.
//  3. (Age in) Wait for trust in the new root to propagate.
//  4. (Switch) Make the new CA active.
//  5. (Age out) Wait for every certificate issued by the old CA to expire.
//  6. (Clean up) Remove the old CA from the pool.
package localca

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// Pool is a collection of CAs, one of which is active for signing.
type Pool struct {
	CAs []*CA

	// ActiveForSigning is the ID of the CA that signs.
	ActiveForSigning string
}

// Active returns the CA that is active for signing.
func (p *Pool) Active() (*CA, error) {
	if len(p.CAs) == 0 {
		return nil, errors.New("pool has no CAs")
	}
	for _, ca := range p.CAs {
		if ca.ID == p.ActiveForSigning {
			return ca, nil
		}
	}
	return nil, fmt.Errorf("active CA %q not in CA list", p.ActiveForSigning)
}

// CreateCertificate signs the template with the active CA and returns the
// chain, leaf first. There are no intermediates.
func (p *Pool) CreateCertificate(template *x509.Certificate, subjectPublicKey crypto.PublicKey) ([][]byte, error) {
	ca, err := p.Active()
	if err != nil {
		return nil, err
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.RootCertificate, subjectPublicKey, ca.SigningKey)
	if err != nil {
		return nil, fmt.Errorf("while creating certificate: %w", err)
	}
	return [][]byte{der}, nil
}

// TrustAnchors returns the root certificates of every CA in the pool.
func (p *Pool) TrustAnchors() []*x509.Certificate {
	var anchors []*x509.Certificate
	for _, ca := range p.CAs {
		anchors = append(anchors, ca.RootCertificate)
	}
	return anchors
}

// TrustBundlePEM returns every root of the pool as concatenated PEM, in pool
// order, as published in a ClusterTrustBundle.
func (p *Pool) TrustBundlePEM() string {
	var b bytes.Buffer
	for _, ca := range p.CAs {
		_ = pem.Encode(&b, &pem.Block{Type: "CERTIFICATE", Bytes: ca.RootCertificate.Raw})
	}
	return b.String()
}

// CA is a certificate authority signing from a single self-signed root.
type CA struct {
	ID string

	// SigningKey is the private key of RootCertificate.
	SigningKey crypto.Signer

	RootCertificate *x509.Certificate

	// AddedAt is when the CA joined the pool; zero for a pool written
	// before rotation recorded it. Rotation activates a new CA once its
	// root has been published for the age-in period.
	AddedAt time.Time
	// RetiredAt is when the CA stopped signing; zero while it signs or has
	// not signed yet. Rotation removes it once every certificate it signed
	// has expired (the age-out period).
	RetiredAt time.Time
}

type serializedPool struct {
	CAs              []*serializedCA
	ActiveForSigning string
}

type serializedCA struct {
	ID                 string
	SigningKeyPKCS8    []byte
	RootCertificateDER []byte
	AddedAt            time.Time `json:",omitzero"`
	RetiredAt          time.Time `json:",omitzero"`
}

// Marshal serialises the pool, private keys included.
func Marshal(pool *Pool) ([]byte, error) {
	wire := &serializedPool{ActiveForSigning: pool.ActiveForSigning}
	for _, ca := range pool.CAs {
		key, err := x509.MarshalPKCS8PrivateKey(ca.SigningKey)
		if err != nil {
			return nil, fmt.Errorf("while serializing signing key for CA %q to PKCS#8: %w", ca.ID, err)
		}
		wire.CAs = append(wire.CAs, &serializedCA{
			ID:                 ca.ID,
			SigningKeyPKCS8:    key,
			RootCertificateDER: ca.RootCertificate.Raw,
			AddedAt:            ca.AddedAt,
			RetiredAt:          ca.RetiredAt,
		})
	}
	b, err := json.Marshal(wire)
	if err != nil {
		return nil, fmt.Errorf("while marshaling to JSON: %w", err)
	}
	return b, nil
}

// Unmarshal parses a pool written by Marshal and checks that it is usable:
// every key matches its root, and the active CA exists.
func Unmarshal(wireBytes []byte) (*Pool, error) {
	wire := &serializedPool{}
	if err := json.Unmarshal(wireBytes, wire); err != nil {
		return nil, fmt.Errorf("while unmarshaling JSON: %w", err)
	}
	pool := &Pool{ActiveForSigning: wire.ActiveForSigning}
	for _, w := range wire.CAs {
		key, err := x509.ParsePKCS8PrivateKey(w.SigningKeyPKCS8)
		if err != nil {
			return nil, fmt.Errorf("CA %q: while parsing signing key: %w", w.ID, err)
		}
		signer, ok := key.(crypto.Signer)
		if !ok {
			return nil, fmt.Errorf("CA %q: key of type %T cannot sign", w.ID, key)
		}
		root, err := x509.ParseCertificate(w.RootCertificateDER)
		if err != nil {
			return nil, fmt.Errorf("CA %q: while parsing root certificate: %w", w.ID, err)
		}
		if !publicKeysEqual(signer.Public(), root.PublicKey) {
			return nil, fmt.Errorf("CA %q: signing key does not match root certificate", w.ID)
		}
		pool.CAs = append(pool.CAs, &CA{ID: w.ID, SigningKey: signer, RootCertificate: root, AddedAt: w.AddedAt, RetiredAt: w.RetiredAt})
	}
	if _, err := pool.Active(); err != nil {
		return nil, err
	}
	return pool, nil
}

func publicKeysEqual(a, b crypto.PublicKey) bool {
	ka, ok := a.(interface{ Equal(crypto.PublicKey) bool })
	return ok && ka.Equal(b)
}

// KeyType selects the algorithm of a generated CA key.
type KeyType int

const (
	KeyTypeECDSAP256 KeyType = iota
	KeyTypeED25519
)

// GenerateCA creates a self-signed CA with its own freshly generated key.
func GenerateCA(id string, keyType KeyType, validity time.Duration) (*CA, error) {
	return generateCA(id, keyType, validity, nil)
}

// GenerateConstrainedCA is GenerateCA with critical X.509 name constraints
// on the root: the only permitted DNS subtree is dnsDomain (the domain and
// every name under it), and every IPv4 and IPv6 address is excluded, so a
// leaf it signs for any other name, or for an IP address, fails
// verification in clients that enforce constraints on trust anchors (Go,
// OpenSSL, BoringSSL).
func GenerateConstrainedCA(id string, keyType KeyType, validity time.Duration, dnsDomain string) (*CA, error) {
	if dnsDomain == "" || strings.HasPrefix(dnsDomain, ".") || strings.HasSuffix(dnsDomain, ".") {
		return nil, fmt.Errorf("name constraint %q: want a DNS domain", dnsDomain)
	}
	return generateCA(id, keyType, validity, func(t *x509.Certificate) {
		t.PermittedDNSDomainsCritical = true
		t.PermittedDNSDomains = []string{dnsDomain}
		t.ExcludedIPRanges = allIPs()
	})
}

func allIPs() []*net.IPNet {
	return []*net.IPNet{{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}, {IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)}}
}

// NameConstrainedTo reports whether the CA's root carries exactly the name
// constraints GenerateConstrainedCA sets for dnsDomain: critical, the one
// permitted DNS subtree dnsDomain, and every IP address excluded.
func (ca *CA) NameConstrainedTo(dnsDomain string) bool {
	r := ca.RootCertificate
	if !r.PermittedDNSDomainsCritical || len(r.PermittedDNSDomains) != 1 || !strings.EqualFold(r.PermittedDNSDomains[0], dnsDomain) {
		return false
	}
	v4, v6 := false, false
	for _, n := range r.ExcludedIPRanges {
		ones, bits := n.Mask.Size()
		switch {
		case ones == 0 && bits == 32:
			v4 = true
		case ones == 0 && bits == 128:
			v6 = true
		}
	}
	return v4 && v6
}

func generateCA(id string, keyType KeyType, validity time.Duration, constrain func(*x509.Certificate)) (*CA, error) {
	var priv crypto.Signer
	switch keyType {
	case KeyTypeED25519:
		_, k, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("while generating root key: %w", err)
		}
		priv = k
	case KeyTypeECDSAP256:
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("while generating root key: %w", err)
		}
		priv = k
	default:
		return nil, errors.New("unsupported key type")
	}

	notBefore := time.Now().Add(-time.Minute).Truncate(time.Second)
	template := &x509.Certificate{
		// Go's x509 code treats a parent whose Subject equals the template's
		// as a self-signing operation, so give every root random content.
		Subject: pkix.Name{
			Organization: []string{"boxe"},
			CommonName:   id + " " + rand.Text(),
		},
		NotBefore:             notBefore,
		NotAfter:              notBefore.Add(validity),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
	}
	if constrain != nil {
		constrain(template)
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, priv.Public(), priv)
	if err != nil {
		return nil, fmt.Errorf("while generating root certificate: %w", err)
	}
	root, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("while parsing root certificate: %w", err)
	}
	return &CA{ID: id, SigningKey: priv, RootCertificate: root}, nil
}
