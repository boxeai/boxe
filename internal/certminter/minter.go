// Package certminter mints the Egress Gateway's MITM leaf certificates: one
// per server name, from the MITM CA, served to Envoy over delta SDS as the
// on-demand certificate of the inspected chain (architecture section 7).
//
// Envoy asks only for server names its server-name table routed to the
// inspected chain, so the minter decides nothing about policy; it refuses
// only names that are not syntactically DNS names (never IP literals or
// wildcards), and it answers only Envoy in its own pod (mTLS, the peer must
// be boxe-egress).
package certminter

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/samueltorres/boxe/internal/localca"
)

// LeafLifetime is the lifetime of a minted leaf (architecture section 5).
const LeafLifetime = 15 * time.Minute

// backdate absorbs clock skew between the gateway and the Guest.
const backdate = time.Minute

// Leaf is a minted certificate and its key, PEM.
type Leaf struct {
	Name      string
	ChainPEM  []byte
	KeyPEM    []byte
	Serial    string
	NotBefore time.Time
	NotAfter  time.Time
}

// PoolSource returns the current MITM CA pool, or nil if none is loaded.
type PoolSource interface {
	Current() *localca.Pool
}

// Minter mints and caches leaves. A cached leaf is reused while more than
// two thirds of its lifetime remain, so Envoy's re-requests after a
// resource TTL get a fresh one.
type Minter struct {
	Pool PoolSource
	Now  func() time.Time
	// Allow, if set, must accept a name before it is certified (the Ingress
	// Gateway certifies only names of its own hostname scheme).
	Allow func(name string) bool

	mu    sync.Mutex
	cache map[string]*Leaf
}

func (m *Minter) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

// ErrNameRefused is returned for a name the minter will not certify.
var ErrNameRefused = errors.New("server name refused")

// Mint returns a leaf for name.
func (m *Minter) Mint(name string) (*Leaf, error) {
	if !isDNSName(name) {
		return nil, fmt.Errorf("%w: %q is not a DNS name", ErrNameRefused, name)
	}
	if m.Allow != nil && !m.Allow(name) {
		return nil, fmt.Errorf("%w: %q is not allowed", ErrNameRefused, name)
	}
	now := m.now()
	m.mu.Lock()
	defer m.mu.Unlock()
	if l, ok := m.cache[name]; ok && l.NotAfter.Sub(now) > 2*LeafLifetime/3 {
		return l, nil
	}
	pool := m.Pool.Current()
	if pool == nil {
		return nil, errors.New("no MITM CA loaded")
	}
	ca, err := pool.Active()
	if err != nil {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, err
	}
	notBefore := now.Add(-backdate)
	notAfter := notBefore.Add(LeafLifetime)
	if root := ca.RootCertificate.NotAfter; notAfter.After(root) {
		notAfter = root
	}
	if !notAfter.After(now) {
		return nil, errors.New("MITM CA root has expired")
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		DNSNames:              []string{name},
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	chain, err := pool.CreateCertificate(tmpl, key.Public())
	if err != nil {
		return nil, err
	}
	var chainPEM []byte
	for _, der := range chain {
		chainPEM = append(chainPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	l := &Leaf{
		Name: name, ChainPEM: chainPEM, KeyPEM: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
		Serial: serial.Text(16), NotBefore: notBefore, NotAfter: notAfter,
	}
	if m.cache == nil {
		m.cache = map[string]*Leaf{}
	}
	// Drop expired entries so the cache holds only live names.
	for n, c := range m.cache {
		if !c.NotAfter.After(now) {
			delete(m.cache, n)
		}
	}
	m.cache[name] = l
	return l, nil
}

// isDNSName accepts a lowercase-or-not DNS name of letters, digits, hyphens
// and underscores, labels of 1 to 63 bytes, at most 253 bytes, the last
// label not all digits. IP literals, wildcards and trailing dots fail.
func isDNSName(name string) bool {
	if name == "" || len(name) > 253 {
		return false
	}
	labels := strings.Split(name, ".")
	for _, l := range labels {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return false
			}
		}
	}
	last := labels[len(labels)-1]
	return strings.Trim(last, "0123456789") != ""
}

// FilePool reloads a pool serialised by localca.Marshal from a file (the
// MITM CA Secret mounted as a volume), keeping the last good one.
type FilePool struct {
	Path string

	mu   sync.Mutex
	pool *localca.Pool
	raw  []byte
}

// Reload reads the file; on any error the previous pool stays.
func (f *FilePool) Reload() error {
	b, err := os.ReadFile(f.Path)
	if err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.pool != nil && string(b) == string(f.raw) {
		return nil
	}
	p, err := localca.Unmarshal(b)
	if err != nil {
		return err
	}
	f.pool, f.raw = p, b
	return nil
}

// Current implements PoolSource.
func (f *FilePool) Current() *localca.Pool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.pool
}
