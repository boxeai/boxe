// Package certminter mints the Egress Gateway's MITM leaf certificates: one
// per server name, from the MITM CA, served to Envoy over delta SDS as the
// on-demand certificate of the inspected chain (architecture section 7). The
// Ingress Gateway's serving leaves use it too (P4.4), with a name filter,
// the bounds of D60 and a name-constrained CA.
//
// Envoy asks only for server names its server-name table routed to the
// inspected chain, so the minter decides nothing about policy; it refuses
// only names that are not syntactically DNS names (never IP literals or
// wildcards), and it answers only Envoy in its own pod (mTLS, the peer must
// be boxe-egress).
package certminter

import (
	"container/list"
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
	"sync/atomic"
	"time"

	"github.com/samueltorres/boxe/internal/localca"
)

// LeafLifetime is the lifetime of a minted leaf (architecture section 5).
const LeafLifetime = 15 * time.Minute

// DefaultKeyLifetime is how long one serving key is reused across leaves.
const DefaultKeyLifetime = time.Hour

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

// Refusal reasons, the label of the refusals metric.
const (
	RefusedNotDNSName      = "not_dns_name"
	RefusedNotAllowed      = "not_allowed"
	RefusedRateLimited     = "rate_limited"
	RefusedCapReached      = "cap_reached"
	RefusedNoCA            = "no_ca"
	RefusedCAUnconstrained = "ca_unconstrained"
	RefusedError           = "error"
)

// RefusalReasons lists every refusal reason.
var RefusalReasons = []string{RefusedNotDNSName, RefusedNotAllowed, RefusedRateLimited, RefusedCapReached,
	RefusedNoCA, RefusedCAUnconstrained, RefusedError}

var (
	// ErrNameRefused is returned for a name the minter will not certify.
	ErrNameRefused = errors.New("server name refused")
	// ErrRateLimited is returned for a new name past the new-name rate.
	ErrRateLimited = errors.New("new server names are rate limited")
	// ErrCapReached is returned for a new name while MaxLeaves names hold
	// a live leaf.
	ErrCapReached = errors.New("live leaf cap reached")
	// ErrCAUnconstrained is returned while the active CA is not
	// name-constrained to RequireNameConstraint.
	ErrCAUnconstrained = errors.New("the active CA is not name-constrained to the required domain")
)

// Minter mints and caches leaves. A cached leaf is reused while more than
// two thirds of its lifetime remain, so Envoy's re-requests after a
// resource TTL get a fresh one.
//
// Bounds (D60): no lock is held across key generation or signing, so mints
// for different names run in parallel and concurrent requests for one name
// share one mint. All leaves signed within KeyLifetime share one P-256 key,
// so a mint is one signature. The cache is a map plus a list in mint order:
// lookups are O(1), and expired leaves are dropped from the old end.
// Names that hold no live leaf are new names: they are subject to the
// token bucket NewNameRate/NewNameBurst and refused while MaxLeaves names
// hold one. A renewal (the name still holds a live leaf) is neither rate
// limited nor capped: it replaces a leaf, it adds none.
//
// DECISION(P4.4b): past the cap, new names are refused rather than older
// leaves evicted:
// Envoy keeps every leaf it was served until its resource TTL whatever the
// minter forgets, so evicting would bound the minter's memory but not
// Envoy's, and would let a flood push out the leaves of hostnames in use.
type Minter struct {
	Pool PoolSource
	Now  func() time.Time
	// Allow, if set, must accept a name before it is certified (the Ingress
	// Gateway certifies only names of its own hostname scheme).
	Allow func(name string) bool
	// MaxLeaves caps the names holding a live leaf (0: no cap).
	MaxLeaves int
	// NewNameRate is the sustained rate of new names per second (0: no
	// limit); NewNameBurst the bucket size (0: max(1, NewNameRate)).
	NewNameRate  float64
	NewNameBurst int
	// KeyLifetime is how long one serving key is reused (0:
	// DefaultKeyLifetime).
	KeyLifetime time.Duration
	// RequireNameConstraint, if set, refuses every mint while the active CA
	// is not name-constrained to this DNS domain (localca.CA.NameConstrainedTo).
	RequireNameConstraint string
	// Metrics, if set, counts mints, hits and refusals and the live leaves.
	Metrics *Metrics

	mu       sync.Mutex
	entries  map[string]*list.Element // of *Leaf, in order
	order    *list.List               // mint order, oldest first
	inflight map[string]*call
	newInFl  int // in-flight mints of new names, counted against MaxLeaves
	tokens   float64
	filled   time.Time

	key atomic.Pointer[servingKey]

	// beforeSign, in tests, runs before a leaf is signed.
	beforeSign func(name string)
}

type call struct {
	done chan struct{}
	leaf *Leaf
	err  error
}

type servingKey struct {
	key     *ecdsa.PrivateKey
	pem     []byte
	expires time.Time
}

func (m *Minter) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

func (m *Minter) refuse(reason string, err error) (*Leaf, error) {
	m.Metrics.refused(reason)
	return nil, err
}

// Mint returns a leaf for name.
func (m *Minter) Mint(name string) (*Leaf, error) {
	if !isDNSName(name) {
		return m.refuse(RefusedNotDNSName, fmt.Errorf("%w: %q is not a DNS name", ErrNameRefused, name))
	}
	if m.Allow != nil && !m.Allow(name) {
		return m.refuse(RefusedNotAllowed, fmt.Errorf("%w: %q is not allowed", ErrNameRefused, name))
	}
	now := m.now()
	m.mu.Lock()
	if m.entries == nil {
		m.entries, m.order, m.inflight = map[string]*list.Element{}, list.New(), map[string]*call{}
	}
	m.prune(now)
	var renewal bool
	if e, ok := m.entries[name]; ok {
		l := e.Value.(*Leaf)
		if l.NotAfter.Sub(now) > 2*LeafLifetime/3 {
			m.mu.Unlock()
			m.Metrics.hit()
			return l, nil
		}
		renewal = l.NotAfter.After(now)
	}
	if c, ok := m.inflight[name]; ok {
		m.mu.Unlock()
		<-c.done
		if c.err == nil {
			m.Metrics.hit()
		}
		return c.leaf, c.err
	}
	if !renewal {
		if m.MaxLeaves > 0 && len(m.entries)+m.newInFl >= m.MaxLeaves {
			m.mu.Unlock()
			return m.refuse(RefusedCapReached, fmt.Errorf("%w (%d): %q", ErrCapReached, m.MaxLeaves, name))
		}
		if !m.take(now) {
			m.mu.Unlock()
			return m.refuse(RefusedRateLimited, fmt.Errorf("%w: %q", ErrRateLimited, name))
		}
		m.newInFl++
	}
	c := &call{done: make(chan struct{})}
	m.inflight[name] = c
	m.mu.Unlock()

	reason, leaf, err := m.mint(name, now)

	m.mu.Lock()
	delete(m.inflight, name)
	if !renewal {
		m.newInFl--
	}
	if err == nil {
		if e, ok := m.entries[name]; ok {
			m.order.Remove(e)
		}
		m.entries[name] = m.order.PushBack(leaf)
	}
	m.Metrics.leaves(len(m.entries))
	m.mu.Unlock()
	c.leaf, c.err = leaf, err
	close(c.done)
	if err != nil {
		return m.refuse(reason, err)
	}
	m.Metrics.minted()
	return leaf, nil
}

// prune drops expired leaves from the old end. Leaves all live
// LeafLifetime, so mint order is expiry order, except leaves cut short by a
// root about to expire, which go when they reach the old end or are looked
// up. Called with mu held.
func (m *Minter) prune(now time.Time) {
	n := len(m.entries)
	for e := m.order.Front(); e != nil; e = m.order.Front() {
		l := e.Value.(*Leaf)
		if l.NotAfter.After(now) {
			break
		}
		m.order.Remove(e)
		delete(m.entries, l.Name)
	}
	if len(m.entries) != n {
		m.Metrics.leaves(len(m.entries))
	}
}

// take takes one new-name token. Called with mu held.
func (m *Minter) take(now time.Time) bool {
	if m.NewNameRate <= 0 {
		return true
	}
	burst := float64(m.NewNameBurst)
	if burst <= 0 {
		burst = max(1, m.NewNameRate)
	}
	if m.filled.IsZero() {
		m.tokens = burst
	} else if d := now.Sub(m.filled); d > 0 {
		m.tokens = min(burst, m.tokens+d.Seconds()*m.NewNameRate)
	}
	m.filled = now
	if m.tokens < 1 {
		return false
	}
	m.tokens--
	return true
}

// servingKey returns the key leaves are signed for, generating a new one
// when the current one is older than KeyLifetime. Concurrent callers may
// each generate one; one wins, the others use it. No lock is held.
func (m *Minter) servingKey(now time.Time) (*servingKey, error) {
	cur := m.key.Load()
	if cur != nil && now.Before(cur.expires) {
		return cur, nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	life := m.KeyLifetime
	if life <= 0 {
		life = DefaultKeyLifetime
	}
	k := &servingKey{key: key, pem: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), expires: now.Add(life)}
	if m.key.CompareAndSwap(cur, k) {
		return k, nil
	}
	if won := m.key.Load(); won != nil {
		return won, nil
	}
	return k, nil
}

// mint signs a leaf for name, with no lock held.
func (m *Minter) mint(name string, now time.Time) (string, *Leaf, error) {
	pool := m.Pool.Current()
	if pool == nil {
		return RefusedNoCA, nil, errors.New("no CA loaded")
	}
	ca, err := pool.Active()
	if err != nil {
		return RefusedNoCA, nil, err
	}
	if d := m.RequireNameConstraint; d != "" && !ca.NameConstrainedTo(d) {
		return RefusedCAUnconstrained, nil, fmt.Errorf("%w: CA %q, domain %q", ErrCAUnconstrained, ca.ID, d)
	}
	key, err := m.servingKey(now)
	if err != nil {
		return RefusedError, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return RefusedError, nil, err
	}
	notBefore := now.Add(-backdate)
	notAfter := notBefore.Add(LeafLifetime)
	if root := ca.RootCertificate.NotAfter; notAfter.After(root) {
		notAfter = root
	}
	if !notAfter.After(now) {
		return RefusedNoCA, nil, errors.New("the CA root has expired")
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
	if m.beforeSign != nil {
		m.beforeSign(name)
	}
	chain, err := pool.CreateCertificate(tmpl, key.key.Public())
	if err != nil {
		return RefusedError, nil, err
	}
	var chainPEM []byte
	for _, der := range chain {
		chainPEM = append(chainPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	return "", &Leaf{
		Name: name, ChainPEM: chainPEM, KeyPEM: key.pem,
		Serial: serial.Text(16), NotBefore: notBefore, NotAfter: notAfter,
	}, nil
}

// Live is the number of names holding a live leaf.
func (m *Minter) Live() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.entries != nil {
		m.prune(m.now())
	}
	return len(m.entries)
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
