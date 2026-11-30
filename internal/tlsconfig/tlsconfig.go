// Package tlsconfig gives boxe components mTLS server and client
// configurations built on their component certificate.
//
// The certificate comes from a podCertificate projected volume (the kubelet's
// credential bundle: a PEM private key followed by the certificate chain) and
// the roots from a clusterTrustBundle projection. The kubelet rewrites both
// files when it refreshes the certificate or the bundle changes; a Source
// re-reads them at most every RefreshInterval, so rotated material is used by
// the next handshake without a restart.
//
// Peers are authenticated by SPIFFE ID, not by DNS name: a peer's certificate
// must chain to the trust bundle, carry exactly one URI SAN that is a SPIFFE ID,
// and that ID must satisfy the Authorizer. Anything else fails the handshake.
package tlsconfig

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/samueltorres/boxe/internal/boxex509"
	"github.com/samueltorres/boxe/internal/spiffeid"
)

// DefaultRefreshInterval is how often a Source looks at its files.
const DefaultRefreshInterval = 5 * time.Second

// Source holds a component's current certificate and trust bundle, reloaded
// from files.
type Source struct {
	credentialPath, bundlePath string
	refreshInterval            time.Duration
	onRotate                   func(leaf *x509.Certificate)
	now                        func() time.Time

	mu        sync.Mutex
	lastCheck time.Time
	credRaw   []byte
	bundleRaw []byte
	cert      *tls.Certificate
	roots     *x509.CertPool
}

// Option configures a Source.
type Option func(*Source)

// WithRefreshInterval sets how often the files are re-read; 0 re-reads them on
// every handshake.
func WithRefreshInterval(d time.Duration) Option { return func(s *Source) { s.refreshInterval = d } }

// WithOnRotate registers a callback run whenever a new leaf certificate is
// loaded, including the first.
func WithOnRotate(f func(leaf *x509.Certificate)) Option { return func(s *Source) { s.onRotate = f } }

// withClock is for tests.
func withClock(now func() time.Time) Option { return func(s *Source) { s.now = now } }

// NewSource loads credentialBundlePath and trustBundlePath and fails if either
// is missing or invalid.
func NewSource(credentialBundlePath, trustBundlePath string, opts ...Option) (*Source, error) {
	s := &Source{
		credentialPath:  credentialBundlePath,
		bundlePath:      trustBundlePath,
		refreshInterval: DefaultRefreshInterval,
		now:             time.Now,
	}
	for _, o := range opts {
		o(s)
	}
	s.mu.Lock()
	rotated, err := s.reloadLocked()
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	s.notify(rotated)
	return s, nil
}

// current returns the certificate and roots, reloading the files if the
// refresh interval has passed. A file that has changed but no longer parses
// is logged and the last good material is kept: the kubelet writes projected
// volumes atomically, so this only happens on real breakage, and an expired
// certificate then fails verification at the peer.
func (s *Source) current() (*tls.Certificate, *x509.CertPool) {
	s.mu.Lock()
	var rotated *x509.Certificate
	if s.now().Sub(s.lastCheck) >= s.refreshInterval {
		var err error
		if rotated, err = s.reloadLocked(); err != nil {
			slog.Error("reloading component certificate; keeping the previous one", "credentialBundle", s.credentialPath, "trustBundle", s.bundlePath, "err", err)
		}
	}
	cert, roots := s.cert, s.roots
	s.mu.Unlock()
	s.notify(rotated)
	return cert, roots
}

func (s *Source) notify(leaf *x509.Certificate) {
	if leaf != nil && s.onRotate != nil {
		s.onRotate(leaf)
	}
}

// reloadLocked re-reads both files and returns the new leaf if it changed.
func (s *Source) reloadLocked() (*x509.Certificate, error) {
	s.lastCheck = s.now()
	credRaw, err := os.ReadFile(s.credentialPath)
	if err != nil {
		return nil, fmt.Errorf("reading credential bundle: %w", err)
	}
	bundleRaw, err := os.ReadFile(s.bundlePath)
	if err != nil {
		return nil, fmt.Errorf("reading trust bundle: %w", err)
	}
	if s.cert != nil && bytes.Equal(credRaw, s.credRaw) && bytes.Equal(bundleRaw, s.bundleRaw) {
		return nil, nil
	}

	cert, err := ParseCredentialBundle(credRaw)
	if err != nil {
		return nil, fmt.Errorf("credential bundle %s: %w", s.credentialPath, err)
	}
	roots := x509.NewCertPool()
	if n, err := addPEMCerts(roots, bundleRaw); err != nil {
		return nil, fmt.Errorf("trust bundle %s: %w", s.bundlePath, err)
	} else if n == 0 {
		return nil, fmt.Errorf("trust bundle %s: no certificates", s.bundlePath)
	}

	var rotated *x509.Certificate
	if s.cert == nil || !bytes.Equal(cert.Leaf.Raw, s.cert.Leaf.Raw) {
		rotated = cert.Leaf
	}
	s.credRaw, s.bundleRaw, s.cert, s.roots = credRaw, bundleRaw, cert, roots
	return rotated, nil
}

// Leaf returns the current leaf certificate.
func (s *Source) Leaf() *x509.Certificate {
	c, _ := s.current()
	return c.Leaf
}

// Certificate returns the current certificate and key.
func (s *Source) Certificate() *tls.Certificate {
	c, _ := s.current()
	return c
}

// Roots returns the current trust bundle, for verifying a peer this Source
// does not present its own certificate to (the Tunnel verifies the gateway's
// component certificate while presenting a Sandbox Certificate).
func (s *Source) Roots() *x509.CertPool {
	_, r := s.current()
	return r
}

// Bundle is a PEM trust bundle file (a clusterTrustBundle projection) that
// is re-read at most every refresh interval.
type Bundle struct {
	path            string
	refreshInterval time.Duration
	now             func() time.Time

	mu        sync.Mutex
	lastCheck time.Time
	raw       []byte
	roots     *x509.CertPool
}

// NewBundle loads path and fails if it is missing or holds no certificate.
func NewBundle(path string, refreshInterval time.Duration) (*Bundle, error) {
	b := &Bundle{path: path, refreshInterval: refreshInterval, now: time.Now}
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.reloadLocked(); err != nil {
		return nil, err
	}
	return b, nil
}

// Roots returns the current roots. A file that changed but no longer parses
// is logged and the last good roots are kept.
func (b *Bundle) Roots() *x509.CertPool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.now().Sub(b.lastCheck) >= b.refreshInterval {
		if err := b.reloadLocked(); err != nil {
			slog.Error("reloading trust bundle; keeping the previous one", "trustBundle", b.path, "err", err)
		}
	}
	return b.roots
}

func (b *Bundle) reloadLocked() error {
	b.lastCheck = b.now()
	raw, err := os.ReadFile(b.path)
	if err != nil {
		return fmt.Errorf("reading trust bundle: %w", err)
	}
	if b.roots != nil && bytes.Equal(raw, b.raw) {
		return nil
	}
	roots := x509.NewCertPool()
	if n, err := addPEMCerts(roots, raw); err != nil {
		return fmt.Errorf("trust bundle %s: %w", b.path, err)
	} else if n == 0 {
		return fmt.Errorf("trust bundle %s: no certificates", b.path)
	}
	b.raw, b.roots = raw, roots
	return nil
}

// ID returns the SPIFFE ID of the current certificate.
func (s *Source) ID() (spiffeid.ID, error) { return spiffeid.FromCertificate(s.Leaf()) }

// ParseCredentialBundle parses a kubelet podCertificate credential bundle: one
// PEM private key and one or more PEM certificates, leaf first.
func ParseCredentialBundle(b []byte) (*tls.Certificate, error) {
	var keyPEM, certPEM []byte
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			break
		}
		switch blk.Type {
		case "CERTIFICATE":
			certPEM = append(certPEM, pem.EncodeToMemory(blk)...)
		case "PRIVATE KEY", "EC PRIVATE KEY", "RSA PRIVATE KEY":
			if keyPEM != nil {
				return nil, errors.New("more than one private key")
			}
			keyPEM = pem.EncodeToMemory(blk)
		default:
			return nil, fmt.Errorf("unexpected PEM block %q", blk.Type)
		}
	}
	if keyPEM == nil || certPEM == nil {
		return nil, errors.New("need a private key and a certificate")
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	return &cert, nil
}

func addPEMCerts(pool *x509.CertPool, b []byte) (int, error) {
	n := 0
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			return n, nil
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return n, err
		}
		pool.AddCert(c)
		n++
	}
}

// Authorizer decides whether an authenticated peer may proceed. It returns
// nil to allow.
type Authorizer func(spiffeid.ID) error

// AuthorizeIDs allows exactly the given IDs.
func AuthorizeIDs(ids ...spiffeid.ID) Authorizer {
	allowed := slices.Clone(ids)
	return func(id spiffeid.ID) error {
		if slices.Contains(allowed, id) {
			return nil
		}
		return fmt.Errorf("peer %s is not authorized", id)
	}
}

// AuthorizeMatch allows the IDs for which match returns true.
func AuthorizeMatch(match func(spiffeid.ID) bool) Authorizer {
	return func(id spiffeid.ID) error {
		if match(id) {
			return nil
		}
		return fmt.Errorf("peer %s is not authorized", id)
	}
}

// ServerConfig returns a TLS 1.3 server configuration that presents the
// current certificate and requires a client certificate that verifies against
// the current trust bundle and passes authorize.
func (s *Source) ServerConfig(authorize Authorizer) *tls.Config {
	if authorize == nil {
		panic("tlsconfig: nil Authorizer")
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		// Verification happens in VerifyConnection, against the roots that
		// are current at handshake time, so the standard check is replaced
		// rather than run against a fixed ClientCAs.
		ClientAuth: tls.RequireAnyClientCert,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			c, _ := s.current()
			return c, nil
		},
		VerifyConnection: func(cs tls.ConnectionState) error {
			return s.verifyPeer(cs, x509.ExtKeyUsageClientAuth, authorize)
		},
	}
}

// ClientConfig returns a TLS 1.3 client configuration that presents the
// current certificate and requires the server's certificate to verify against
// the current trust bundle and pass authorize. The server's DNS name is not
// checked; its SPIFFE ID is.
func (s *Source) ClientConfig(authorize Authorizer) *tls.Config {
	if authorize == nil {
		panic("tlsconfig: nil Authorizer")
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		// Standard verification checks a DNS name; component certificates
		// have none. VerifyConnection does the chain and SPIFFE ID checks.
		InsecureSkipVerify: true, //nolint:gosec // verified in VerifyConnection
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			c, _ := s.current()
			return c, nil
		},
		VerifyConnection: func(cs tls.ConnectionState) error {
			return s.verifyPeer(cs, x509.ExtKeyUsageServerAuth, authorize)
		},
	}
}

func (s *Source) verifyPeer(cs tls.ConnectionState, usage x509.ExtKeyUsage, authorize Authorizer) error {
	_, roots := s.current()
	id, err := Verify(cs.PeerCertificates, roots, usage, s.now())
	if err != nil {
		return err
	}
	return authorize(id)
}

// Verify checks a peer chain (leaf first) against roots at time now for the
// given key usage, and returns the leaf's SPIFFE ID.
func Verify(chain []*x509.Certificate, roots *x509.CertPool, usage x509.ExtKeyUsage, now time.Time) (spiffeid.ID, error) {
	if len(chain) == 0 {
		return spiffeid.ID{}, errors.New("peer presented no certificate")
	}
	leaf := chain[0]
	if leaf.IsCA {
		return spiffeid.ID{}, errors.New("peer leaf certificate is a CA")
	}
	// docs/dev/contracts/component-certificate.md: verifiers accept ECDSA P-256
	// and Ed25519 leaf keys.
	switch k := leaf.PublicKey.(type) {
	case *ecdsa.PublicKey:
		if k.Curve != elliptic.P256() {
			return spiffeid.ID{}, fmt.Errorf("peer key: curve %s not accepted", k.Curve.Params().Name)
		}
	case ed25519.PublicKey:
	default:
		return spiffeid.ID{}, fmt.Errorf("peer key: type %T not accepted", k)
	}
	inter := x509.NewCertPool()
	for _, c := range chain[1:] {
		inter.AddCert(c)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: inter,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{usage},
	}); err != nil {
		return spiffeid.ID{}, fmt.Errorf("peer certificate: %w", err)
	}
	id, err := spiffeid.FromCertificate(leaf)
	if err != nil {
		return spiffeid.ID{}, fmt.Errorf("peer certificate: %w", err)
	}
	return id, nil
}

// PeerPodIdentity returns the component pod identity extension of a
// connection's verified peer, checked against its SPIFFE ID. A server that
// needs the caller's node (boxe-identity) must treat an error as
// unauthenticated.
func PeerPodIdentity(cs *tls.ConnectionState) (*boxex509.ComponentPodIdentity, error) {
	if cs == nil || len(cs.PeerCertificates) == 0 {
		return nil, errors.New("no peer certificate")
	}
	return boxex509.ComponentPodIdentityFromCertificate(cs.PeerCertificates[0])
}

// PeerID returns the SPIFFE ID of the peer of a connection made with a
// ServerConfig or ClientConfig, which has already been verified.
func PeerID(cs *tls.ConnectionState) (spiffeid.ID, error) {
	if cs == nil || len(cs.PeerCertificates) == 0 {
		return spiffeid.ID{}, errors.New("no peer certificate")
	}
	return spiffeid.FromCertificate(cs.PeerCertificates[0])
}
