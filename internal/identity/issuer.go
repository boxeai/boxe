package identity

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"sync"
	"time"

	"k8s.io/client-go/kubernetes"

	"github.com/samueltorres/boxe/internal/localca"
	"github.com/samueltorres/boxe/internal/sandboxtoken"
)

const (
	// IssuerSignerName scopes the ClusterTrustBundle holding the roots of
	// the issuer's serving CA, which relying parties in the cluster (the
	// phase 3 simulator) mount to reach the issuer over HTTPS. No
	// PodCertificateRequest is ever signed for it.
	IssuerSignerName = "boxe.dev/token-issuer"
	// IssuerTrustBundleName is that ClusterTrustBundle.
	IssuerTrustBundleName = "boxe.dev:token-issuer:primary"

	// ServingLifetime is the issuer serving certificate's validity. It is
	// re-issued in memory at half its lifetime.
	ServingLifetime = 24 * time.Hour
)

// IssuerHandler serves the discovery document at
// sandboxtoken.DiscoveryPath and the JWK set at sandboxtoken.JWKSPath, both
// built from keys on every request. Without a loaded pool both answer 503.
// Any other path is 404; any method but GET and HEAD is 405.
func IssuerHandler(issuer string, keys TokenKeySource) (http.Handler, error) {
	discovery, err := sandboxtoken.Discovery(issuer)
	if err != nil {
		return nil, err
	}
	serve := func(w http.ResponseWriter, doc []byte) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "public, max-age=60")
		_, _ = w.Write(doc)
	}
	mux := http.NewServeMux()
	// A GET pattern also matches HEAD.
	mux.HandleFunc("GET "+sandboxtoken.DiscoveryPath, func(w http.ResponseWriter, _ *http.Request) {
		if keys.Current() == nil {
			http.Error(w, "token signing keys not loaded", http.StatusServiceUnavailable)
			return
		}
		serve(w, discovery)
	})
	mux.HandleFunc("GET "+sandboxtoken.JWKSPath, func(w http.ResponseWriter, _ *http.Request) {
		pool := keys.Current()
		if pool == nil {
			http.Error(w, "token signing keys not loaded", http.StatusServiceUnavailable)
			return
		}
		jwks, err := pool.JWKS()
		if err != nil {
			slog.Error("building JWKS", "err", err)
			http.Error(w, "cannot publish the key set", http.StatusInternalServerError)
			return
		}
		serve(w, jwks)
	})
	return mux, nil
}

// ServingCertificates issues, in memory, the issuer's HTTPS serving
// certificate from the active CA of a localca pool: a fresh ECDSA P-256 key,
// the configured DNS names, serverAuth only, valid ServingLifetime (capped at
// the root's expiry). The private key is never written anywhere. A new
// certificate is issued when the active CA changes and at half the lifetime.
type ServingCertificates struct {
	pools    PoolSource
	dnsNames []string
	now      func() time.Time

	mu      sync.Mutex
	cur     *tls.Certificate
	caRaw   []byte
	renewAt time.Time
}

// NewServingCertificates returns a source for dnsNames, which must be
// non-empty.
func NewServingCertificates(pools PoolSource, dnsNames []string) (*ServingCertificates, error) {
	if len(dnsNames) == 0 {
		return nil, errors.New("no serving DNS names")
	}
	return &ServingCertificates{pools: pools, dnsNames: slices.Clone(dnsNames), now: time.Now}, nil
}

// GetCertificate is a tls.Config GetCertificate callback. It fails the
// handshake while no serving CA is loaded.
func (c *ServingCertificates) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var pool *localca.Pool
	if c.pools != nil {
		pool = c.pools.Current()
	}
	if pool == nil {
		return nil, errors.New("issuer serving CA not loaded")
	}
	ca, err := pool.Active()
	if err != nil {
		return nil, err
	}
	now := c.now()
	if c.cur != nil && slices.Equal(c.caRaw, ca.RootCertificate.Raw) && now.Before(c.renewAt) {
		return c.cur, nil
	}
	cert, err := issueServing(pool, ca, c.dnsNames, now)
	if err != nil {
		if c.cur != nil && slices.Equal(c.caRaw, ca.RootCertificate.Raw) && now.Before(c.cur.Leaf.NotAfter) {
			slog.Error("re-issuing issuer serving certificate; keeping the current one", "err", err)
			return c.cur, nil
		}
		return nil, err
	}
	c.cur, c.caRaw = cert, ca.RootCertificate.Raw
	c.renewAt = cert.Leaf.NotBefore.Add(cert.Leaf.NotAfter.Sub(cert.Leaf.NotBefore) / 2)
	slog.Info("issuer serving certificate issued", "ca", ca.ID, "dns_names", c.dnsNames,
		"not_after", cert.Leaf.NotAfter.UTC().Format(time.RFC3339))
	return cert, nil
}

func issueServing(pool *localca.Pool, ca *localca.CA, dnsNames []string, now time.Time) (*tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	skid, err := keyID(&key.PublicKey)
	if err != nil {
		return nil, err
	}
	now = now.UTC().Truncate(time.Second)
	notAfter := now.Add(ServingLifetime)
	if notAfter.After(ca.RootCertificate.NotAfter) {
		notAfter = ca.RootCertificate.NotAfter
	}
	if !notAfter.After(now) {
		return nil, fmt.Errorf("issuer serving CA %q has expired", ca.ID)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		NotBefore:             now.Add(-Backdate),
		NotAfter:              notAfter,
		DNSNames:              dnsNames,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		SubjectKeyId:          skid,
	}
	chain, err := pool.CreateCertificate(tmpl, &key.PublicKey)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil {
		return nil, err
	}
	return &tls.Certificate{Certificate: chain, PrivateKey: key, Leaf: leaf}, nil
}

// IssuerTLSConfig is the issuer listener's TLS configuration: server
// authentication only (relying parties have no client certificate), TLS 1.2
// or later for the widest set of OIDC fetchers.
func IssuerTLSConfig(certs *ServingCertificates) *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: certs.GetCertificate, NextProtos: []string{"h2", "http/1.1"}}
}

// RunIssuerTrustBundle keeps ClusterTrustBundle IssuerTrustBundleName
// (signer IssuerSignerName) equal to the issuer serving CA pool's roots.
func RunIssuerTrustBundle(ctx context.Context, cs kubernetes.Interface, pools WatchedPool, resync time.Duration) {
	runBundle(ctx, pools, resync, IssuerTrustBundleName, func(pool *localca.Pool) error {
		return localca.EnsureClusterTrustBundle(ctx, cs, IssuerTrustBundleName, IssuerSignerName,
			map[string]string{"app.kubernetes.io/part-of": "boxe", "boxe.dev/trust-bundle": "token-issuer"}, pool)
	})
}
