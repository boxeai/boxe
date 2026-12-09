package identity

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/boxeai/boxe/internal/sandboxtoken"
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

// ServingCertificate is the issuer's HTTPS serving certificate. cert-manager
// issues it from the component CA's intermediate (Certificate
// boxe-identity-issuer-tls) and renews it; boxe-identity reads it from the
// Secret mounted as files, tls.crt (the leaf, then the intermediate) and
// tls.key, and Reload picks up a renewal. boxe-identity holds no issuer CA.
// Reload keeps the last valid certificate: files that are missing, do not
// parse, do not match, are not a serverAuth leaf valid now, or do not name
// Host change nothing.
type ServingCertificate struct {
	Dir string
	// Host is the issuer's host name, which the certificate must cover.
	Host string
	Now  func() time.Time

	mu       sync.Mutex
	cur      *tls.Certificate
	notAfter time.Time // earliest NotAfter across the served chain
	raw      [2][]byte
}

// Reload reads the files; on any error the previous certificate stays.
func (c *ServingCertificate) Reload() error {
	crt, err := os.ReadFile(filepath.Join(c.Dir, "tls.crt"))
	if err != nil {
		return err
	}
	key, err := os.ReadFile(filepath.Join(c.Dir, "tls.key"))
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cur != nil && bytes.Equal(crt, c.raw[0]) && bytes.Equal(key, c.raw[1]) {
		return nil
	}
	pair, err := tls.X509KeyPair(crt, key)
	if err != nil {
		return fmt.Errorf("issuer serving certificate: %w", err)
	}
	if len(pair.Certificate) < 2 {
		return errors.New("issuer serving certificate: missing intermediate")
	}
	leaf := pair.Leaf
	if leaf == nil {
		if leaf, err = x509.ParseCertificate(pair.Certificate[0]); err != nil {
			return err
		}
		pair.Leaf = leaf
	}
	if leaf.IsCA || !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageServerAuth) {
		return errors.New("issuer serving certificate: not a serverAuth leaf")
	}
	if err := leaf.VerifyHostname(c.Host); err != nil {
		return fmt.Errorf("issuer serving certificate: %w", err)
	}
	now := c.now()
	chainNotAfter := leaf.NotAfter
	for i, der := range pair.Certificate {
		cert := leaf
		if i > 0 {
			if cert, err = x509.ParseCertificate(der); err != nil {
				return fmt.Errorf("issuer serving certificate chain[%d]: %w", i, err)
			}
		}
		if now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
			return fmt.Errorf("issuer serving certificate chain[%d] is not valid now (%s to %s)",
				i, cert.NotBefore.UTC().Format(time.RFC3339), cert.NotAfter.UTC().Format(time.RFC3339))
		}
		if cert.NotAfter.Before(chainNotAfter) {
			chainNotAfter = cert.NotAfter
		}
	}
	c.cur, c.notAfter, c.raw = &pair, chainNotAfter, [2][]byte{crt, key}
	slog.Info("issuer serving certificate loaded", "dns_names", leaf.DNSNames, "serial", leaf.SerialNumber.Text(16),
		"not_after", chainNotAfter.UTC().Format(time.RFC3339))
	return nil
}

// Every calls Reload every interval until ctx is done, logging failures.
func (c *ServingCertificate) Every(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := c.Reload(); err != nil {
				slog.Error("reloading the issuer serving certificate; keeping the previous one", "dir", c.Dir, "err", err)
			}
		}
	}
}

func (c *ServingCertificate) problemLocked() string {
	switch {
	case c.cur == nil:
		return "not loaded"
	case !c.now().Before(c.notAfter):
		return "expired at " + c.notAfter.UTC().Format(time.RFC3339)
	}
	return ""
}

// Problem is why the certificate cannot serve now, or empty.
func (c *ServingCertificate) Problem() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.problemLocked()
}

// GetCertificate is a tls.Config GetCertificate callback. It fails the
// handshake while no valid certificate is loaded.
func (c *ServingCertificate) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if p := c.problemLocked(); p != "" {
		return nil, errors.New("issuer serving certificate " + p)
	}
	return c.cur, nil
}

func (c *ServingCertificate) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

// IssuerTLSConfig is the issuer listener's TLS configuration: server
// authentication only (relying parties have no client certificate), TLS 1.2
// or later for the widest set of OIDC fetchers.
func IssuerTLSConfig(certs *ServingCertificate) *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: certs.GetCertificate, NextProtos: []string{"h2", "http/1.1"}}
}
