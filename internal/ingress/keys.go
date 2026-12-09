package ingress

import (
	"context"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/boxeai/boxe/internal/sandboxtoken"
)

// KeySet holds the Sandbox Token issuer's public keys, fetched as any OIDC
// relying party does (sandbox-token.md, Verifying): the discovery document
// at <issuer>/.well-known/openid-configuration over HTTPS, its issuer equal
// to the configured one, then jwks_uri, which must be under the issuer.
// The server certificate is verified against CAFile (the component CA's
// ClusterTrustBundle, mounted: the component CA issues the issuer's serving
// certificate), re-read on every fetch.
//
// Keys are refetched every Refresh (the issuer serves them with max-age 60)
// and, rate-limited to once per MinRefetch, when a token names an unknown
// kid. A failed fetch keeps the last good set: the issuer publishes a key
// before it signs with it and keeps retired keys until their tokens expired,
// so a stale set refuses new keys' tokens rather than accepting anything.
type KeySet struct {
	Issuer     string
	CAFile     string
	Refresh    time.Duration
	MinRefetch time.Duration
	Log        *slog.Logger
	// Client, if set, replaces the HTTPS client built from CAFile (tests).
	Client *http.Client
	// OnFetch, if set, is called after each fetch with the number of keys
	// loaded and the error.
	OnFetch func(keys int, err error)

	mu   sync.Mutex
	keys map[string]*rsa.PublicKey
	last time.Time
	kick chan struct{}
}

// Keys returns the current keys, or nil if none were ever loaded.
func (k *KeySet) Keys() map[string]*rsa.PublicKey {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.keys
}

// Unknown asks for a refetch because a token named a kid the set lacks.
func (k *KeySet) Unknown() {
	k.mu.Lock()
	kick := k.kick
	k.mu.Unlock()
	if kick == nil {
		return
	}
	select {
	case kick <- struct{}{}:
	default:
	}
}

// Run fetches at once and then every Refresh until ctx ends.
func (k *KeySet) Run(ctx context.Context) {
	refresh, minRefetch := k.Refresh, k.MinRefetch
	if refresh <= 0 {
		refresh = 60 * time.Second
	}
	if minRefetch <= 0 {
		minRefetch = 10 * time.Second
	}
	k.mu.Lock()
	k.kick = make(chan struct{}, 1)
	kick := k.kick
	k.mu.Unlock()
	t := time.NewTimer(0)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-kick:
			k.mu.Lock()
			wait := time.Until(k.last.Add(minRefetch))
			k.mu.Unlock()
			if wait > 0 {
				select {
				case <-ctx.Done():
					return
				case <-time.After(wait):
				}
			}
		case <-t.C:
		}
		k.fetchOnce(ctx)
		t.Reset(refresh)
	}
}

func (k *KeySet) fetchOnce(ctx context.Context) {
	fctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	keys, err := k.Fetch(fctx)
	cancel()
	k.mu.Lock()
	k.last = time.Now()
	if err == nil {
		k.keys = keys
	}
	n := len(k.keys)
	k.mu.Unlock()
	if k.OnFetch != nil {
		k.OnFetch(n, err)
	}
	if err != nil && k.Log != nil {
		k.Log.Warn("fetching the Sandbox Token issuer's keys failed; keeping the last good set", "issuer", k.Issuer, "keys", n, "err", err)
	}
}

func (k *KeySet) client() (*http.Client, error) {
	if k.Client != nil {
		return k.Client, nil
	}
	pem, err := os.ReadFile(k.CAFile)
	if err != nil {
		return nil, fmt.Errorf("issuer CA: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("issuer CA %s: no certificates", k.CAFile)
	}
	return &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig:   &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
			Proxy:             nil,
			ForceAttemptHTTP2: true,
		},
		// The documents are at fixed URLs; a redirect is a misconfiguration.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

// Fetch reads the discovery document and the JWKS once.
func (k *KeySet) Fetch(ctx context.Context) (map[string]*rsa.PublicKey, error) {
	if err := sandboxtoken.ValidateIssuer(k.Issuer); err != nil {
		return nil, err
	}
	c, err := k.client()
	if err != nil {
		return nil, err
	}
	b, err := get(ctx, c, k.Issuer+sandboxtoken.DiscoveryPath)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Issuer  string `json:"issuer"`
		JWKSURI string `json:"jwks_uri"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("discovery document: %w", err)
	}
	if doc.Issuer != k.Issuer {
		return nil, fmt.Errorf("discovery document names issuer %q, want %q", doc.Issuer, k.Issuer)
	}
	if !strings.HasPrefix(doc.JWKSURI, k.Issuer+"/") {
		return nil, fmt.Errorf("jwks_uri %q is not under the issuer", doc.JWKSURI)
	}
	b, err = get(ctx, c, doc.JWKSURI)
	if err != nil {
		return nil, err
	}
	return sandboxtoken.ParseJWKS(b)
}

func get(ctx context.Context, c *http.Client, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20+1))
	if err != nil {
		return nil, err
	}
	if len(b) > 1<<20 {
		return nil, errors.New("document larger than 1 MiB")
	}
	return b, nil
}
