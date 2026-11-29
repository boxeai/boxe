package identity

import (
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"

	identityv1 "github.com/samueltorres/boxe/api/proto/boxe/identity/v1"
	"github.com/samueltorres/boxe/internal/localca"
	"github.com/samueltorres/boxe/internal/sandboxtoken"
)

// swappablePool is a PoolSource a test can change.
type swappablePool struct{ p atomic.Pointer[localca.Pool] }

func (s *swappablePool) Current() *localca.Pool { return s.p.Load() }

// issuerServer runs the issuer as cmd/boxe-identity does: IssuerHandler over
// TLS from ServingCertificates, named issuer.boxe.test. It returns an HTTP
// client that resolves that name to the server and trusts only the serving
// CA's root, as a relying party given the published bundle would.
func issuerServer(t *testing.T, keys TokenKeySource) (*http.Client, *swappablePool) {
	t.Helper()
	cas := &swappablePool{}
	cas.p.Store(newPool(t, localca.KeyTypeECDSAP256, 48*time.Hour))
	certs, err := NewServingCertificates(cas, []string{"issuer.boxe.test"})
	if err != nil {
		t.Fatal(err)
	}
	h, err := IssuerHandler(testIssuer, keys)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewUnstartedServer(h)
	ts.TLS = IssuerTLSConfig(certs)
	ts.StartTLS()
	t.Cleanup(ts.Close)
	return relyingParty(t, cas.Current(), ts.Listener.Addr().String()), cas
}

func relyingParty(t *testing.T, ca *localca.Pool, addr string) *http.Client {
	roots := x509.NewCertPool()
	for _, r := range ca.TrustAnchors() {
		roots.AddCert(r)
	}
	var d net.Dialer
	return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, network, a string) (net.Conn, error) {
			if a != "issuer.boxe.test:443" {
				t.Errorf("relying party dialled %s", a)
			}
			return d.DialContext(ctx, network, addr)
		},
	}}
}

// TestGoOIDCValidatesWithIssuerURLOnly: github.com/coreos/go-oidc, given only
// the issuer URL, fetches the discovery document and JWKS over HTTPS and
// validates a token from MintSandboxToken; across a key rotation it keeps
// validating the previous key's token until that token expires.
func TestGoOIDCValidatesWithIssuerURLOnly(t *testing.T) {
	f, keys := tokenFixture(t)
	f.now = time.Now()
	client, _ := issuerServer(t, keys)
	ctx := oidc.ClientContext(context.Background(), client)

	provider, err := oidc.NewProvider(ctx, testIssuer)
	if err != nil {
		t.Fatal(err)
	}
	var clock atomic.Pointer[time.Time]
	verifier := provider.Verifier(&oidc.Config{
		ClientID:             testAud,
		SupportedSigningAlgs: []string{oidc.RS256},
		Now:                  func() time.Time { return *clock.Load() },
	})
	setClock := func(t time.Time) { clock.Store(&t) }
	setClock(time.Now())

	mint := func(secs int64) *identityv1.MintSandboxTokenResponse {
		t.Helper()
		resp, err := f.srv.MintSandboxToken(minterCtx(t, awsID), tokenRequest(func(r *identityv1.MintSandboxTokenRequest) { r.ExpirationSeconds = secs }))
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	check := func(resp *identityv1.MintSandboxTokenResponse) {
		t.Helper()
		idt, err := verifier.Verify(ctx, resp.Token)
		if err != nil {
			t.Fatalf("go-oidc refused the token of key %s: %v", resp.KeyId, err)
		}
		var extra struct {
			Sandbox sandboxtoken.SandboxClaim `json:"sandbox.boxe.dev"`
		}
		if err := idt.Claims(&extra); err != nil {
			t.Fatal(err)
		}
		if idt.Issuer != testIssuer || idt.Subject != "spiffe://boxe.local/ns/research/sandbox/alice-1" ||
			!slices.Equal(idt.Audience, []string{testAud}) || extra.Sandbox.SandboxUID != sbxUID || !idt.Expiry.Equal(resp.ExpireTime.AsTime()) {
			t.Fatalf("token %+v %+v", idt, extra)
		}
	}

	old := mint(600)
	check(old)

	// Wrong audience, and a token that is not from this issuer's keys.
	if _, err := provider.Verifier(&oidc.Config{ClientID: "other"}).Verify(ctx, old.Token); err == nil {
		t.Fatal("go-oidc accepted another audience")
	}
	foreign := newTokenKeys(t, tokenKey(t, 1))
	fc, _ := sandboxtoken.NewClaims(testIssuer, "spiffe://boxe.local/ns/research/sandbox/alice-1", testAud,
		sandboxtoken.SandboxClaim{Namespace: ns, SandboxName: podName, SandboxUID: sbxUID}, time.Now(), 10*time.Minute)
	ftok, _, _ := foreign.Current().Sign(fc)
	if _, err := verifier.Verify(ctx, ftok); err == nil {
		t.Fatal("go-oidc accepted a token signed by an unpublished key")
	}

	// Rotate: add k2 (published, not signing), then activate it.
	k1, k2 := tokenKey(t, 0), tokenKey(t, 1)
	rotated, _ := sandboxtoken.NewPool(k1)
	if err := rotated.Add(k2); err != nil {
		t.Fatal(err)
	}
	keys.p.Store(rotated)
	if again := mint(600); again.KeyId != k1.ID {
		t.Fatal("added key signs before activation")
	}
	activated, _ := sandboxtoken.NewPool(k1)
	_ = activated.Add(tokenKey(t, 1))
	if err := activated.Activate(k2.ID, time.Now()); err != nil {
		t.Fatal(err)
	}
	keys.p.Store(activated)
	fresh := mint(600)
	if fresh.KeyId != k2.ID {
		t.Fatalf("signed by %s after activating %s", fresh.KeyId, k2.ID)
	}
	// The same verifier (it cached the JWKS with k1 only) validates the new
	// key's token after refetching, and the previous key's token still.
	check(fresh)
	check(old)
	// Until it expires.
	setClock(old.ExpireTime.AsTime().Add(time.Second))
	if _, err := verifier.Verify(ctx, old.Token); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expired previous-key token: %v", err)
	}
	// Retiring k1 before its tokens could have expired is refused.
	if err := activated.Retire(k1.ID, time.Now(), false); err == nil {
		t.Fatal("retired k1 while its tokens may be valid")
	}
}

func TestIssuerDocuments(t *testing.T) {
	_, keys := tokenFixture(t)
	client, _ := issuerServer(t, keys)
	get := func(method, path string) (*http.Response, string) {
		t.Helper()
		req, _ := http.NewRequest(method, testIssuer+path, nil)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp, string(b)
	}
	resp, body := get("GET", sandboxtoken.DiscoveryPath)
	var d map[string]any
	if err := json.Unmarshal([]byte(body), &d); err != nil || resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("discovery %d %q %s", resp.StatusCode, resp.Header.Get("Content-Type"), body)
	}
	if d["issuer"] != testIssuer || d["jwks_uri"] != testIssuer+sandboxtoken.JWKSPath {
		t.Fatalf("discovery %v", d)
	}
	resp, body = get("GET", sandboxtoken.JWKSPath)
	if resp.StatusCode != 200 || !strings.Contains(body, `"kid":"`+keys.Current().Active+`"`) || !strings.Contains(body, `"alg":"RS256"`) || strings.Contains(body, `"d":`) {
		t.Fatalf("jwks %d %s", resp.StatusCode, body)
	}
	if resp, _ := get("HEAD", sandboxtoken.JWKSPath); resp.StatusCode != 200 {
		t.Fatalf("HEAD %d", resp.StatusCode)
	}
	if resp, _ := get("POST", sandboxtoken.JWKSPath); resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST %d", resp.StatusCode)
	}
	for _, p := range []string{"/", "/openid/v1/jwks/", "/.well-known/openid-configuration/x", "/keys"} {
		if resp, _ := get("GET", p); resp.StatusCode != 404 {
			t.Fatalf("GET %s: %d", p, resp.StatusCode)
		}
	}
	// No keys loaded: 503 for both, never an empty key set.
	keys.p.Store(nil)
	for _, p := range []string{sandboxtoken.DiscoveryPath, sandboxtoken.JWKSPath} {
		if resp, _ := get("GET", p); resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("GET %s without keys: %d", p, resp.StatusCode)
		}
	}
	if _, err := IssuerHandler("http://insecure.test", keys); err == nil {
		t.Fatal("handler for an http issuer")
	}
}

func TestServingCertificates(t *testing.T) {
	cas := &swappablePool{}
	certs, err := NewServingCertificates(cas, []string{"issuer.boxe.test", "boxe-identity-issuer.boxe-system.svc"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := certs.GetCertificate(nil); err == nil {
		t.Fatal("certificate without a serving CA")
	}
	ca1 := newPool(t, localca.KeyTypeECDSAP256, 48*time.Hour)
	cas.p.Store(ca1)
	c1, err := certs.GetCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	leaf := c1.Leaf
	root, _ := ca1.Active()
	if !slices.Equal(leaf.DNSNames, []string{"issuer.boxe.test", "boxe-identity-issuer.boxe-system.svc"}) || len(leaf.URIs)+len(leaf.IPAddresses) != 0 ||
		!slices.Equal(leaf.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}) || leaf.IsCA || leaf.NotAfter.Sub(leaf.NotBefore) != ServingLifetime+Backdate ||
		leaf.CheckSignatureFrom(root.RootCertificate) != nil || len(c1.Certificate) != 1 {
		t.Fatalf("serving leaf %+v", leaf)
	}
	if c, _ := certs.GetCertificate(nil); c != c1 {
		t.Fatal("re-issued without cause")
	}
	// At half the lifetime, a new key and certificate.
	certs.now = func() time.Time { return time.Now().Add(ServingLifetime / 2) }
	c2, _ := certs.GetCertificate(nil)
	if c2 == c1 || c2.Leaf.PublicKey.(*ecdsa.PublicKey).Equal(leaf.PublicKey) {
		t.Fatal("not renewed at half lifetime")
	}
	// A new serving CA: re-issued from it at once.
	certs.now = time.Now
	ca2 := newPool(t, localca.KeyTypeECDSAP256, 48*time.Hour)
	cas.p.Store(ca2)
	c3, _ := certs.GetCertificate(nil)
	r2, _ := ca2.Active()
	if c3.Leaf.CheckSignatureFrom(r2.RootCertificate) != nil {
		t.Fatal("not re-issued from the new CA")
	}
	// Capped at a root that expires sooner.
	short := newPool(t, localca.KeyTypeECDSAP256, time.Hour)
	cas.p.Store(short)
	c4, _ := certs.GetCertificate(nil)
	sr, _ := short.Active()
	if !c4.Leaf.NotAfter.Equal(sr.RootCertificate.NotAfter) {
		t.Fatalf("leaf outlives root: %s > %s", c4.Leaf.NotAfter, sr.RootCertificate.NotAfter)
	}
	if _, err := NewServingCertificates(cas, nil); err == nil {
		t.Fatal("no DNS names accepted")
	}
}

// A relying party that does not trust the serving CA cannot fetch the keys.
func TestIssuerUntrustedCA(t *testing.T) {
	_, keys := tokenFixture(t)
	cas := &swappablePool{}
	cas.p.Store(newPool(t, localca.KeyTypeECDSAP256, 48*time.Hour))
	certs, _ := NewServingCertificates(cas, []string{"issuer.boxe.test"})
	h, _ := IssuerHandler(testIssuer, keys)
	ts := httptest.NewUnstartedServer(h)
	ts.TLS = IssuerTLSConfig(certs)
	ts.StartTLS()
	defer ts.Close()
	other := newPool(t, localca.KeyTypeECDSAP256, 48*time.Hour)
	ctx := oidc.ClientContext(context.Background(), relyingParty(t, other, ts.Listener.Addr().String()))
	if _, err := oidc.NewProvider(ctx, testIssuer); err == nil {
		t.Fatal("discovery succeeded against an untrusted serving certificate")
	}
}
