package identity

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"

	identityv1 "github.com/boxeai/boxe/api/proto/boxe/identity/v1"
	"github.com/boxeai/boxe/internal/localca"
	"github.com/boxeai/boxe/internal/sandboxtoken"
)

// writeServing writes a serving certificate for dnsNames, issued by ca's
// intermediate, into dir as cert-manager's Secret volume holds it: tls.crt
// (leaf, then intermediate) and tls.key.
func writeServing(t *testing.T, dir string, ca *localca.CA, notAfter time.Time, dnsNames ...string) *x509.Certificate {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	serial, _ := randomSerial()
	if end := ca.NotAfter(); notAfter.After(end) {
		notAfter = end
	}
	chain, err := ca.CreateCertificate(&x509.Certificate{
		SerialNumber: serial, NotBefore: time.Now().Add(-time.Minute), NotAfter: notAfter, DNSNames: dnsNames,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, &key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	var crt []byte
	for _, d := range chain {
		crt = append(crt, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: d})...)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	if err := os.WriteFile(filepath.Join(dir, "tls.crt"), crt, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "tls.key"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(chain[0])
	return leaf
}

func componentCA(t *testing.T) *localca.CA {
	t.Helper()
	ca, err := localca.GenerateCA("component-test", localca.KeyTypeECDSAP256, 48*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return ca
}

// issuerServer runs the issuer as cmd/boxe-identity does: IssuerHandler over
// TLS with the serving certificate cert-manager issues from the component
// CA's intermediate, named issuer.boxe.test. It returns an HTTP client that
// resolves that name to the server and trusts only the component root, as
// a relying party given the published bundle would.
func issuerServer(t *testing.T, keys TokenKeySource) (*http.Client, *ServingCertificate) {
	t.Helper()
	ca := componentCA(t)
	dir := t.TempDir()
	writeServing(t, dir, ca, time.Now().Add(24*time.Hour), "issuer.boxe.test")
	certs := &ServingCertificate{Dir: dir, Host: "issuer.boxe.test"}
	if err := certs.Reload(); err != nil {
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
	return relyingParty(t, ca.Root, ts.Listener.Addr().String()), certs
}

func relyingParty(t *testing.T, root *x509.Certificate, addr string) *http.Client {
	roots := x509.NewCertPool()
	roots.AddCert(root)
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

// The serving certificate comes from the mounted Secret: served with its
// intermediate, renewed by re-reading the files, and never replaced by
// files that are wrong.
func TestServingCertificate(t *testing.T) {
	dir := t.TempDir()
	certs := &ServingCertificate{Dir: dir, Host: "boxe-identity-issuer.boxe-system.svc"}
	if err := certs.Reload(); err == nil {
		t.Fatal("loaded from an empty directory")
	}
	if _, err := certs.GetCertificate(nil); err == nil || certs.Problem() == "" {
		t.Fatal("certificate served before one is loaded")
	}
	ca := componentCA(t)
	leaf := writeServing(t, dir, ca, time.Now().Add(24*time.Hour), "boxe-identity-issuer.boxe-system.svc", "boxe-identity-issuer.boxe-system.svc.cluster.local")
	if err := certs.Reload(); err != nil {
		t.Fatal(err)
	}
	c1, err := certs.GetCertificate(nil)
	if err != nil || !c1.Leaf.Equal(leaf) || len(c1.Certificate) != 2 || certs.Problem() != "" {
		t.Fatalf("served %v (%v), want the leaf and its intermediate", c1, err)
	}
	inter := x509.NewCertPool()
	inter.AddCert(ca.Certificate)
	if _, err := c1.Leaf.Verify(x509.VerifyOptions{Roots: ca.Roots(), Intermediates: inter, DNSName: "boxe-identity-issuer.boxe-system.svc"}); err != nil {
		t.Fatalf("served chain does not verify against the component root: %v", err)
	}

	// cert-manager renews it: the next Reload serves the new one.
	renewed := writeServing(t, dir, ca, time.Now().Add(24*time.Hour), "boxe-identity-issuer.boxe-system.svc")
	if err := certs.Reload(); err != nil {
		t.Fatal(err)
	}
	if c, _ := certs.GetCertificate(nil); !c.Leaf.Equal(renewed) {
		t.Fatal("renewal not picked up")
	}

	// A certificate for another name, or a key that does not match, is
	// refused and the current one stays.
	writeServing(t, dir, ca, time.Now().Add(24*time.Hour), "other.boxe-system.svc")
	if err := certs.Reload(); err == nil {
		t.Fatal("a certificate for another name loaded")
	}
	writeServing(t, dir, ca, time.Now().Add(24*time.Hour), "boxe-identity-issuer.boxe-system.svc")
	other := t.TempDir()
	writeServing(t, other, ca, time.Now().Add(24*time.Hour), "boxe-identity-issuer.boxe-system.svc")
	key, _ := os.ReadFile(filepath.Join(other, "tls.key"))
	_ = os.WriteFile(filepath.Join(dir, "tls.key"), key, 0o600)
	if err := certs.Reload(); err == nil {
		t.Fatal("a mismatched key loaded")
	}
	if c, _ := certs.GetCertificate(nil); !c.Leaf.Equal(renewed) {
		t.Fatal("the last valid certificate was dropped")
	}

	// A leaf without its intermediate is refused and the current one stays.
	leafOnlyDir := t.TempDir()
	leafOnlyCert := writeServing(t, leafOnlyDir, ca, time.Now().Add(24*time.Hour), "boxe-identity-issuer.boxe-system.svc")
	leafOnlyKey, _ := os.ReadFile(filepath.Join(leafOnlyDir, "tls.key"))
	_ = os.WriteFile(filepath.Join(dir, "tls.crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafOnlyCert.Raw}), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "tls.key"), leafOnlyKey, 0o600)
	if err := certs.Reload(); err == nil || !strings.Contains(err.Error(), "missing intermediate") {
		t.Fatalf("leaf-only certificate loaded: %v", err)
	}
	if c, _ := certs.GetCertificate(nil); !c.Leaf.Equal(renewed) {
		t.Fatal("the last valid certificate was dropped after leaf-only reload")
	}

	// If an intermediate expires before its leaf (cert-manager does not cap
	// leaf NotAfter), Problem and GetCertificate fail closed at the
	// intermediate's expiry even while the leaf is still valid.
	shortRoot, err := localca.NewRoot("short", localca.KeyTypeECDSAP256, 48*time.Hour, "")
	if err != nil {
		t.Fatal(err)
	}
	shortInter, err := shortRoot.NewIntermediate("short", localca.KeyTypeECDSAP256, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	// Sign a leaf that outlives shortInter directly (bypassing localca's cap)
	// to model cert-manager issuing a 24h leaf from a nearly expired intermediate.
	lKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	lSer, _ := randomSerial()
	lDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: lSer, NotBefore: time.Now().Add(-time.Minute), NotAfter: shortInter.Certificate.NotAfter.Add(12 * time.Hour),
		DNSNames: []string{"boxe-identity-issuer.boxe-system.svc"}, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, shortInter.Certificate, &lKey.PublicKey, shortInter.Key)
	if err != nil {
		t.Fatal(err)
	}
	lKeyDER, _ := x509.MarshalPKCS8PrivateKey(lKey)
	shortDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(shortDir, "tls.crt"), append(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: lDER}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: shortInter.Certificate.Raw})...,
	), 0o600)
	_ = os.WriteFile(filepath.Join(shortDir, "tls.key"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: lKeyDER}), 0o600)
	shortCerts := &ServingCertificate{Dir: shortDir, Host: "boxe-identity-issuer.boxe-system.svc"}
	if err := shortCerts.Reload(); err != nil {
		t.Fatalf("short intermediate reload: %v", err)
	}
	shortCerts.Now = func() time.Time { return shortInter.Certificate.NotAfter.Add(time.Second) }
	if _, err := shortCerts.GetCertificate(nil); err == nil || !strings.Contains(shortCerts.Problem(), "expired") {
		t.Fatalf("chain with expired intermediate was served (%q)", shortCerts.Problem())
	}

	// Past its expiry, every handshake fails.
	certs.Now = func() time.Time { return renewed.NotAfter.Add(time.Second) }
	if _, err := certs.GetCertificate(nil); err == nil || !strings.Contains(certs.Problem(), "expired") {
		t.Fatalf("expired certificate served (%q)", certs.Problem())
	}
}

// A relying party that does not trust the component root cannot fetch the
// keys.
func TestIssuerUntrustedCA(t *testing.T) {
	_, keys := tokenFixture(t)
	dir := t.TempDir()
	writeServing(t, dir, componentCA(t), time.Now().Add(24*time.Hour), "issuer.boxe.test")
	certs := &ServingCertificate{Dir: dir, Host: "issuer.boxe.test"}
	if err := certs.Reload(); err != nil {
		t.Fatal(err)
	}
	h, _ := IssuerHandler(testIssuer, keys)
	ts := httptest.NewUnstartedServer(h)
	ts.TLS = IssuerTLSConfig(certs)
	ts.StartTLS()
	defer ts.Close()
	ctx := oidc.ClientContext(context.Background(), relyingParty(t, componentCA(t).Root, ts.Listener.Addr().String()))
	if _, err := oidc.NewProvider(ctx, testIssuer); err == nil {
		t.Fatal("discovery succeeded against an untrusted serving certificate")
	}
}
