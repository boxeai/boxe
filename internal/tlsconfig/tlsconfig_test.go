package tlsconfig

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/boxeai/boxe/internal/boxex509"
	"github.com/boxeai/boxe/internal/localca"
	"github.com/boxeai/boxe/internal/spiffeid"
)

var (
	idA = spiffeid.MustComponent("boxe.local", "boxe-system", "a")
	idB = spiffeid.MustComponent("boxe.local", "boxe-system", "b")
	idC = spiffeid.MustComponent("boxe.local", "other", "c")
)

func newCA(t *testing.T, id string) *localca.CA {
	t.Helper()
	ca, err := localca.GenerateCA(id, localca.KeyTypeECDSAP256, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return ca
}

type leafOpts struct {
	key       crypto.Signer
	exts      []pkix.Extension
	uris      []*url.URL
	notBefore time.Time
	notAfter  time.Time
}

// issue returns a kubelet-style credential bundle (PKCS#8 key, then the
// chain: the leaf and the intermediate) for a leaf signed by ca's
// intermediate; peers verify it against the root alone.
func issue(t *testing.T, ca *localca.CA, o leafOpts) []byte {
	t.Helper()
	key := o.key
	if key == nil {
		key, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	if o.notBefore.IsZero() {
		o.notBefore = time.Now().Add(-time.Minute)
	}
	if o.notAfter.IsZero() {
		o.notAfter = time.Now().Add(time.Hour)
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	chain, err := ca.CreateCertificate(&x509.Certificate{
		SerialNumber:    serial,
		Subject:         pkix.Name{CommonName: rand.Text()},
		NotBefore:       o.notBefore,
		NotAfter:        o.notAfter,
		URIs:            o.uris,
		ExtraExtensions: o.exts,
		KeyUsage:        x509.KeyUsageDigitalSignature,
		ExtKeyUsage:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
	}, key.Public())
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	out := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	for _, c := range chain {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c})...)
	}
	return out
}

func issueFor(t *testing.T, ca *localca.CA, id spiffeid.ID) []byte {
	return issue(t, ca, leafOpts{uris: []*url.URL{id.URL()}})
}

// bundle is the roots of cas, as their ClusterTrustBundles hold them.
func bundle(cas ...*localca.CA) []byte {
	var out []byte
	for _, ca := range cas {
		out = append(out, localca.RootPEM(ca.Root)...)
	}
	return out
}

// writeAtomic replaces path the way the kubelet's atomic writer does: the new
// content appears in one rename.
func writeAtomic(t *testing.T, path string, b []byte) {
	t.Helper()
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
}

type component struct {
	src              *Source
	credPath, ctPath string
}

func newComponent(t *testing.T, cred, trust []byte) *component {
	t.Helper()
	dir := t.TempDir()
	c := &component{credPath: filepath.Join(dir, "credentialbundle.pem"), ctPath: filepath.Join(dir, "ca.pem")}
	writeAtomic(t, c.credPath, cred)
	writeAtomic(t, c.ctPath, trust)
	src, err := NewSource(c.credPath, c.ctPath, WithRefreshInterval(0))
	if err != nil {
		t.Fatal(err)
	}
	c.src = src
	return c
}

type result struct {
	server, client       tls.ConnectionState
	serverErr, clientErr error
	readErr              error
}

func handshake(t *testing.T, server, client *tls.Config) result {
	t.Helper()
	// Loopback TCP rather than net.Pipe: alerts must not block on an
	// unbuffered pipe nobody reads.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var srv *tls.Conn
	errc := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			errc <- err
			return
		}
		srv = tls.Server(c, server)
		err = srv.Handshake()
		if err == nil {
			_, err = srv.Write([]byte("x"))
		}
		errc <- err
		if err != nil {
			c.Close()
		}
	}()
	cc, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Close()
	_ = cc.SetDeadline(time.Now().Add(10 * time.Second))
	cli := tls.Client(cc, client)
	var r result
	r.clientErr = cli.Handshake()
	if r.clientErr == nil {
		// In TLS 1.3 the server checks the client's certificate after the
		// client has finished, so a round trip is needed to see a refusal.
		if _, err := cli.Read(make([]byte, 1)); err != nil {
			r.readErr = err
		}
	} else {
		cc.Close()
	}
	r.serverErr = <-errc
	if srv != nil {
		defer srv.Close()
		r.server = srv.ConnectionState()
	}
	r.client = cli.ConnectionState()
	return r
}

func ok(r result) bool { return r.serverErr == nil && r.clientErr == nil && r.readErr == nil }

func TestMutualAuthentication(t *testing.T) {
	ca := newCA(t, "ca")
	a := newComponent(t, issueFor(t, ca, idA), bundle(ca))
	b := newComponent(t, issueFor(t, ca, idB), bundle(ca))

	r := handshake(t, a.src.ServerConfig(AuthorizeIDs(idB)), b.src.ClientConfig(AuthorizeIDs(idA)))
	if !ok(r) {
		t.Fatalf("handshake failed: server=%v client=%v", r.serverErr, r.clientErr)
	}
	if got, _ := PeerID(&r.server); got != idB {
		t.Errorf("server sees %v, want %v", got, idB)
	}
	if got, _ := PeerID(&r.client); got != idA {
		t.Errorf("client sees %v, want %v", got, idA)
	}
	if id, _ := a.src.ID(); id != idA {
		t.Errorf("Source.ID = %v", id)
	}
	// These test certificates carry no pod identity extension.
	if _, err := PeerPodIdentity(&r.server); err == nil {
		t.Error("PeerPodIdentity succeeded without the extension")
	}
}

func TestPeerPodIdentity(t *testing.T) {
	ca := newCA(t, "ca")
	ext, err := boxex509.ComponentPodIdentity{Namespace: "boxe-system", ServiceAccountName: "b", ServiceAccountUID: "sa",
		PodName: "b-1", PodUID: "pu", NodeName: "boxe-worker2", NodeUID: "nu"}.Extension()
	if err != nil {
		t.Fatal(err)
	}
	a := newComponent(t, issueFor(t, ca, idA), bundle(ca))
	b := newComponent(t, issue(t, ca, leafOpts{uris: []*url.URL{idB.URL()}, exts: []pkix.Extension{ext}}), bundle(ca))
	r := handshake(t, a.src.ServerConfig(AuthorizeIDs(idB)), b.src.ClientConfig(AuthorizeIDs(idA)))
	if !ok(r) {
		t.Fatal(r.serverErr, r.clientErr, r.readErr)
	}
	p, err := PeerPodIdentity(&r.server)
	if err != nil || p.NodeName != "boxe-worker2" || p.NodeUID != "nu" {
		t.Fatalf("PeerPodIdentity = %+v, %v", p, err)
	}
}

func TestUnauthorizedPeerRefused(t *testing.T) {
	ca := newCA(t, "ca")
	a := newComponent(t, issueFor(t, ca, idA), bundle(ca))
	c := newComponent(t, issueFor(t, ca, idC), bundle(ca))

	// C as client: A's server refuses.
	r := handshake(t, a.src.ServerConfig(AuthorizeIDs(idB)), c.src.ClientConfig(AuthorizeIDs(idA)))
	if r.serverErr == nil || !strings.Contains(r.serverErr.Error(), "not authorized") {
		t.Fatalf("server accepted %v: %v", idC, r.serverErr)
	}
	// C as server: A's client refuses.
	r = handshake(t, c.src.ServerConfig(AuthorizeMatch(func(spiffeid.ID) bool { return true })), a.src.ClientConfig(AuthorizeIDs(idB)))
	if r.clientErr == nil || !strings.Contains(r.clientErr.Error(), "not authorized") {
		t.Fatalf("client accepted %v: %v", idC, r.clientErr)
	}
}

func TestAuthorizeMatch(t *testing.T) {
	inSystem := AuthorizeMatch(func(id spiffeid.ID) bool {
		return id.TrustDomain == "boxe.local" && strings.HasPrefix(id.Path, "/ns/boxe-system/")
	})
	if inSystem(idA) != nil || inSystem(idB) != nil {
		t.Error("boxe-system IDs refused")
	}
	if inSystem(idC) == nil {
		t.Error("other namespace allowed")
	}
}

func TestUntrustedCARefused(t *testing.T) {
	ca, rogue := newCA(t, "ca"), newCA(t, "rogue")
	a := newComponent(t, issueFor(t, ca, idA), bundle(ca))
	// The rogue component trusts our CA, so only A's check stands in its way.
	m := newComponent(t, issueFor(t, rogue, idB), bundle(ca, rogue))

	r := handshake(t, a.src.ServerConfig(AuthorizeIDs(idB)), m.src.ClientConfig(AuthorizeIDs(idA)))
	if r.serverErr == nil || !strings.Contains(r.serverErr.Error(), "unknown authority") {
		t.Fatalf("server accepted a certificate from an untrusted CA: %v", r.serverErr)
	}
	r = handshake(t, m.src.ServerConfig(AuthorizeIDs(idA)), a.src.ClientConfig(AuthorizeIDs(idB)))
	if r.clientErr == nil || !strings.Contains(r.clientErr.Error(), "unknown authority") {
		t.Fatalf("client accepted a certificate from an untrusted CA: %v", r.clientErr)
	}
}

func TestVerifyRejects(t *testing.T) {
	ca := newCA(t, "ca")
	roots := ca.Roots()
	// leaf is the chain a peer presents: the leaf and the intermediate.
	leaf := func(b []byte) []*x509.Certificate {
		c, err := ParseCredentialBundle(b)
		if err != nil {
			t.Fatal(err)
		}
		chain := []*x509.Certificate{c.Leaf}
		for _, der := range c.Certificate[1:] {
			ic, err := x509.ParseCertificate(der)
			if err != nil {
				t.Fatal(err)
			}
			chain = append(chain, ic)
		}
		if len(chain) != 2 {
			t.Fatalf("credential bundle chain of %d certificates", len(chain))
		}
		return chain
	}
	now := time.Now()
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	for name, chain := range map[string][]*x509.Certificate{
		"no URI":               leaf(issue(t, ca, leafOpts{})),
		"two URIs":             leaf(issue(t, ca, leafOpts{uris: []*url.URL{idA.URL(), idB.URL()}})),
		"not SPIFFE":           leaf(issue(t, ca, leafOpts{uris: []*url.URL{{Scheme: "https", Host: "boxe.local", Path: "/a"}}})),
		"expired":              leaf(issue(t, ca, leafOpts{uris: []*url.URL{idA.URL()}, notBefore: now.Add(-2 * time.Hour), notAfter: now.Add(-time.Hour)})),
		"not yet":              leaf(issue(t, ca, leafOpts{uris: []*url.URL{idA.URL()}, notBefore: now.Add(time.Hour), notAfter: now.Add(2 * time.Hour)})),
		"empty":                nil,
		"P-384 key":            leaf(issue(t, ca, leafOpts{uris: []*url.URL{idA.URL()}, key: p384})),
		"RSA key":              leaf(issue(t, ca, leafOpts{uris: []*url.URL{idA.URL()}, key: rsaKey})),
		"root as leaf":         {ca.Root},
		"intermediate as leaf": {ca.Certificate},
		"no intermediate":      leaf(issueFor(t, ca, idA))[:1],
	} {
		if id, err := Verify(chain, roots, x509.ExtKeyUsageClientAuth, now); err == nil {
			t.Errorf("%s: verified as %v", name, id)
		}
	}
	if _, err := Verify(leaf(issueFor(t, ca, idA)), roots, x509.ExtKeyUsageClientAuth, now); err != nil {
		t.Errorf("valid chain: %v", err)
	}
	_, edKey, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := Verify(leaf(issue(t, ca, leafOpts{uris: []*url.URL{idA.URL()}, key: edKey})), roots, x509.ExtKeyUsageClientAuth, now); err != nil {
		t.Errorf("Ed25519 leaf: %v", err)
	}
}

func TestRotationWithoutRestart(t *testing.T) {
	ca := newCA(t, "ca")
	var rotations []*big.Int
	dir := t.TempDir()
	credPath, ctPath := filepath.Join(dir, "cred.pem"), filepath.Join(dir, "ca.pem")
	writeAtomic(t, credPath, issueFor(t, ca, idA))
	writeAtomic(t, ctPath, bundle(ca))
	now := time.Now()
	clock := func() time.Time { return now }
	a, err := NewSource(credPath, ctPath, WithRefreshInterval(5*time.Second), withClock(clock),
		WithOnRotate(func(l *x509.Certificate) { rotations = append(rotations, l.SerialNumber) }))
	if err != nil {
		t.Fatal(err)
	}
	b := newComponent(t, issueFor(t, ca, idB), bundle(ca))
	serverCfg := a.ServerConfig(AuthorizeIDs(idB))
	clientCfg := b.src.ClientConfig(AuthorizeIDs(idA))

	r := handshake(t, serverCfg, clientCfg)
	if !ok(r) {
		t.Fatal(r.serverErr, r.clientErr)
	}
	first := r.client.PeerCertificates[0].SerialNumber

	writeAtomic(t, credPath, issueFor(t, ca, idA))
	// Within the refresh interval the old certificate is still served.
	r = handshake(t, serverCfg, clientCfg)
	if !ok(r) || r.client.PeerCertificates[0].SerialNumber.Cmp(first) != 0 {
		t.Fatalf("certificate changed before the refresh interval: %v %v", r.serverErr, r.clientErr)
	}
	now = now.Add(5 * time.Second)
	r = handshake(t, serverCfg, clientCfg)
	if !ok(r) {
		t.Fatal(r.serverErr, r.clientErr)
	}
	second := r.client.PeerCertificates[0].SerialNumber
	if second.Cmp(first) == 0 {
		t.Fatal("rotated certificate not picked up")
	}
	if len(rotations) != 2 || rotations[1].Cmp(second) != 0 {
		t.Fatalf("OnRotate calls = %v", rotations)
	}

	// A broken rewrite keeps the last good certificate.
	writeAtomic(t, credPath, []byte("not pem"))
	now = now.Add(5 * time.Second)
	r = handshake(t, serverCfg, clientCfg)
	if !ok(r) || r.client.PeerCertificates[0].SerialNumber.Cmp(second) != 0 {
		t.Fatalf("broken file not ignored: %v %v", r.serverErr, r.clientErr)
	}
}

func TestCARotation(t *testing.T) {
	oldCA, newCA_ := newCA(t, "old"), newCA(t, "new")
	a := newComponent(t, issueFor(t, oldCA, idA), bundle(oldCA))
	b := newComponent(t, issueFor(t, oldCA, idB), bundle(oldCA))
	serverCfg := a.src.ServerConfig(AuthorizeIDs(idB))
	clientCfg := b.src.ClientConfig(AuthorizeIDs(idA))

	// Publish the new root next to the old one, then move B to the new CA.
	writeAtomic(t, a.ctPath, bundle(oldCA, newCA_))
	writeAtomic(t, b.ctPath, bundle(oldCA, newCA_))
	writeAtomic(t, b.credPath, issueFor(t, newCA_, idB))
	if r := handshake(t, serverCfg, clientCfg); !ok(r) {
		t.Fatalf("mixed CAs during rotation: %v %v", r.serverErr, r.clientErr)
	}

	// Retire the old root: A, still on the old CA, is now refused by B.
	writeAtomic(t, b.ctPath, bundle(newCA_))
	if r := handshake(t, serverCfg, clientCfg); r.clientErr == nil {
		t.Fatal("certificate from a retired root accepted")
	}
}

func TestNewSourceRequiresValidFiles(t *testing.T) {
	ca := newCA(t, "ca")
	dir := t.TempDir()
	good, trust := filepath.Join(dir, "good"), filepath.Join(dir, "ca")
	writeAtomic(t, good, issueFor(t, ca, idA))
	writeAtomic(t, trust, bundle(ca))
	empty := filepath.Join(dir, "empty")
	writeAtomic(t, empty, nil)
	keyOnly := filepath.Join(dir, "keyonly")
	writeAtomic(t, keyOnly, []byte(strings.SplitAfter(string(issueFor(t, ca, idA)), "-----END PRIVATE KEY-----\n")[0]))
	for _, c := range [][2]string{{filepath.Join(dir, "missing"), trust}, {good, filepath.Join(dir, "missing")}, {good, empty}, {empty, trust}, {keyOnly, trust}} {
		if _, err := NewSource(c[0], c[1]); err == nil {
			t.Errorf("NewSource(%s, %s) succeeded", c[0], c[1])
		}
	}
}

func TestBundleReloads(t *testing.T) {
	a, b := newCA(t, "a"), newCA(t, "b")
	path := filepath.Join(t.TempDir(), "sandbox-ca.pem")
	if _, err := NewBundle(path, 0); err == nil {
		t.Fatal("missing bundle accepted")
	}
	writeAtomic(t, path, []byte("not pem"))
	if _, err := NewBundle(path, 0); err == nil {
		t.Fatal("bundle with no certificate accepted")
	}
	writeAtomic(t, path, bundle(a))
	bd, err := NewBundle(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	has := func(ca *localca.CA) bool {
		_, err := ca.Root.Verify(x509.VerifyOptions{Roots: bd.Roots()})
		return err == nil
	}
	if !has(a) || has(b) {
		t.Fatal("first bundle")
	}
	writeAtomic(t, path, bundle(b))
	if has(a) || !has(b) {
		t.Fatal("bundle not reloaded")
	}
	// A broken rewrite keeps the last good roots.
	writeAtomic(t, path, []byte("garbage"))
	if !has(b) {
		t.Fatal("broken bundle replaced the good one")
	}
}

func TestSourceCertificateAndRoots(t *testing.T) {
	ca := newCA(t, "c")
	c := newComponent(t, issueFor(t, ca, spiffeid.MustComponent("boxe.local", "boxe-system", "boxe-node")), bundle(ca))
	if c.src.Certificate() == nil || c.src.Certificate().Leaf == nil {
		t.Fatal("no certificate")
	}
	if _, err := ca.Root.Verify(x509.VerifyOptions{Roots: c.src.Roots()}); err != nil {
		t.Fatalf("roots: %v", err)
	}
}
