package localca

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

func mustRoot(t *testing.T, validity time.Duration, constrainTo string) *Root {
	t.Helper()
	r, err := NewRoot("test", KeyTypeECDSAP256, validity, constrainTo)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func mustIntermediate(t *testing.T, r *Root, validity time.Duration) *CA {
	t.Helper()
	ca, err := r.NewIntermediate("test", KeyTypeECDSAP256, validity)
	if err != nil {
		t.Fatal(err)
	}
	return ca
}

func leafTemplate(notAfter time.Time, dns ...string) *x509.Certificate {
	return &x509.Certificate{
		SerialNumber: big.NewInt(7),
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     notAfter,
		DNSNames:     dns,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
}

func mint(t *testing.T, ca *CA, tmpl *x509.Certificate) []*x509.Certificate {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ders, err := ca.CreateCertificate(tmpl, &k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	var chain []*x509.Certificate
	for _, d := range ders {
		c, err := x509.ParseCertificate(d)
		if err != nil {
			t.Fatal(err)
		}
		chain = append(chain, c)
	}
	return chain
}

func verify(chain []*x509.Certificate, roots ...*x509.Certificate) error {
	rp := x509.NewCertPool()
	for _, r := range roots {
		rp.AddCert(r)
	}
	inter := x509.NewCertPool()
	for _, c := range chain[1:] {
		inter.AddCert(c)
	}
	_, err := chain[0].Verify(x509.VerifyOptions{Roots: rp, Intermediates: inter, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	return err
}

// A leaf is served with the intermediate and verifies against the root
// alone; the leaf alone, or the intermediate as a root, is not what
// verifiers hold.
func TestChainVerifiesAgainstRootOnly(t *testing.T) {
	r := mustRoot(t, 24*time.Hour, "")
	ca := mustIntermediate(t, r, time.Hour)
	chain := mint(t, ca, leafTemplate(time.Now().Add(10*time.Minute), "a.example"))
	if len(chain) != 2 || !chain[1].Equal(ca.Certificate) {
		t.Fatalf("chain is %d certificates, want leaf and intermediate", len(chain))
	}
	for _, c := range chain {
		if c.Equal(r.Certificate) {
			t.Fatal("the chain carries the root")
		}
	}
	if err := verify(chain, r.Certificate); err != nil {
		t.Fatalf("chain does not verify against the root: %v", err)
	}
	if err := verify(chain[:1], r.Certificate); err == nil {
		t.Fatal("a leaf without its intermediate verified")
	}
	other := mustRoot(t, 24*time.Hour, "")
	if err := verify(chain, other.Certificate); err == nil {
		t.Fatal("chain verified against another root")
	}
}

// A leaf never outlives its intermediate: CreateCertificate refuses a
// template past NotAfter.
func TestLeafCappedAtIntermediate(t *testing.T) {
	r := mustRoot(t, 24*time.Hour, "")
	ca := mustIntermediate(t, r, 30*time.Minute)
	if !ca.NotAfter().Equal(ca.Certificate.NotAfter) {
		t.Fatalf("NotAfter %s, intermediate %s", ca.NotAfter(), ca.Certificate.NotAfter)
	}
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if _, err := ca.CreateCertificate(leafTemplate(ca.NotAfter().Add(time.Second)), &k.PublicKey); err == nil {
		t.Fatal("a leaf outliving its intermediate was signed")
	}
	if _, err := ca.CreateCertificate(leafTemplate(ca.NotAfter()), &k.PublicKey); err != nil {
		t.Fatalf("a leaf ending with its intermediate: %v", err)
	}
}

// cert-manager renews a root with rotationPolicy Never: same key and
// subject. Chains issued under either certificate verify against the other,
// so publishing the renewed root breaks no live certificate.
func TestRootRenewedWithSameKey(t *testing.T) {
	old := mustRoot(t, 24*time.Hour, "")
	before := mustIntermediate(t, old, time.Hour)
	oldChain := mint(t, before, leafTemplate(time.Now().Add(10*time.Minute), "a.example"))

	renewed, err := old.Renew(48 * time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if renewed.Certificate.Equal(old.Certificate) || renewed.Certificate.SerialNumber.Cmp(old.Certificate.SerialNumber) == 0 {
		t.Fatal("renewal did not produce a new certificate")
	}
	after := mustIntermediate(t, renewed, time.Hour)
	newChain := mint(t, after, leafTemplate(time.Now().Add(10*time.Minute), "a.example"))

	for name, c := range map[string]struct {
		chain []*x509.Certificate
		root  *x509.Certificate
	}{
		"old chain, renewed root": {oldChain, renewed.Certificate},
		"new chain, old root":     {newChain, old.Certificate},
	} {
		if err := verify(c.chain, c.root); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The signer accepts the intermediate with either root in ca.crt.
	crt, key, _, _ := before.PEM()
	if _, err := parse(crt, key, RootPEM(renewed.Certificate), time.Now()); err != nil {
		t.Fatalf("intermediate with the renewed root: %v", err)
	}
	// A root with a new key is a different trust anchor.
	rekeyed := mustRoot(t, 24*time.Hour, "")
	if err := verify(oldChain, rekeyed.Certificate); err == nil {
		t.Fatal("old chain verified against a re-keyed root")
	}
}

func TestNameConstraints(t *testing.T) {
	r := mustRoot(t, 24*time.Hour, "sandboxes.internal")
	ca := mustIntermediate(t, r, time.Hour)
	if !nameConstrainedTo(ca.Root, "sandboxes.internal") || nameConstrainedTo(ca.Root, "other.internal") {
		t.Fatal("constraints not reported as set")
	}
	if !nameConstrainedTo(ca.Certificate, "sandboxes.internal") {
		t.Fatal("the intermediate does not carry the root's constraints")
	}
	in := mint(t, ca, leafTemplate(time.Now().Add(10*time.Minute), "8080-a.ns.sandboxes.internal"))
	if err := verify(in, r.Certificate); err != nil {
		t.Fatalf("in-domain leaf: %v", err)
	}
	out := mint(t, ca, leafTemplate(time.Now().Add(10*time.Minute), "bank.example"))
	if err := verify(out, r.Certificate); err == nil {
		t.Fatal("an out-of-domain leaf verified")
	}

	// An intermediate issued from a Root that does not record the
	// constraint carries none of its own.
	unconstrainedInter := &Root{Certificate: r.Certificate, Key: r.Key}
	ca2 := mustIntermediate(t, unconstrainedInter, time.Hour)
	if nameConstrainedTo(ca2.Certificate, "sandboxes.internal") {
		t.Fatal("an unconstrained intermediate reported constrained")
	}
	plain := mustIntermediate(t, mustRoot(t, 24*time.Hour, ""), time.Hour)
	if nameConstrainedTo(plain.Root, "sandboxes.internal") {
		t.Fatal("an unconstrained CA reported constrained")
	}
	if err := CheckRoot(plain.Root, "sandboxes.internal", time.Now()); err == nil {
		t.Fatal("CheckRoot accepted an unconstrained root")
	}
	if err := CheckRoot(r.Certificate, "sandboxes.internal", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := CheckRoot(r.Certificate, "other.internal", time.Now()); err == nil {
		t.Fatal("CheckRoot accepted a root constrained to another domain")
	}
}

func TestParseRefuses(t *testing.T) {
	r := mustRoot(t, 24*time.Hour, "")
	ca := mustIntermediate(t, r, time.Hour)
	crt, key, root, err := ca.PEM()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parse(crt, key, root, time.Now()); err != nil {
		t.Fatalf("valid CA refused: %v", err)
	}
	other := mustIntermediate(t, r, time.Hour)
	_, otherKey, _, _ := other.PEM()
	rootCrt, rootKey, _, _ := (&CA{Certificate: r.Certificate, Key: r.Key, Root: r.Certificate}).PEM()
	stranger := mustRoot(t, 24*time.Hour, "")
	leafOnly := mint(t, ca, leafTemplate(time.Now().Add(10*time.Minute), "a.example"))
	for name, c := range map[string]struct {
		crt, key, root []byte
		now            time.Time
		want           string
	}{
		"key of another intermediate": {crt, otherKey, root, time.Now(), "does not match"},
		"the root as signer":          {rootCrt, rootKey, root, time.Now(), "never a root"},
		"ca.crt is another root":      {crt, key, RootPEM(stranger.Certificate), time.Now(), "signed the intermediate"},
		"a leaf as signer":            {RootPEM(leafOnly[0]), key, root, time.Now(), "not a CA"},
		"expired intermediate":        {crt, key, root, ca.Certificate.NotAfter.Add(time.Second), "not valid now"},
		"no certificate":              {nil, key, root, time.Now(), "no PEM certificate"},
		"no key":                      {crt, nil, root, time.Now(), "no PEM private key"},
	} {
		if _, err := parse(c.crt, c.key, c.root, c.now); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err %v, want %q", name, err, c.want)
		}
	}
}

// DirSource keeps the last valid CA while the mounted files are missing or
// inconsistent, and picks up a renewed intermediate.
func TestDirSource(t *testing.T) {
	dir := t.TempDir()
	write := func(ca *CA, keyOf *CA) {
		crt, _, root, _ := ca.PEM()
		_, key, _, _ := keyOf.PEM()
		for n, b := range map[string][]byte{"tls.crt": crt, "tls.key": key, "ca.crt": root} {
			if err := os.WriteFile(filepath.Join(dir, n), b, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	d := &DirSource{Dir: dir}
	if err := d.Reload(); err == nil || d.Current() != nil {
		t.Fatal("empty directory loaded")
	}
	r := mustRoot(t, 24*time.Hour, "")
	first := mustIntermediate(t, r, time.Hour)
	write(first, first)
	if err := d.Reload(); err != nil || d.Current() == nil || !d.Current().Certificate.Equal(first.Certificate) {
		t.Fatalf("first load: %v", err)
	}
	second := mustIntermediate(t, r, time.Hour)
	write(second, first) // the kubelet caught between two versions
	if err := d.Reload(); err == nil {
		t.Fatal("mismatched key loaded")
	}
	if !d.Current().Certificate.Equal(first.Certificate) {
		t.Fatal("the last valid CA was dropped")
	}
	write(second, second)
	if err := d.Reload(); err != nil || !d.Current().Certificate.Equal(second.Certificate) {
		t.Fatalf("renewed intermediate not loaded: %v", err)
	}
}

// ParseChain skips an expired root in ca.crt when a valid renewed root with
// the same key and subject follows it.
func TestParseChainSkipsExpiredRootForRenewedRoot(t *testing.T) {
	old := mustRoot(t, 2*time.Hour, "")
	renewed, err := old.Renew(24 * time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	inter := mustIntermediate(t, renewed, 10*time.Hour)
	crt, _, _, err := inter.PEM()
	if err != nil {
		t.Fatal(err)
	}
	bundle := append(RootPEM(old.Certificate), RootPEM(renewed.Certificate)...)
	at := old.Certificate.NotAfter.Add(time.Minute)
	_, gotRoot, err := ParseChain(crt, bundle, at)
	if err != nil {
		t.Fatalf("ParseChain with expired root first: %v", err)
	}
	if !gotRoot.Equal(renewed.Certificate) {
		t.Fatal("ParseChain did not select the valid renewed root")
	}
}

// SecretWatcher retries shortly after NotBefore when a newly issued
// intermediate arrives with bounded clock skew rather than waiting for the
// 10-minute informer resync.
func TestSecretWatcherRetriesBoundedNotBeforeSkew(t *testing.T) {
	r := mustRoot(t, 24*time.Hour, "")
	inter := mustIntermediate(t, r, time.Hour)
	crt, key, root, err := inter.PEM()
	if err != nil {
		t.Fatal(err)
	}
	sec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "test-ca", Namespace: "boxe-system", ResourceVersion: "1"},
		Data:       map[string][]byte{corev1.TLSCertKey: crt, corev1.TLSPrivateKeyKey: key, corev1.ServiceAccountRootCAKey: root},
	}
	cs := fake.NewSimpleClientset(sec)
	w := NewSecretWatcher(cs, "boxe-system", "test-ca")
	// Simulate a node clock 50ms behind the intermediate's NotBefore at first.
	start := time.Now()
	w.now = func() time.Time {
		return inter.Certificate.NotBefore.Add(-50 * time.Millisecond).Add(time.Since(start))
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go w.Run(ctx)

	select {
	case <-w.Changed():
	case <-time.After(3 * time.Second):
		t.Fatal("SecretWatcher did not load intermediate once NotBefore passed")
	}
	if got := w.Current(); got == nil || !got.Certificate.Equal(inter.Certificate) {
		t.Fatalf("Current = %v, want loaded intermediate", got)
	}
}
