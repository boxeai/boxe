package capublish

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	certsv1 "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/boxeai/boxe/internal/identity"
	"github.com/boxeai/boxe/internal/localca"
	"github.com/boxeai/boxe/internal/podcert"
	"github.com/boxeai/boxe/internal/sandboxrender"
)

const (
	ns     = "boxe-system"
	domain = "sandboxes.internal"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

// secret is the intermediate's Secret as cert-manager writes it.
func secret(t *testing.T, name string, ca *localca.CA) *corev1.Secret {
	t.Helper()
	crt, key, root, err := ca.PEM()
	if err != nil {
		t.Fatal(err)
	}
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns},
		Type:       corev1.SecretTypeTLS,
		Data:       map[string][]byte{corev1.TLSCertKey: crt, corev1.TLSPrivateKeyKey: key, corev1.ServiceAccountRootCAKey: root},
	}
}

func newRoot(t *testing.T, constrainTo string) *localca.Root {
	t.Helper()
	r, err := localca.NewRoot("test", localca.KeyTypeECDSAP256, 48*time.Hour, constrainTo)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func intermediate(t *testing.T, r *localca.Root) *localca.CA {
	t.Helper()
	ca, err := r.NewIntermediate("test", localca.KeyTypeECDSAP256, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return ca
}

func bundle(t *testing.T, cs kubernetes.Interface, name string) (*certsv1.ClusterTrustBundle, bool) {
	t.Helper()
	b, err := cs.CertificatesV1().ClusterTrustBundles().Get(context.Background(), name, metav1.GetOptions{})
	if err != nil {
		return nil, false
	}
	return b, true
}

func publicBundle(t *testing.T, name string, n int) *certsv1.ClusterTrustBundle {
	t.Helper()
	var roots []byte
	for range n {
		roots = append(roots, localca.RootPEM(newRoot(t, "").Certificate)...)
	}
	return &certsv1.ClusterTrustBundle{ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec: certsv1.ClusterTrustBundleSpec{SignerName: PublicRootsSigner, TrustBundle: string(roots)}}
}

func config(cas ...CAConfig) *Config { return &Config{Namespace: ns, CAs: cas} }

// Each CA's bundle is its root alone, read from the intermediate's ca.crt,
// with its signer and labels; a second run writes nothing.
func TestPublishesRoots(t *testing.T) {
	ctx := context.Background()
	comp, ing := newRoot(t, ""), newRoot(t, domain)
	cs := fake.NewClientset(secret(t, "comp", intermediate(t, comp)), secret(t, "ing", intermediate(t, ing)))
	cfg := config(CAConfig{Name: "component-identity", Secret: "comp"}, CAConfig{Name: "ingress-serving", Secret: "ing", IngressDomain: domain})
	if err := Publish(ctx, cs, cfg, "", time.Now(), quiet); err != nil {
		t.Fatal(err)
	}
	for name, root := range map[string]*localca.Root{"component-identity": comp, "ingress-serving": ing} {
		b, ok := bundle(t, cs, Known[name].TrustBundle)
		if !ok || b.Spec.SignerName != Known[name].Signer || b.Spec.TrustBundle != string(localca.RootPEM(root.Certificate)) ||
			b.Labels["boxe.dev/trust-bundle"] != Known[name].BundleLabel {
			t.Fatalf("%s: bundle %+v", name, b)
		}
	}
	n := len(cs.Actions())
	if err := Publish(ctx, cs, cfg, "", time.Now(), quiet); err != nil {
		t.Fatal(err)
	}
	for _, a := range cs.Actions()[n:] {
		if a.GetVerb() != "get" {
			t.Fatalf("an unchanged run wrote: %s %s", a.GetVerb(), a.GetResource().Resource)
		}
	}
}

// A root renewed with the same key replaces the published one; a renewed
// intermediate changes nothing.
func TestRenewals(t *testing.T) {
	ctx := context.Background()
	r := newRoot(t, "")
	cs := fake.NewClientset(secret(t, "comp", intermediate(t, r)))
	cfg := config(CAConfig{Name: "component-identity", Secret: "comp"})
	if err := Publish(ctx, cs, cfg, "", time.Now(), quiet); err != nil {
		t.Fatal(err)
	}
	_, _ = cs.CoreV1().Secrets(ns).Update(ctx, secret(t, "comp", intermediate(t, r)), metav1.UpdateOptions{})
	n := len(cs.Actions())
	if err := Publish(ctx, cs, cfg, "", time.Now(), quiet); err != nil {
		t.Fatal(err)
	}
	for _, a := range cs.Actions()[n:] {
		if a.GetResource().Resource == "clustertrustbundles" && a.GetVerb() != "get" {
			t.Fatal("a renewed intermediate rewrote the bundle")
		}
	}
	renewed, err := r.Renew(96 * time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = cs.CoreV1().Secrets(ns).Update(ctx, secret(t, "comp", intermediate(t, renewed)), metav1.UpdateOptions{})
	if err := Publish(ctx, cs, cfg, "", time.Now(), quiet); err != nil {
		t.Fatal(err)
	}
	if b, _ := bundle(t, cs, Known["component-identity"].TrustBundle); b.Spec.TrustBundle != string(localca.RootPEM(renewed.Certificate)) {
		t.Fatal("the renewed root was not published")
	}
}

// Fail closed: a CA whose Secret is missing or whose root is unusable is
// not published, its bundle stays as it was, the other CAs still publish,
// and the run fails.
func TestRefusesUnusableRoots(t *testing.T) {
	ctx := context.Background()
	good := newRoot(t, "")
	unconstrained := newRoot(t, "")
	otherDomain := newRoot(t, "other.internal")
	expiring := intermediate(t, good)

	// A root that is not self-signed: an intermediate of good, presented in
	// ca.crt as the root of an intermediate it issued.
	mid := intermediate(t, good)
	sub, err := (&localca.Root{Certificate: mid.Certificate, Key: mid.Key}).NewIntermediate("sub", localca.KeyTypeECDSAP256, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	notSelfSigned := secret(t, "notroot", sub)

	for name, c := range map[string]struct {
		cfg  CAConfig
		objs []*corev1.Secret
		now  time.Time
		want string
	}{
		"missing Secret":                 {CAConfig{Name: "component-identity", Secret: "absent"}, nil, time.Now(), "waiting for cert-manager"},
		"unconstrained ingress root":     {CAConfig{Name: "ingress-serving", Secret: "ing", IngressDomain: domain}, []*corev1.Secret{secret(t, "ing", intermediate(t, unconstrained))}, time.Now(), "not name-constrained"},
		"ingress root of another domain": {CAConfig{Name: "ingress-serving", Secret: "ing", IngressDomain: domain}, []*corev1.Secret{secret(t, "ing", intermediate(t, otherDomain))}, time.Now(), "not name-constrained"},
		"expired":                        {CAConfig{Name: "component-identity", Secret: "comp"}, []*corev1.Secret{secret(t, "comp", expiring)}, expiring.Certificate.NotAfter.Add(time.Second), "not valid now"},
		"ca.crt is not the issuer": {CAConfig{Name: "component-identity", Secret: "comp"}, []*corev1.Secret{func() *corev1.Secret {
			s := secret(t, "comp", expiring)
			s.Data["ca.crt"] = localca.RootPEM(unconstrained.Certificate)
			return s
		}()}, time.Now(), "signed the intermediate"},
		"root not self-signed": {CAConfig{Name: "component-identity", Secret: "notroot"}, []*corev1.Secret{notSelfSigned}, time.Now(), "not self-signed"},
	} {
		t.Run(name, func(t *testing.T) {
			published := publicBundle(t, Known[c.cfg.Name].TrustBundle, 1)
			published.Spec.SignerName = Known[c.cfg.Name].Signer
			cs := fake.NewClientset(published, secret(t, "sbx", intermediate(t, good)))
			for _, s := range c.objs {
				_, _ = cs.CoreV1().Secrets(ns).Create(ctx, s, metav1.CreateOptions{})
			}
			cfg := config(c.cfg, CAConfig{Name: "sandbox-identity", Secret: "sbx"})
			err := Publish(ctx, cs, cfg, "", c.now, quiet)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err %v, want %q", err, c.want)
			}
			if b, _ := bundle(t, cs, Known[c.cfg.Name].TrustBundle); b.Spec.TrustBundle != published.Spec.TrustBundle {
				t.Fatal("the bundle of a refused CA was changed")
			}
			if _, ok := bundle(t, cs, Known["sandbox-identity"].TrustBundle); !ok && name != "expired" {
				t.Fatal("a refused CA stopped the others")
			}
		})
	}
}

// Every public-roots bundle plus the interception root, each once; a new
// interception root replaces the old one in the Guest bundle.
func TestGuestBundle(t *testing.T) {
	ctx := context.Background()
	a, b := newRoot(t, ""), newRoot(t, "")
	cs := fake.NewClientset(secret(t, "mitm", intermediate(t, a)), publicBundle(t, "boxe.dev:public-roots:mozilla", 3), publicBundle(t, "boxe.dev:public-roots:corp", 1))
	cfg := config(CAConfig{Name: "egress-mitm", Secret: "mitm"})
	if err := Publish(ctx, cs, cfg, "", time.Now(), quiet); err != nil {
		t.Fatal(err)
	}
	g, ok := bundle(t, cs, GuestTrustBundle)
	if !ok || g.Spec.SignerName != GuestSigner || len(certificates(g.Spec.TrustBundle)) != 3+1+1 ||
		!strings.Contains(g.Spec.TrustBundle, string(localca.RootPEM(a.Certificate))) {
		t.Fatalf("Guest bundle %v", g)
	}
	_, _ = cs.CoreV1().Secrets(ns).Update(ctx, secret(t, "mitm", intermediate(t, b)), metav1.UpdateOptions{})
	if err := Publish(ctx, cs, cfg, "", time.Now(), quiet); err != nil {
		t.Fatal(err)
	}
	g, _ = bundle(t, cs, GuestTrustBundle)
	if len(certificates(g.Spec.TrustBundle)) != 5 || !strings.Contains(g.Spec.TrustBundle, string(localca.RootPEM(b.Certificate))) ||
		strings.Contains(g.Spec.TrustBundle, string(localca.RootPEM(a.Certificate))) {
		t.Fatal("the re-keyed interception root did not replace the old one")
	}
}

// Fail closed on the public roots: without them no Guest bundle is created,
// an existing one keeps its certificates and gains the interception root,
// and the run fails.
func TestGuestBundleWithoutPublicRoots(t *testing.T) {
	ctx := context.Background()
	a, b := newRoot(t, ""), newRoot(t, "")
	cfg := config(CAConfig{Name: "egress-mitm", Secret: "mitm"})

	cs := fake.NewClientset(secret(t, "mitm", intermediate(t, a)))
	if err := Publish(ctx, cs, cfg, "", time.Now(), quiet); err == nil || !strings.Contains(err.Error(), "not created") {
		t.Fatalf("no public roots, no Guest bundle: %v", err)
	}
	if _, ok := bundle(t, cs, GuestTrustBundle); ok {
		t.Fatal("a Guest bundle was created without public roots")
	}
	if _, ok := bundle(t, cs, Known["egress-mitm"].TrustBundle); !ok {
		t.Fatal("the interception root waited on the public roots")
	}

	pub := publicBundle(t, "boxe.dev:public-roots:mozilla", 2)
	cs = fake.NewClientset(secret(t, "mitm", intermediate(t, a)), pub)
	if err := Publish(ctx, cs, cfg, "", time.Now(), quiet); err != nil {
		t.Fatal(err)
	}
	_ = cs.CertificatesV1().ClusterTrustBundles().Delete(ctx, pub.Name, metav1.DeleteOptions{})
	_, _ = cs.CoreV1().Secrets(ns).Update(ctx, secret(t, "mitm", intermediate(t, b)), metav1.UpdateOptions{})
	if err := Publish(ctx, cs, cfg, "", time.Now(), quiet); err == nil || !strings.Contains(err.Error(), "kept") {
		t.Fatalf("public roots gone: %v, want the run to fail", err)
	}
	g, _ := bundle(t, cs, GuestTrustBundle)
	if n := len(certificates(g.Spec.TrustBundle)); n != 2+2 {
		t.Fatalf("Guest bundle %d roots, want the 2 public ones and both interception roots kept", n)
	}
}

// When the interception CA cannot be published, the Guest bundle still
// follows the public roots with the interception root as last published.
func TestGuestBundleFollowsPublicRootsWhenMITMFails(t *testing.T) {
	ctx := context.Background()
	a := newRoot(t, "")
	cfg := config(CAConfig{Name: "egress-mitm", Secret: "mitm"})
	cs := fake.NewClientset(secret(t, "mitm", intermediate(t, a)), publicBundle(t, "boxe.dev:public-roots:mozilla", 1))
	if err := Publish(ctx, cs, cfg, "", time.Now(), quiet); err != nil {
		t.Fatal(err)
	}
	_ = cs.CoreV1().Secrets(ns).Delete(ctx, "mitm", metav1.DeleteOptions{})
	_, _ = cs.CertificatesV1().ClusterTrustBundles().Create(ctx, publicBundle(t, "boxe.dev:public-roots:corp", 1), metav1.CreateOptions{})
	if err := Publish(ctx, cs, cfg, "", time.Now(), quiet); err == nil {
		t.Fatal("a missing interception Secret passed")
	}
	g, _ := bundle(t, cs, GuestTrustBundle)
	if len(certificates(g.Spec.TrustBundle)) != 3 || !strings.Contains(g.Spec.TrustBundle, string(localca.RootPEM(a.Certificate))) {
		t.Fatal("the Guest bundle did not follow the public roots")
	}
}

func TestConfig(t *testing.T) {
	for name, c := range map[string]*Config{
		"unknown CA":        config(CAConfig{Name: "token-issuer", Secret: "s"}),
		"no ingress domain": config(CAConfig{Name: "ingress-serving", Secret: "s"}),
		"misplaced domain":  config(CAConfig{Name: "egress-mitm", Secret: "s", IngressDomain: domain}),
		"no Secret":         config(CAConfig{Name: "egress-mitm"}),
		"no namespace":      {CAs: []CAConfig{{Name: "egress-mitm", Secret: "s"}}},
		"listed twice":      config(CAConfig{Name: "egress-mitm", Secret: "s"}, CAConfig{Name: "egress-mitm", Secret: "t"}),
	} {
		if err := c.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := Publish(context.Background(), fake.NewClientset(), config(CAConfig{Name: "egress-mitm", Secret: "s"}), "component-identity", time.Now(), quiet); err == nil {
		t.Fatal("publishing an unconfigured CA passed")
	}
}

// Known matches the trust bundle and signer names the signers and the
// Sandbox renderer use.
func TestKnownMatchesTheSigners(t *testing.T) {
	for name, want := range map[string][2]string{
		"component-identity": {podcert.TrustBundleName, podcert.SignerName},
		"sandbox-identity":   {identity.TrustBundleName, identity.SignerName},
	} {
		if k := Known[name]; k.TrustBundle != want[0] || k.Signer != want[1] {
			t.Errorf("%s: %s %s, want %s %s", name, k.TrustBundle, k.Signer, want[0], want[1])
		}
	}
	if Known["egress-mitm"].Signer != sandboxrender.SignerEgressMITM || !Known["egress-mitm"].Guest {
		t.Errorf("egress-mitm: %+v", Known["egress-mitm"])
	}
	if GuestSigner != sandboxrender.SignerGuestTrust || PublicRootsSigner != sandboxrender.SignerPublicRoots {
		t.Fatalf("%s %s vs the renderer's %s %s", GuestSigner, PublicRootsSigner, sandboxrender.SignerGuestTrust, sandboxrender.SignerPublicRoots)
	}
}

// The configuration the chart renders (make render) loads and names every
// CA with the intermediate Secret the signers read.
func TestChartConfig(t *testing.T) {
	b, err := os.ReadFile("../../bin/chart/boxe/templates/boxe-ca.yaml")
	if err != nil {
		t.Fatalf("%v (run make render)", err)
	}
	_, rest, ok := strings.Cut(string(b), "config.json: |\n")
	if !ok {
		t.Fatal("no config.json in the rendered ConfigMap")
	}
	line, _, _ := strings.Cut(rest, "\n")
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(strings.TrimSpace(line)), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"component-identity": "boxe-component-ca-intermediate", "sandbox-identity": "boxe-sandbox-ca-intermediate",
		"ingress-serving": "boxe-ingress-serving-ca-intermediate", "egress-mitm": "boxe-egress-mitm-ca-intermediate",
	}
	if len(c.CAs) != len(Known) {
		t.Fatalf("%d CAs configured, want all %d", len(c.CAs), len(Known))
	}
	for _, ca := range c.CAs {
		if ca.Secret != want[ca.Name] {
			t.Errorf("%s: Secret %s, want %s", ca.Name, ca.Secret, want[ca.Name])
		}
	}
}
