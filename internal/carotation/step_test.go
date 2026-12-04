package carotation

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/samueltorres/boxe/internal/identity"
	"github.com/samueltorres/boxe/internal/localca"
	"github.com/samueltorres/boxe/internal/podcert"
	"github.com/samueltorres/boxe/internal/sandboxrender"
)

const ns = "boxe-system"

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

// sourceSecret is what cert-manager writes for ca: kubernetes.io/tls with
// the root in tls.crt and ca.crt and a PKCS#8 key.
func sourceSecret(t *testing.T, name string, ca *localca.CA) *corev1.Secret {
	t.Helper()
	key, err := x509.MarshalPKCS8PrivateKey(ca.SigningKey)
	if err != nil {
		t.Fatal(err)
	}
	crt := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.RootCertificate.Raw})
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns},
		Type:       corev1.SecretTypeTLS,
		Data: map[string][]byte{corev1.TLSCertKey: crt, "ca.crt": crt,
			corev1.TLSPrivateKeyKey: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})},
	}
}

func spec(name string) Spec {
	k := Known[name]
	s := Spec{Name: name, SourceSecret: name + "-source", PoolSecret: name + "-pool", TrustBundle: k.TrustBundle, Signer: k.Signer,
		Labels: map[string]string{"boxe.dev/trust-bundle": k.BundleLabel}, AgeIn: ageIn, AgeOut: ageOut}
	if k.ReportStale {
		s.ReportStale = k.Signer
	}
	return s
}

func readPool(t *testing.T, cs kubernetes.Interface, s Spec) *localca.Pool {
	t.Helper()
	sec, err := cs.CoreV1().Secrets(ns).Get(context.Background(), s.PoolSecret, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	p, err := localca.Unmarshal(sec.Data[localca.SecretKey])
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func bundleRoots(t *testing.T, cs kubernetes.Interface, s Spec) int {
	t.Helper()
	b, err := cs.CertificatesV1().ClusterTrustBundles().Get(context.Background(), s.TrustBundle, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if b.Spec.SignerName != s.Signer {
		t.Fatalf("bundle signer %s, want %s", b.Spec.SignerName, s.Signer)
	}
	return strings.Count(b.Spec.TrustBundle, "BEGIN CERTIFICATE")
}

func TestStepRotatesThroughTheSecrets(t *testing.T) {
	ctx := context.Background()
	s := spec("sandbox-identity")
	a, b := newCA(t, "x", 24*time.Hour), newCA(t, "x", 24*time.Hour)
	cs := fake.NewClientset(sourceSecret(t, s.SourceSecret, a))
	t0 := time.Now()

	if err := Step(ctx, cs, ns, s, t0, quiet); err != nil {
		t.Fatal(err)
	}
	p := readPool(t, cs, s)
	if len(p.CAs) != 1 || !strings.HasPrefix(p.ActiveForSigning, "sandbox-identity-") || bundleRoots(t, cs, s) != 1 {
		t.Fatalf("seed: pool %v active %s", ids(p), p.ActiveForSigning)
	}
	first := p.ActiveForSigning

	// cert-manager renews: a new key in place in the source Secret.
	if _, err := cs.CoreV1().Secrets(ns).Update(ctx, sourceSecret(t, s.SourceSecret, b), metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := Step(ctx, cs, ns, s, t0.Add(time.Minute), quiet); err != nil {
		t.Fatal(err)
	}
	p = readPool(t, cs, s)
	if p.ActiveForSigning != first || len(p.CAs) != 2 || bundleRoots(t, cs, s) != 2 {
		t.Fatalf("add: pool %v active %s, bundle %d roots", ids(p), p.ActiveForSigning, bundleRoots(t, cs, s))
	}
	if err := Step(ctx, cs, ns, s, t0.Add(time.Minute+ageIn), quiet); err != nil {
		t.Fatal(err)
	}
	p = readPool(t, cs, s)
	if p.ActiveForSigning == first || len(p.CAs) != 2 || bundleRoots(t, cs, s) != 2 {
		t.Fatalf("activate: pool %v active %s", ids(p), p.ActiveForSigning)
	}
	if err := Step(ctx, cs, ns, s, t0.Add(time.Minute+ageIn+ageOut), quiet); err != nil {
		t.Fatal(err)
	}
	p = readPool(t, cs, s)
	if len(p.CAs) != 1 || p.ActiveForSigning == first || bundleRoots(t, cs, s) != 1 {
		t.Fatalf("age out: pool %v active %s", ids(p), p.ActiveForSigning)
	}
}

// Fail closed: no source and no pool is an error and creates nothing; a
// source that is not a usable CA, or a pool that cannot be parsed, leaves
// the pool as it is.
func TestStepLeavesThePoolOnBadInput(t *testing.T) {
	ctx := context.Background()
	s := spec("component-identity")
	t0 := time.Now()

	cs := fake.NewClientset()
	if err := Step(ctx, cs, ns, s, t0, quiet); err == nil {
		t.Fatal("no source and no pool: no error")
	}
	if l, _ := cs.CoreV1().Secrets(ns).List(ctx, metav1.ListOptions{}); len(l.Items) != 0 {
		t.Fatal("created a Secret without a source")
	}

	a := newCA(t, "a", 24*time.Hour)
	cs = fake.NewClientset(sourceSecret(t, s.SourceSecret, a))
	if err := Step(ctx, cs, ns, s, t0, quiet); err != nil {
		t.Fatal(err)
	}
	want, _ := cs.CoreV1().Secrets(ns).Get(ctx, s.PoolSecret, metav1.GetOptions{})

	other := newCA(t, "b", 24*time.Hour)
	for name, mutate := range map[string]func(*corev1.Secret){
		"key of another CA": func(sec *corev1.Secret) {
			sec.Data[corev1.TLSPrivateKeyKey] = sourceSecret(t, "x", other).Data[corev1.TLSPrivateKeyKey]
		},
		"not PEM":     func(sec *corev1.Secret) { sec.Data[corev1.TLSCertKey] = []byte("junk") },
		"missing key": func(sec *corev1.Secret) { delete(sec.Data, corev1.TLSPrivateKeyKey) },
	} {
		t.Run(name, func(t *testing.T) {
			bad := sourceSecret(t, s.SourceSecret, newCA(t, "c", 24*time.Hour))
			mutate(bad)
			if _, err := cs.CoreV1().Secrets(ns).Update(ctx, bad, metav1.UpdateOptions{}); err != nil {
				t.Fatal(err)
			}
			if err := Step(ctx, cs, ns, s, t0.Add(time.Hour), quiet); err == nil {
				t.Fatal("bad source: no error")
			}
			got, _ := cs.CoreV1().Secrets(ns).Get(ctx, s.PoolSecret, metav1.GetOptions{})
			if string(got.Data[localca.SecretKey]) != string(want.Data[localca.SecretKey]) {
				t.Fatal("bad source changed the pool")
			}
		})
	}

	// A source Secret deleted after the pool exists: the pool is kept.
	_ = cs.CoreV1().Secrets(ns).Delete(ctx, s.SourceSecret, metav1.DeleteOptions{})
	if err := Step(ctx, cs, ns, s, t0.Add(time.Hour), quiet); err != nil {
		t.Fatalf("source gone, pool present: %v", err)
	}

	// An unparseable pool is never overwritten.
	broken := want.DeepCopy()
	broken.Data[localca.SecretKey] = []byte("{")
	if _, err := cs.CoreV1().Secrets(ns).Update(ctx, broken, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := cs.CoreV1().Secrets(ns).Create(ctx, sourceSecret(t, s.SourceSecret, other), metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := Step(ctx, cs, ns, s, t0.Add(time.Hour), quiet); err == nil {
		t.Fatal("broken pool: no error")
	}
	got, _ := cs.CoreV1().Secrets(ns).Get(ctx, s.PoolSecret, metav1.GetOptions{})
	if string(got.Data[localca.SecretKey]) != "{" {
		t.Fatal("broken pool overwritten")
	}
}

func TestStepRequiresTheNameConstraint(t *testing.T) {
	ctx := context.Background()
	s := spec("ingress-serving")
	s.ConstrainTo = "sandboxes.internal"
	plain := newCA(t, "p", 24*time.Hour)
	cs := fake.NewClientset(sourceSecret(t, s.SourceSecret, plain))
	if err := Step(ctx, cs, ns, s, time.Now(), quiet); err == nil || !strings.Contains(err.Error(), "name-constrained") {
		t.Fatalf("unconstrained root accepted: %v", err)
	}
	wrong, err := localca.GenerateConstrainedCA("w", localca.KeyTypeECDSAP256, 24*time.Hour, "other.internal")
	if err != nil {
		t.Fatal(err)
	}
	cs = fake.NewClientset(sourceSecret(t, s.SourceSecret, wrong))
	if err := Step(ctx, cs, ns, s, time.Now(), quiet); err == nil {
		t.Fatal("root constrained to another domain accepted")
	}
	right, err := localca.GenerateConstrainedCA("r", localca.KeyTypeECDSAP256, 24*time.Hour, "sandboxes.internal")
	if err != nil {
		t.Fatal(err)
	}
	cs = fake.NewClientset(sourceSecret(t, s.SourceSecret, right))
	if err := Step(ctx, cs, ns, s, time.Now(), quiet); err != nil {
		t.Fatal(err)
	}
}

// Pods that copied the Guest bundle before a new interception root was
// published get a Warning Event when it is added; others do not.
func TestStepReportsStaleGuestBundles(t *testing.T) {
	ctx := context.Background()
	s := spec("egress-mitm")
	a, b := newCA(t, "a", 24*time.Hour), newCA(t, "b", 24*time.Hour)
	t0 := time.Now()
	signer := s.Signer
	pod := func(name string, started time.Time, mounts bool) *corev1.Pod {
		p := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "team"},
			Status: corev1.PodStatus{Phase: corev1.PodRunning, StartTime: &metav1.Time{Time: started}}}
		if mounts {
			p.Spec.Volumes = []corev1.Volume{{Name: "trust", VolumeSource: corev1.VolumeSource{Projected: &corev1.ProjectedVolumeSource{
				Sources: []corev1.VolumeProjection{{ClusterTrustBundle: &corev1.ClusterTrustBundleProjection{SignerName: &signer}}}}}}}
		}
		return p
	}
	cs := fake.NewClientset(sourceSecret(t, s.SourceSecret, a),
		pod("old-guest", t0.Add(-time.Hour), true), pod("old-other", t0.Add(-time.Hour), false))
	if err := Step(ctx, cs, ns, s, t0, quiet); err != nil {
		t.Fatal(err)
	}
	if _, err := cs.CoreV1().Secrets(ns).Update(ctx, sourceSecret(t, s.SourceSecret, b), metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := cs.CoreV1().Pods("team").Create(ctx, pod("new-guest", t0.Add(time.Hour), true), metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := Step(ctx, cs, ns, s, t0.Add(30*time.Minute), quiet); err != nil {
		t.Fatal(err)
	}
	evs, err := cs.EventsV1().Events("team").List(ctx, metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs.Items) != 1 || evs.Items[0].Regarding.Name != "old-guest" || evs.Items[0].Type != corev1.EventTypeWarning ||
		evs.Items[0].Reason != StaleReason {
		t.Fatalf("events %+v; want one Warning on old-guest", evs.Items)
	}
}

// Known matches the trust bundle and signer names the signers and the
// Sandbox renderer use.
func TestKnownMatchesTheSigners(t *testing.T) {
	for name, want := range map[string][2]string{
		"component-identity": {podcert.TrustBundleName, podcert.SignerName},
		"sandbox-identity":   {identity.TrustBundleName, identity.SignerName},
		"token-issuer":       {identity.IssuerTrustBundleName, identity.IssuerSignerName},
	} {
		if k := Known[name]; k.TrustBundle != want[0] || k.Signer != want[1] {
			t.Errorf("%s: %s %s, want %s %s", name, k.TrustBundle, k.Signer, want[0], want[1])
		}
	}
	if Known["egress-mitm"].Signer != sandboxrender.SignerEgressMITM {
		t.Errorf("egress-mitm signer %s, want %s", Known["egress-mitm"].Signer, sandboxrender.SignerEgressMITM)
	}
}

func TestConfigSpecs(t *testing.T) {
	good := Config{Namespace: ns, CAs: []CAConfig{
		{Name: "egress-mitm", SourceSecret: "s", PoolSecret: "p", AgeIn: Duration(168 * time.Hour), AgeOut: Duration(time.Hour)},
		{Name: "ingress-serving", SourceSecret: "s2", PoolSecret: "p2", AgeIn: Duration(time.Hour), AgeOut: Duration(time.Hour), IngressDomain: "sandboxes.internal"},
	}}
	specs, err := good.Specs()
	if err != nil {
		t.Fatal(err)
	}
	if specs[0].ReportStale != sandboxrender.SignerEgressMITM || specs[1].ConstrainTo != "sandboxes.internal" {
		t.Fatalf("specs %+v", specs)
	}
	for name, c := range map[string]Config{
		"unknown CA":        {Namespace: ns, CAs: []CAConfig{{Name: "x", SourceSecret: "s", PoolSecret: "p", AgeOut: Duration(time.Hour)}}},
		"no ingress domain": {Namespace: ns, CAs: []CAConfig{{Name: "ingress-serving", SourceSecret: "s", PoolSecret: "p", AgeOut: Duration(time.Hour)}}},
		"same Secret":       {Namespace: ns, CAs: []CAConfig{{Name: "token-issuer", SourceSecret: "s", PoolSecret: "s", AgeOut: Duration(time.Hour)}}},
		"zero age-out":      {Namespace: ns, CAs: []CAConfig{{Name: "token-issuer", SourceSecret: "s", PoolSecret: "p"}}},
		"no namespace":      {CAs: []CAConfig{{Name: "token-issuer", SourceSecret: "s", PoolSecret: "p", AgeOut: Duration(time.Hour)}}},
		"listed twice":      {Namespace: ns, CAs: []CAConfig{{Name: "token-issuer", SourceSecret: "s", PoolSecret: "p", AgeOut: Duration(time.Hour)}, {Name: "token-issuer", SourceSecret: "s3", PoolSecret: "p3", AgeOut: Duration(time.Hour)}}},
	} {
		if _, err := c.Specs(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
