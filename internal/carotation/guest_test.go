package carotation

import (
	"context"
	"encoding/pem"
	"strings"
	"testing"
	"time"

	certsv1 "k8s.io/api/certificates/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/samueltorres/boxe/internal/sandboxrender"
)

func publicBundle(t *testing.T, name string, n int) *certsv1.ClusterTrustBundle {
	t.Helper()
	var b strings.Builder
	for range n {
		_ = pem.Encode(&b, &pem.Block{Type: "CERTIFICATE", Bytes: newCA(t, "pub", time.Hour).RootCertificate.Raw})
	}
	return &certsv1.ClusterTrustBundle{ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec: certsv1.ClusterTrustBundleSpec{SignerName: PublicRootsSigner, TrustBundle: b.String()}}
}

func guestRoots(t *testing.T, cs kubernetes.Interface) (int, bool) {
	t.Helper()
	b, err := cs.CertificatesV1().ClusterTrustBundles().Get(context.Background(), GuestTrustBundle, metav1.GetOptions{})
	if err != nil {
		return 0, false
	}
	if b.Spec.SignerName != GuestSigner {
		t.Fatalf("Guest bundle signer %s", b.Spec.SignerName)
	}
	return len(certificates(b.Spec.TrustBundle)), true
}

func mitmSpec() Spec {
	s := spec("egress-mitm")
	s.Guest = true
	return s
}

// Every public-roots bundle plus the interception roots, each once; a new
// interception root is in the Guest bundle when it is added.
func TestGuestBundleJoinsPublicAndInterceptionRoots(t *testing.T) {
	ctx := context.Background()
	s := mitmSpec()
	a, b := newCA(t, "a", 24*time.Hour), newCA(t, "b", 24*time.Hour)
	cs := fake.NewClientset(sourceSecret(t, s.SourceSecret, a), publicBundle(t, "boxe.dev:public-roots:mozilla", 3), publicBundle(t, "boxe.dev:public-roots:corp", 1))
	t0 := time.Now()
	if err := Step(ctx, cs, ns, s, t0, quiet); err != nil {
		t.Fatal(err)
	}
	if n, ok := guestRoots(t, cs); !ok || n != 3+1+1 {
		t.Fatalf("Guest bundle %d roots (%v), want 3 + 1 public + 1 interception", n, ok)
	}
	if err := Step(ctx, cs, ns, s, t0.Add(time.Minute), quiet); err != nil {
		t.Fatal(err)
	}
	if n, _ := guestRoots(t, cs); n != 5 {
		t.Fatalf("a run with no change duplicated roots: %d", n)
	}
	_, _ = cs.CoreV1().Secrets(ns).Update(ctx, sourceSecret(t, s.SourceSecret, b), metav1.UpdateOptions{})
	if err := Step(ctx, cs, ns, s, t0.Add(2*time.Minute), quiet); err != nil {
		t.Fatal(err)
	}
	if n, _ := guestRoots(t, cs); n != 6 {
		t.Fatalf("after the add: %d roots, want the new interception root too", n)
	}
}

// Fail closed on the public roots: without them no Guest bundle is created,
// an existing one keeps its certificates and still gains the interception
// roots, the run fails, and the interception pool advances anyway.
func TestGuestBundleWithoutPublicRoots(t *testing.T) {
	ctx := context.Background()
	s := mitmSpec()
	a, b := newCA(t, "a", 24*time.Hour), newCA(t, "b", 24*time.Hour)
	t0 := time.Now()

	cs := fake.NewClientset(sourceSecret(t, s.SourceSecret, a))
	if err := Step(ctx, cs, ns, s, t0, quiet); err == nil || !strings.Contains(err.Error(), "not created") {
		t.Fatalf("no public roots, no Guest bundle: %v", err)
	}
	if _, ok := guestRoots(t, cs); ok {
		t.Fatal("a Guest bundle was created without public roots")
	}
	if p := readPool(t, cs, s); len(p.CAs) != 1 {
		t.Fatal("the interception pool waited on the public roots")
	}

	pub := publicBundle(t, "boxe.dev:public-roots:mozilla", 2)
	cs = fake.NewClientset(sourceSecret(t, s.SourceSecret, a), pub)
	if err := Step(ctx, cs, ns, s, t0, quiet); err != nil {
		t.Fatal(err)
	}
	_ = cs.CertificatesV1().ClusterTrustBundles().Delete(ctx, pub.Name, metav1.DeleteOptions{})
	_, _ = cs.CoreV1().Secrets(ns).Update(ctx, sourceSecret(t, s.SourceSecret, b), metav1.UpdateOptions{})
	if err := Step(ctx, cs, ns, s, t0.Add(time.Minute), quiet); err == nil || !strings.Contains(err.Error(), "kept") {
		t.Fatalf("public roots gone: %v, want the run to fail", err)
	}
	if n, _ := guestRoots(t, cs); n != 2+2 {
		t.Fatalf("Guest bundle %d roots, want the 2 public ones kept and both interception roots", n)
	}
	if p := readPool(t, cs, s); len(p.CAs) != 2 {
		t.Fatalf("the interception pool did not advance: %v", ids(p))
	}
}

func TestGuestSignerMatchesTheRenderer(t *testing.T) {
	if GuestSigner != sandboxrender.SignerGuestTrust || PublicRootsSigner != sandboxrender.SignerPublicRoots {
		t.Fatalf("%s %s vs the renderer's %s %s", GuestSigner, PublicRootsSigner, sandboxrender.SignerGuestTrust, sandboxrender.SignerPublicRoots)
	}
	if !Known["egress-mitm"].Guest {
		t.Fatal("the interception CA does not feed the Guest bundle")
	}
}
