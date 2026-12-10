package capublish

import (
	"context"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/boxeai/boxe/internal/localca"
)

func eventually(t *testing.T, timeout time.Duration, desc string, fn func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if fn() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for: %s", desc)
}

// Watcher starts unready when Secrets/public-roots are missing, publishes as
// soon as they arrive, follows public-root updates and bundle drift, and goes
// unready (keeping Guest roots) if public roots disappear.
func TestWatcherReconcilesEvents(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cs := fake.NewClientset()
	cfg := config(
		CAConfig{Name: "component-identity", Secret: "comp"},
		CAConfig{Name: "egress-mitm", Secret: "mitm"},
	)
	w := &Watcher{
		CS:       cs,
		Config:   cfg,
		Resync:   time.Hour,
		Debounce: 20 * time.Millisecond,
		RetryMin: 50 * time.Millisecond,
		RetryMax: 100 * time.Millisecond,
		Log:      quiet,
	}

	done := make(chan error, 1)
	go func() { done <- w.Run(ctx) }()

	// Initially fails (no Secrets, no public roots).
	eventually(t, 2*time.Second, "watcher reports unready before inputs exist", func() bool {
		return w.Ready() != nil
	})

	comp, mitm := newRoot(t, ""), newRoot(t, "")
	pub1 := publicBundle(t, "boxe.dev:public-roots:mozilla", 1)
	if _, err := cs.CoreV1().Secrets(ns).Create(ctx, secret(t, "comp", intermediate(t, comp)), metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := cs.CoreV1().Secrets(ns).Create(ctx, secret(t, "mitm", intermediate(t, mitm)), metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := cs.CertificatesV1().ClusterTrustBundles().Create(ctx, pub1, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}

	eventually(t, 2*time.Second, "watcher publishes all bundles and becomes ready", func() bool {
		if w.Ready() != nil {
			return false
		}
		_, ok1 := bundle(t, cs, Known["component-identity"].TrustBundle)
		_, ok2 := bundle(t, cs, Known["egress-mitm"].TrustBundle)
		g, ok3 := bundle(t, cs, GuestTrustBundle)
		return ok1 && ok2 && ok3 && strings.Contains(g.Spec.TrustBundle, pub1.Spec.TrustBundle)
	})

	// Adding a second public-roots bundle updates GuestTrustBundle automatically.
	pub2 := publicBundle(t, "boxe.dev:public-roots:extra", 1)
	if _, err := cs.CertificatesV1().ClusterTrustBundles().Create(ctx, pub2, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	eventually(t, 2*time.Second, "Guest bundle gains new public root", func() bool {
		g, ok := bundle(t, cs, GuestTrustBundle)
		return ok && strings.Contains(g.Spec.TrustBundle, pub2.Spec.TrustBundle)
	})

	// Re-keying the MITM root updates both egress-mitm and GuestTrustBundle.
	mitm2 := newRoot(t, "")
	mitm2PEM := string(localca.RootPEM(mitm2.Certificate))
	if _, err := cs.CoreV1().Secrets(ns).Update(ctx, secret(t, "mitm", intermediate(t, mitm2)), metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	eventually(t, 2*time.Second, "MITM and Guest bundles follow re-keyed root", func() bool {
		m, ok1 := bundle(t, cs, Known["egress-mitm"].TrustBundle)
		g, ok2 := bundle(t, cs, GuestTrustBundle)
		return ok1 && ok2 && m.Spec.TrustBundle == mitm2PEM && strings.Contains(g.Spec.TrustBundle, mitm2PEM)
	})

	// Deleting GuestTrustBundle triggers drift repair.
	if err := cs.CertificatesV1().ClusterTrustBundles().Delete(ctx, GuestTrustBundle, metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	eventually(t, 2*time.Second, "deleted Guest bundle is recreated", func() bool {
		g, ok := bundle(t, cs, GuestTrustBundle)
		return ok && strings.Contains(g.Spec.TrustBundle, mitm2PEM)
	})

	// Deleting all public-roots keeps existing Guest bundle certs and marks unready.
	if err := cs.CertificatesV1().ClusterTrustBundles().Delete(ctx, pub1.Name, metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := cs.CertificatesV1().ClusterTrustBundles().Delete(ctx, pub2.Name, metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	eventually(t, 2*time.Second, "watcher turns unready when public roots disappear", func() bool {
		return w.Ready() != nil
	})
	g, ok := bundle(t, cs, GuestTrustBundle)
	if !ok || !strings.Contains(g.Spec.TrustBundle, pub1.Spec.TrustBundle) {
		t.Fatal("Guest bundle lost existing public roots when public-roots disappeared")
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run returned error on cancel: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not exit on context cancel")
	}
}
