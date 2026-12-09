package sandboxtoken

import (
	"context"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8sfake "k8s.io/client-go/kubernetes/fake"
)

func TestSecretLifecycle(t *testing.T) {
	ctx := context.Background()
	cs := k8sfake.NewClientset()
	p, created, err := EnsureSecret(ctx, cs, "boxe-system", "keys", MinKeyBits)
	if err != nil || !created || len(p.Keys) != 1 || p.Active != p.Keys[0].ID {
		t.Fatalf("ensure: %v %v %+v", created, err, p)
	}
	// Never overwritten.
	again, created, err := EnsureSecret(ctx, cs, "boxe-system", "keys", MinKeyBits)
	if err != nil || created || again.Active != p.Active {
		t.Fatalf("second ensure: %v %v", created, err)
	}
	// Rotation through the Secret.
	k2 := key(t, 1)
	if _, err := UpdateSecret(ctx, cs, "boxe-system", "keys", func(p *Pool) error { return p.Add(k2) }); err != nil {
		t.Fatal(err)
	}
	if _, err := UpdateSecret(ctx, cs, "boxe-system", "keys", func(p *Pool) error { return p.Activate(k2.ID, time.Now()) }); err != nil {
		t.Fatal(err)
	}
	// A refused change writes nothing.
	if _, err := UpdateSecret(ctx, cs, "boxe-system", "keys", func(p *Pool) error { return p.Retire(p.Keys[0].ID, time.Now(), false) }); err == nil {
		t.Fatal("retired too early")
	}
	got, err := ReadSecret(ctx, cs, "boxe-system", "keys")
	if err != nil || got.Active != k2.ID || len(got.Keys) != 2 || got.Keys[0].SignedUntil.IsZero() {
		t.Fatalf("pool after rotation %+v %v", got, err)
	}
	// An existing Secret that is not a pool is refused, not replaced.
	_, _ = cs.CoreV1().Secrets("boxe-system").Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "junk", Namespace: "boxe-system"},
		Data: map[string][]byte{secretKey: []byte("{}")}}, metav1.CreateOptions{})
	if _, _, err := EnsureSecret(ctx, cs, "boxe-system", "junk", MinKeyBits); err == nil {
		t.Fatal("junk Secret accepted")
	}
	// The watcher loads the pool.
	w := NewSecretWatcher(cs, "boxe-system", "keys")
	if w.Current() != nil {
		t.Fatal("pool before sync")
	}
	wctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go w.Run(wctx)
	deadline := time.Now().Add(5 * time.Second)
	for w.Current() == nil && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if w.Current() == nil || w.Current().Active != k2.ID {
		t.Fatalf("watcher pool %+v", w.Current())
	}
}
