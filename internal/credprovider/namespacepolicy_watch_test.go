package credprovider

import (
	"context"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

func waitForCondition(t *testing.T, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}

func TestNamespacePolicyWatcherReloadsAndFailsClosed(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cs := fake.NewSimpleClientset()
	srv, err := NewK8sServer("boxe.local", "boxe-system", cs, EmptyNamespacePolicy(), nil)
	if err != nil {
		t.Fatal(err)
	}
	w := NewNamespacePolicyWatcher(cs, "boxe-system", NamespacePolicyConfigMap, nil, srv.SetPolicy)
	go w.Run(ctx)

	waitForCondition(t, "initial sync", w.HasSynced)
	if w.Current().Allowed("team-a", "team-a") {
		t.Fatal("empty cluster must deny all grants")
	}

	// Create ConfigMap with a grant: takes effect immediately without restart.
	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: NamespacePolicyConfigMap, Namespace: "boxe-system"},
		Data: map[string]string{
			NamespacePolicyKey: "policies:\n- namespace: team-a\n  allowedNamespaces: [team-a, shared]\n",
		},
	}
	if _, err := cs.CoreV1().ConfigMaps("boxe-system").Create(ctx, cm, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	waitForCondition(t, "team-a grant", func() bool {
		return srv.policy.Load().Allowed("team-a", "shared")
	})

	// Update ConfigMap with invalid YAML: must fail closed (deny all, NOT keep old grants).
	cm.Data[NamespacePolicyKey] = "policies:\n- namespace: team-a\n  unknownField: true\n"
	if _, err := cs.CoreV1().ConfigMaps("boxe-system").Update(ctx, cm, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	waitForCondition(t, "fail closed on invalid policy", func() bool {
		return !srv.policy.Load().Allowed("team-a", "shared") && !srv.policy.Load().Allowed("team-a", "team-a")
	})

	// Fix ConfigMap: new grant takes effect immediately.
	cm.Data[NamespacePolicyKey] = "policies:\n- namespace: team-b\n  allowedNamespaces: [team-b]\n"
	if _, err := cs.CoreV1().ConfigMaps("boxe-system").Update(ctx, cm, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	waitForCondition(t, "team-b grant after fix", func() bool {
		p := srv.policy.Load()
		return p.Allowed("team-b", "team-b") && !p.Allowed("team-a", "shared")
	})

	// Delete ConfigMap: reverts to default deny.
	if err := cs.CoreV1().ConfigMaps("boxe-system").Delete(ctx, NamespacePolicyConfigMap, metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	waitForCondition(t, "deny all on delete", func() bool {
		return !srv.policy.Load().Allowed("team-b", "team-b")
	})
}
