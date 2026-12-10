package fence

import (
	"context"
	"errors"
	"testing"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
)

func TestReconcileFencesEnabledNamespaceInOrder(t *testing.T) {
	cs := fake.NewClientset(&corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{Name: "team-a", Labels: map[string]string{LabelEnabled: "true"}},
	})
	r := &Reconciler{Kube: cs}
	if err := r.Reconcile(context.Background(), "team-a"); err != nil {
		t.Fatal(err)
	}

	// Verify NetworkPolicy was created BEFORE the namespace was marked fenced.
	var verbs []string
	for _, a := range cs.Actions() {
		if a.GetVerb() == "create" || a.GetVerb() == "patch" || a.GetVerb() == "update" {
			verbs = append(verbs, a.GetVerb()+":"+a.GetResource().Resource)
		}
	}
	wantOrder := []string{"create:networkpolicies", "patch:namespaces"}
	if len(verbs) != len(wantOrder) || verbs[0] != wantOrder[0] || verbs[1] != wantOrder[1] {
		t.Fatalf("write order %v, want %v", verbs, wantOrder)
	}

	np, err := cs.NetworkingV1().NetworkPolicies("team-a").Get(context.Background(), NetworkPolicyName, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !Equal(np, DesiredNetworkPolicy("team-a", "boxe-system")) {
		t.Fatalf("NetworkPolicy spec mismatch: %+v", np.Spec)
	}
	if len(np.Spec.Ingress) != 0 {
		t.Fatalf("expected default-deny empty Ingress rules, got %+v", np.Spec.Ingress)
	}
	ns, err := cs.CoreV1().Namespaces().Get(context.Background(), "team-a", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if ns.Labels[LabelFenced] != "true" {
		t.Fatalf("namespace labels %v, want %s=true", ns.Labels, LabelFenced)
	}

	// Second reconcile is a no-op (no writes).
	cs.ClearActions()
	if err := r.Reconcile(context.Background(), "team-a"); err != nil {
		t.Fatal(err)
	}
	for _, a := range cs.Actions() {
		if a.GetVerb() != "get" {
			t.Fatalf("unexpected write on unchanged namespace: %s %s", a.GetVerb(), a.GetResource().Resource)
		}
	}
}

func TestReconcileFailsClosedWhenNetworkPolicyCreateFails(t *testing.T) {
	cs := fake.NewClientset(&corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{Name: "team-a", Labels: map[string]string{LabelEnabled: "true"}},
	})
	cs.PrependReactor("create", "networkpolicies", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("apiserver unavailable")
	})
	r := &Reconciler{Kube: cs}
	if err := r.Reconcile(context.Background(), "team-a"); err == nil {
		t.Fatal("expected error when NetworkPolicy creation fails")
	}
	ns, err := cs.CoreV1().Namespaces().Get(context.Background(), "team-a", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if ns.Labels[LabelFenced] == "true" {
		t.Fatal("namespace was marked fenced despite NetworkPolicy creation failure")
	}
}

func TestReconcileRestoresTamperedOrDeletedFenceEvenWithoutEnabledLabel(t *testing.T) {
	// Namespace still carries boxe.dev/fenced=true, even though boxe.dev/enabled
	// was removed, and its NetworkPolicy was widened to allow all egress.
	cs := fake.NewClientset(
		&corev1.Namespace{
			ObjectMeta: metav1.ObjectMeta{Name: "team-a", Labels: map[string]string{LabelFenced: "true"}},
		},
		&networkingv1.NetworkPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: NetworkPolicyName, Namespace: "team-a"},
			Spec: networkingv1.NetworkPolicySpec{
				PodSelector: metav1.LabelSelector{},
				PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeEgress},
				Egress:      []networkingv1.NetworkPolicyEgressRule{{}},
			},
		},
	)
	r := &Reconciler{Kube: cs}
	if err := r.Reconcile(context.Background(), "team-a"); err != nil {
		t.Fatal(err)
	}
	np, err := cs.NetworkingV1().NetworkPolicies("team-a").Get(context.Background(), NetworkPolicyName, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !Equal(np, DesiredNetworkPolicy("team-a", "boxe-system")) {
		t.Fatalf("tampered NetworkPolicy was not restored: %+v", np.Spec)
	}
}

func TestReconcileSkipsSystemAndUntaggedNamespaces(t *testing.T) {
	now := metav1.Now()
	cs := fake.NewClientset(
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", Labels: map[string]string{LabelEnabled: "true"}}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "boxe-system", Labels: map[string]string{LabelEnabled: "true"}}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "default"}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "dying", DeletionTimestamp: &now, Labels: map[string]string{LabelEnabled: "true"}}},
	)
	r := &Reconciler{Kube: cs}
	for _, name := range []string{"kube-system", "boxe-system", "default", "dying", "missing"} {
		if err := r.Reconcile(context.Background(), name); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	nps, err := cs.NetworkingV1().NetworkPolicies("").List(context.Background(), metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(nps.Items) != 0 {
		t.Fatalf("unexpected NetworkPolicies created: %v", nps.Items)
	}
}
