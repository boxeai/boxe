package sandboxpod

import (
	"fmt"
	"slices"
	"testing"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
)

// TestSystemNamespacesMatchThePolicy: the policy's namespaceSelector leaves
// out exactly SystemNamespaces, by name, and nothing else (Q212).
func TestSystemNamespacesMatchThePolicy(t *testing.T) {
	objs, err := decodeFile(repo + "deploy/boxe/boxe-sandbox-pod.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var vap *admissionv1.ValidatingAdmissionPolicy
	for _, o := range objs {
		if p, ok := o.(*admissionv1.ValidatingAdmissionPolicy); ok && p.Name == PolicyName {
			vap = p
		}
	}
	if vap == nil || vap.Spec.MatchConstraints == nil {
		t.Fatal("no policy or no matchConstraints")
	}
	want := &metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{{
		Key: "kubernetes.io/metadata.name", Operator: metav1.LabelSelectorOpNotIn, Values: SystemNamespaces}}}
	if got := vap.Spec.MatchConstraints.NamespaceSelector; fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("namespaceSelector %v, want %v", got, want)
	}
	if vap.Spec.MatchConstraints.ObjectSelector != nil && (len(vap.Spec.MatchConstraints.ObjectSelector.MatchLabels) > 0 ||
		len(vap.Spec.MatchConstraints.ObjectSelector.MatchExpressions) > 0) {
		t.Errorf("objectSelector %v: a pod's own labels must not exempt it", vap.Spec.MatchConstraints.ObjectSelector)
	}
}

func TestInSystemNamespace(t *testing.T) {
	for ns, want := range map[string]bool{"kube-system": true, "boxe-system": true, "team": false, "kube-public": false, "": false} {
		if got := InSystemNamespace(&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: ns}}); got != want {
			t.Errorf("%q: %v, want %v", ns, got, want)
		}
	}
	if InSystemNamespace(nil) {
		t.Error("nil pod in a system namespace")
	}
	if !slices.Equal(SystemNamespaces, []string{"kube-system", "boxe-system"}) {
		t.Errorf("SystemNamespaces = %v", SystemNamespaces)
	}
}

func TestRuntimeClassAllowed(t *testing.T) {
	on := func(rc *string) *corev1.Pod { return &corev1.Pod{Spec: corev1.PodSpec{RuntimeClassName: rc}} }
	allowed := []string{"kata-qemu", "kata-clh"}
	for _, c := range []struct {
		pod     *corev1.Pod
		allowed []string
		want    bool
	}{
		{on(ptr.To("kata-qemu")), allowed, true},
		{on(ptr.To("kata-clh")), allowed, true},
		{on(nil), allowed, false},
		{on(ptr.To("")), append(allowed, ""), false},
		{on(ptr.To("gvisor")), allowed, false},
		{on(ptr.To("kata-qemu")), nil, false},
		{nil, allowed, false},
	} {
		if got := RuntimeClassAllowed(c.pod, c.allowed); got != c.want {
			t.Errorf("%q in %v: %v, want %v", RuntimeClass(c.pod), c.allowed, got, c.want)
		}
	}
}
