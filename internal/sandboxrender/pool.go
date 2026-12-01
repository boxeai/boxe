package sandboxrender

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/samueltorres/boxe/api/v1alpha1"
)

// AnnotationRendered is set on a SandboxPool's template: the hash of the pod
// template boxe-controller rendered into it. A different hash on the next
// render means the class or the install's settings changed, and the
// template is rendered again.
const AnnotationRendered = "boxe.dev/rendered"

// Exact reports whether sb's spec is exactly {className}: nothing a warm VM
// of its class was not made with. Only such a Sandbox claims from a
// SandboxPool; any other field starts it cold.
func Exact(sb *v1alpha1.Sandbox) bool {
	sp := sb.Spec
	return sp.ClassName != "" && sp.Image == "" && len(sp.Command) == 0 && len(sp.Args) == 0 &&
		len(sp.Env) == 0 && sp.Resources == nil && len(sp.Ports) == 0
}

// PoolSandbox is the Sandbox a pool's warm VMs are rendered for: its
// namespace and class, and no choices, so Render takes every default.
func PoolSandbox(p *v1alpha1.SandboxPool) *v1alpha1.Sandbox {
	return &v1alpha1.Sandbox{
		ObjectMeta: metav1.ObjectMeta{Namespace: p.Namespace},
		Spec:       v1alpha1.SandboxSpec{ClassName: p.Spec.ClassName},
	}
}

// PoolOwnerRef is the controller ownerReference a pool's backend objects
// carry: the SandboxPool, by UID.
func PoolOwnerRef(p *v1alpha1.SandboxPool) metav1.OwnerReference {
	return metav1.OwnerReference{APIVersion: v1alpha1.GroupVersion.String(), Kind: "SandboxPool", Name: p.Name, UID: p.UID,
		Controller: ptr(true), BlockOwnerDeletion: ptr(true)}
}

// PoolControls reports whether o's controller is pool p, by UID.
func PoolControls(p *v1alpha1.SandboxPool, o metav1.Object) bool {
	ref := metav1.GetControllerOfNoCopy(o)
	if ref == nil || ref.UID == "" || ref.UID != p.UID || ref.Kind != "SandboxPool" || ref.Name != p.Name {
		return false
	}
	gv, err := schema.ParseGroupVersion(ref.APIVersion)
	return err == nil && gv.Group == v1alpha1.GroupVersion.Group
}

// PoolTemplate is the SandboxTemplate holding pod, named
// boxe-<SandboxPool UID> and owned by p, with pod's hash in
// AnnotationRendered.
func PoolTemplate(p *v1alpha1.SandboxPool, pod corev1.PodTemplateSpec) (*unstructured.Unstructured, error) {
	u, err := template(BackendName(p.UID), p.Namespace, PoolOwnerRef(p), pod)
	if err != nil {
		return nil, err
	}
	h, err := RenderedHash(u)
	if err != nil {
		return nil, err
	}
	u.SetAnnotations(map[string]string{AnnotationRendered: h})
	return u, nil
}

// RenderedHash is the hash of template t's spec.
func RenderedHash(t *unstructured.Unstructured) (string, error) {
	spec, _, _ := unstructured.NestedMap(t.Object, "spec")
	b, err := json.Marshal(spec)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:16]), nil
}

// PoolWarmPool is the SandboxWarmPool of p's replicas naming its template.
// Its update strategy is Recreate: when the template is rendered again,
// agent-sandbox replaces the warm VMs made from the old one, and a claim
// never takes one of those.
func PoolWarmPool(p *v1alpha1.SandboxPool) *unstructured.Unstructured {
	u := &unstructured.Unstructured{Object: map[string]any{
		"spec": PoolWarmPoolSpec(p),
	}}
	u.SetGroupVersionKind(WarmPoolGVK)
	u.SetName(BackendName(p.UID))
	u.SetNamespace(p.Namespace)
	u.SetOwnerReferences([]metav1.OwnerReference{PoolOwnerRef(p)})
	return u
}

// PoolWarmPoolSpec is the spec of p's SandboxWarmPool.
func PoolWarmPoolSpec(p *v1alpha1.SandboxPool) map[string]any {
	return map[string]any{
		"replicas":           int64(p.Spec.Replicas),
		"sandboxTemplateRef": map[string]any{"name": BackendName(p.UID)},
		"updateStrategy":     map[string]any{"type": "Recreate"},
	}
}
