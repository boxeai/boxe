package fence

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	utilyaml "k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
)

const (
	controllerSA = "system:serviceaccount:boxe-system:boxe-controller"
	agentSA      = "system:serviceaccount:agent-sandbox-system:agent-sandbox-controller"
)

func decodeAll(t *testing.T, b []byte) []*unstructured.Unstructured {
	t.Helper()
	var out []*unstructured.Unstructured
	dec := utilyaml.NewYAMLOrJSONDecoder(bytes.NewReader(b), 4096)
	for {
		u := &unstructured.Unstructured{}
		if err := dec.Decode(&u.Object); err != nil {
			break
		}
		if len(u.Object) > 0 {
			out = append(out, u)
		}
	}
	return out
}

// TestFenceAdmission runs deploy/charts/boxe/templates/boxe-fence.yaml in a
// real kube-apiserver (envtest, 1.37) to prove all four fence admission
// policies, including CiliumNetworkPolicy denial, pod label stamping and
// immutability, unfenced namespace denial, and namespace label protection.
func TestFenceAdmission(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a kube-apiserver")
	}
	cnpCRD := &apiextensionsv1.CustomResourceDefinition{
		ObjectMeta: metav1.ObjectMeta{Name: "ciliumnetworkpolicies.cilium.io"},
		Spec: apiextensionsv1.CustomResourceDefinitionSpec{
			Group: "cilium.io",
			Scope: apiextensionsv1.NamespaceScoped,
			Names: apiextensionsv1.CustomResourceDefinitionNames{
				Plural: "ciliumnetworkpolicies", Singular: "ciliumnetworkpolicy", Kind: "CiliumNetworkPolicy",
			},
			Versions: []apiextensionsv1.CustomResourceDefinitionVersion{{
				Name: "v2", Served: true, Storage: true,
				Schema: &apiextensionsv1.CustomResourceValidation{
					OpenAPIV3Schema: &apiextensionsv1.JSONSchemaProps{
						Type:                   "object",
						XPreserveUnknownFields: ptr(true),
					},
				},
			}},
		},
	}
	env := &envtest.Environment{CRDs: []*apiextensionsv1.CustomResourceDefinition{cnpCRD}}
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		d, err := envtest.SetupEnvtestDefaultBinaryAssetsDirectory()
		if err != nil {
			t.Fatal(err)
		}
		env.BinaryAssetsDirectory, env.DownloadBinaryAssets, env.DownloadBinaryAssetsVersion = d, true, "v1.37.0"
	}
	cfg, err := env.Start()
	if err != nil {
		t.Fatalf("starting envtest: %v", err)
	}
	t.Cleanup(func() { _ = env.Stop() })

	adminDyn := dynamic.NewForConfigOrDie(cfg)
	adminKube := kubernetes.NewForConfigOrDie(cfg)
	asKube := func(user string) kubernetes.Interface {
		c := rest.CopyConfig(cfg)
		c.Impersonate = rest.ImpersonationConfig{UserName: user, Groups: []string{"system:masters", "system:authenticated"}}
		return kubernetes.NewForConfigOrDie(c)
	}
	asDyn := func(user string) dynamic.Interface {
		c := rest.CopyConfig(cfg)
		c.Impersonate = rest.ImpersonationConfig{UserName: user, Groups: []string{"system:masters", "system:authenticated"}}
		return dynamic.NewForConfigOrDie(c)
	}
	ctx := context.Background()

	pb, err := os.ReadFile("../../deploy/charts/boxe/templates/boxe-fence.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range decodeAll(t, pb) {
		gvr := map[string]string{
			"ValidatingAdmissionPolicy":        "validatingadmissionpolicies",
			"ValidatingAdmissionPolicyBinding": "validatingadmissionpolicybindings",
			"MutatingAdmissionPolicy":          "mutatingadmissionpolicies",
			"MutatingAdmissionPolicyBinding":   "mutatingadmissionpolicybindings",
		}[u.GetKind()]
		if gvr == "" {
			t.Fatalf("unexpected kind %s", u.GetKind())
		}
		r := adminDyn.Resource(schema.GroupVersionResource{Group: "admissionregistration.k8s.io", Version: "v1", Resource: gvr})
		if _, err := r.Create(ctx, u, metav1.CreateOptions{}); err != nil {
			t.Fatalf("%s %s: %v", u.GetKind(), u.GetName(), err)
		}
	}

	// Wait until the admission policies are active in kube-apiserver.
	deadline := time.Now().Add(15 * time.Second)
	for {
		_, err := adminKube.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{
			ObjectMeta: metav1.ObjectMeta{Name: "probe-forged", Labels: map[string]string{LabelFenced: "true"}},
		}, metav1.CreateOptions{DryRun: []string{metav1.DryRunAll}})
		if err != nil && strings.Contains(err.Error(), "boxe-fence-namespace-label") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("fence admission policies did not activate in time: last err=%v", err)
		}
		time.Sleep(100 * time.Millisecond)
	}

	ctrlKube := asKube(controllerSA)
	aliceKube := asKube("system:serviceaccount:team-a:alice")
	aliceDyn := asDyn("system:serviceaccount:team-a:alice")
	agentKube := asKube(agentSA)

	// 1. Namespace label guard: admin cannot forge boxe.dev/fenced=true.
	if _, err := adminKube.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{Name: "forged", Labels: map[string]string{LabelFenced: "true"}},
	}, metav1.CreateOptions{}); err == nil || !strings.Contains(err.Error(), "boxe-fence-namespace-label") {
		t.Fatalf("admin created namespace with boxe.dev/fenced=true: %v", err)
	}

	// Create unfenced and enabled namespaces.
	for _, ns := range []*corev1.Namespace{
		{ObjectMeta: metav1.ObjectMeta{Name: "unfenced"}},
		{ObjectMeta: metav1.ObjectMeta{Name: "team-a", Labels: map[string]string{LabelEnabled: "true"}}},
	} {
		if _, err := adminKube.CoreV1().Namespaces().Create(ctx, ns, metav1.CreateOptions{}); err != nil {
			t.Fatalf("create ns %s: %v", ns.Name, err)
		}
	}

	// 2. Sandbox pod in unfenced namespace is refused (even in team-a before
	// boxe-controller fences it, and in unfenced).
	sandboxPod := func(ns, name string) *corev1.Pod {
		return &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name: name, Namespace: ns,
				Labels: map[string]string{"agents.x-k8s.io/sandbox-name-hash": "abc"},
				OwnerReferences: []metav1.OwnerReference{{
					APIVersion: "agents.x-k8s.io/v1beta1", Kind: "Sandbox", Name: name, UID: "11111111-1111-1111-1111-111111111111", Controller: ptr(true),
				}},
			},
			Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "main", Image: "busybox"}}},
		}
	}
	for _, ns := range []string{"unfenced", "team-a"} {
		if _, err := agentKube.CoreV1().Pods(ns).Create(ctx, sandboxPod(ns, "sb-1"), metav1.CreateOptions{}); err == nil || !strings.Contains(err.Error(), "boxe-fence-pod-label") {
			t.Fatalf("Sandbox pod admitted in unfenced namespace %s: %v", ns, err)
		}
	}

	// 3. Reconciler fences team-a as boxe-controller.
	r := &Reconciler{Kube: ctrlKube}
	if err := r.Reconcile(ctx, "team-a"); err != nil {
		t.Fatalf("reconcile team-a: %v", err)
	}

	// Admin still cannot remove boxe.dev/fenced from team-a.
	if _, err := adminKube.CoreV1().Namespaces().Patch(ctx, "team-a", types.MergePatchType, []byte(`{"metadata":{"labels":{"boxe.dev/fenced":null}}}`), metav1.PatchOptions{}); err == nil || !strings.Contains(err.Error(), "boxe-fence-namespace-label") {
		t.Fatalf("admin removed boxe.dev/fenced: %v", err)
	}

	// 4. NetworkPolicy and CiliumNetworkPolicy writer guard: alice (even with
	// system:masters!) cannot create, update or delete NetworkPolicy or
	// CiliumNetworkPolicy in team-a.
	allowAllNP := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "allow-all", Namespace: "team-a"},
		Spec:       networkingv1.NetworkPolicySpec{PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeEgress}, Egress: []networkingv1.NetworkPolicyEgressRule{{}}},
	}
	if _, err := aliceKube.NetworkingV1().NetworkPolicies("team-a").Create(ctx, allowAllNP, metav1.CreateOptions{}); err == nil || !strings.Contains(err.Error(), "boxe-fence-netpol-writers") {
		t.Fatalf("alice created NetworkPolicy in team-a: %v", err)
	}
	if err := aliceKube.NetworkingV1().NetworkPolicies("team-a").Delete(ctx, NetworkPolicyName, metav1.DeleteOptions{}); err == nil || !strings.Contains(err.Error(), "boxe-fence-netpol-writers") {
		t.Fatalf("alice deleted boxe-fence in team-a: %v", err)
	}
	if _, err := aliceKube.NetworkingV1().NetworkPolicies("team-a").Patch(ctx, NetworkPolicyName, types.MergePatchType, []byte(`{"spec":{"egress":[{}]}}`), metav1.PatchOptions{}); err == nil || !strings.Contains(err.Error(), "boxe-fence-netpol-writers") {
		t.Fatalf("alice patched boxe-fence in team-a: %v", err)
	}
	cnpGVR := schema.GroupVersionResource{Group: "cilium.io", Version: "v2", Resource: "ciliumnetworkpolicies"}
	cnp := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "cilium.io/v2", "kind": "CiliumNetworkPolicy",
		"metadata": map[string]any{"name": "allow-all", "namespace": "team-a"},
		"spec":     map[string]any{"endpointSelector": map[string]any{}, "egress": []any{map[string]any{"toEntities": []any{"all"}}}},
	}}
	if _, err := aliceDyn.Resource(cnpGVR).Namespace("team-a").Create(ctx, cnp, metav1.CreateOptions{}); err == nil || !strings.Contains(err.Error(), "boxe-fence-netpol-writers") {
		t.Fatalf("alice created CiliumNetworkPolicy in team-a: %v", err)
	}
	// Even if boxe.dev/enabled is removed by an admin, boxe.dev/fenced keeps the guard active.
	if _, err := adminKube.CoreV1().Namespaces().Patch(ctx, "team-a", types.MergePatchType, []byte(`{"metadata":{"labels":{"boxe.dev/enabled":null}}}`), metav1.PatchOptions{}); err != nil {
		t.Fatalf("admin removing boxe.dev/enabled: %v", err)
	}
	if _, err := aliceKube.NetworkingV1().NetworkPolicies("team-a").Create(ctx, allowAllNP, metav1.CreateOptions{}); err == nil || !strings.Contains(err.Error(), "boxe-fence-netpol-writers") {
		t.Fatalf("alice created NetworkPolicy after boxe.dev/enabled removed: %v", err)
	}
	// Unfenced namespace still allows NetworkPolicies.
	allowAllNP.Namespace = "unfenced"
	if _, err := aliceKube.NetworkingV1().NetworkPolicies("unfenced").Create(ctx, allowAllNP, metav1.CreateOptions{}); err != nil {
		t.Fatalf("NetworkPolicy refused in unfenced namespace: %v", err)
	}

	// 5. Sandbox pod in fenced team-a is stamped boxe.dev/fenced=true at CREATE,
	// and nobody can remove or change boxe.dev/fenced on UPDATE.
	created, err := agentKube.CoreV1().Pods("team-a").Create(ctx, sandboxPod("team-a", "sb-1"), metav1.CreateOptions{})
	if err != nil {
		t.Fatalf("creating Sandbox pod in fenced namespace: %v", err)
	}
	if created.Labels[LabelFenced] != "true" {
		t.Fatalf("Sandbox pod was not stamped %s=true: labels=%v", LabelFenced, created.Labels)
	}
	// Warm-pool adoption updates other labels without touching boxe.dev/fenced: allowed.
	if _, err := agentKube.CoreV1().Pods("team-a").Patch(ctx, "sb-1", types.MergePatchType, []byte(`{"metadata":{"labels":{"agents.x-k8s.io/claim-uid":"2222"}}}`), metav1.PatchOptions{}); err != nil {
		t.Fatalf("updating unrelated label on Sandbox pod failed: %v", err)
	}
	// Removing or changing boxe.dev/fenced is refused for everyone (alice, agent, admin).
	for _, tc := range []struct {
		who   string
		c     kubernetes.Interface
		patch string
	}{
		{"alice remove", aliceKube, `{"metadata":{"labels":{"boxe.dev/fenced":null}}}`},
		{"alice change", aliceKube, `{"metadata":{"labels":{"boxe.dev/fenced":"no"}}}`},
		{"agent remove", agentKube, `{"metadata":{"labels":{"boxe.dev/fenced":null}}}`},
		{"admin remove", adminKube, `{"metadata":{"labels":{"boxe.dev/fenced":null}}}`},
	} {
		if _, err := tc.c.CoreV1().Pods("team-a").Patch(ctx, "sb-1", types.MergePatchType, []byte(tc.patch), metav1.PatchOptions{}); err == nil || !strings.Contains(err.Error(), "boxe-fence-pod-label") {
			t.Fatalf("%s was not refused: %v", tc.who, err)
		}
	}

	// 6. Ordinary pod in team-a is NOT stamped, and cannot have boxe.dev/fenced
	// added or be turned into a Sandbox pod on UPDATE.
	plain, err := aliceKube.CoreV1().Pods("team-a").Create(ctx, &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "plain", Namespace: "team-a"},
		Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "main", Image: "busybox"}}},
	}, metav1.CreateOptions{})
	if err != nil {
		t.Fatalf("create plain pod: %v", err)
	}
	if _, ok := plain.Labels[LabelFenced]; ok {
		t.Fatalf("plain pod was stamped %s: %v", LabelFenced, plain.Labels)
	}
	if _, err := aliceKube.CoreV1().Pods("team-a").Patch(ctx, "plain", types.MergePatchType, []byte(`{"metadata":{"labels":{"boxe.dev/fenced":"true"}}}`), metav1.PatchOptions{}); err == nil || !strings.Contains(err.Error(), "boxe-fence-pod-label") {
		t.Fatalf("adding boxe.dev/fenced to running pod was not refused: %v", err)
	}
	if _, err := aliceKube.CoreV1().Pods("team-a").Patch(ctx, "plain", types.MergePatchType, []byte(`{"metadata":{"labels":{"agents.x-k8s.io/sandbox-name-hash":"abc"}}}`), metav1.PatchOptions{}); err == nil || !strings.Contains(err.Error(), "boxe-fence-pod-label") {
		t.Fatalf("turning running unfenced pod into Sandbox pod was not refused: %v", err)
	}

	// 7. Explicitly setting boxe.dev/fenced=false at CREATE on a Sandbox pod is refused.
	bad := sandboxPod("team-a", "sb-bad")
	bad.Labels[LabelFenced] = "false"
	if _, err := agentKube.CoreV1().Pods("team-a").Create(ctx, bad, metav1.CreateOptions{}); err == nil || !strings.Contains(err.Error(), "boxe-fence-pod-label") {
		t.Fatalf("Sandbox pod with boxe.dev/fenced=false was not refused: %v", err)
	}
}

func ptr[T any](v T) *T { return &v }
