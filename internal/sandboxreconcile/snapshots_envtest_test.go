package sandboxreconcile

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"

	"github.com/boxeai/boxe/api/v1alpha1"
)

const runnerSA = "system:serviceaccount:boxe-system:boxe-runner"

// TestSnapshotAdmissionVAPs proves both snapshot ValidatingAdmissionPolicies
// shipped in deploy/charts/boxe/templates/boxe-runner.yaml against a real
// kube-apiserver (envtest):
//   - boxe-runner-snapshot-status blocks boxe-runner from mutating
//     controller-owned status.class / status.resources or another node's
//     snapshot, while allowing runner-owned status updates on its own node.
//   - boxe-snapshot-node-label blocks non-boxe-controller callers from setting,
//     modifying, or removing metadata.labels['boxe.ai/node'].
func TestSnapshotAdmissionVAPs(t *testing.T) {
	cfg, admin, kube := startAdmission(t)
	ctx := context.Background()

	// Load the two snapshot VAPs + bindings from the rendered chart template.
	raw, err := os.ReadFile("../../bin/chart/boxe/templates/boxe-runner.yaml")
	if err != nil {
		t.Fatalf("read rendered boxe-runner.yaml (run `make chart` if missing): %v", err)
	}
	var loadedVAPs int
	for _, u := range decodeAll(t, raw) {
		gvr := map[string]schema.GroupVersionResource{
			"ValidatingAdmissionPolicy":        {Group: "admissionregistration.k8s.io", Version: "v1", Resource: "validatingadmissionpolicies"},
			"ValidatingAdmissionPolicyBinding": {Group: "admissionregistration.k8s.io", Version: "v1", Resource: "validatingadmissionpolicybindings"},
		}[u.GetKind()]
		if gvr.Resource == "" {
			continue
		}
		if _, err := admin.Resource(gvr).Create(ctx, u, metav1.CreateOptions{}); err != nil {
			t.Fatalf("create %s %s: %v", u.GetKind(), u.GetName(), err)
		}
		loadedVAPs++
	}
	if loadedVAPs != 4 {
		t.Fatalf("loaded %d VAP/VAPB objects from boxe-runner.yaml, want 4", loadedVAPs)
	}

	if _, err := kube.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}

	// Grant broad RBAC on sandboxsnapshots and sandboxsnapshots/status so
	// admission policy (not RBAC) is what enforces the boundaries below.
	_, err = kube.RbacV1().ClusterRoles().Create(ctx, &rbacv1.ClusterRole{
		ObjectMeta: metav1.ObjectMeta{Name: "test-snapshots-all"},
		Rules: []rbacv1.PolicyRule{{
			APIGroups: []string{v1alpha1.GroupVersion.Group},
			Resources: []string{"sandboxsnapshots", "sandboxsnapshots/status"},
			Verbs:     []string{"get", "list", "create", "update", "patch"},
		}},
	}, metav1.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	_, err = kube.RbacV1().ClusterRoleBindings().Create(ctx, &rbacv1.ClusterRoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "test-snapshots-all"},
		RoleRef:    rbacv1.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "ClusterRole", Name: "test-snapshots-all"},
		Subjects: []rbacv1.Subject{
			{APIGroup: "rbac.authorization.k8s.io", Kind: "Group", Name: "system:authenticated"},
		},
	}, metav1.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}

	clientAs := func(user string, extra map[string][]string) dynamic.Interface {
		c := rest.CopyConfig(cfg)
		c.Impersonate = rest.ImpersonationConfig{UserName: user, Extra: extra}
		return dynamic.NewForConfigOrDie(c)
	}

	alice := clientAs("alice", nil)
	ctrl := clientAs(controllerSA, nil)
	runnerNodeA := clientAs(runnerSA, map[string][]string{
		"authentication.kubernetes.io/node-name": {"node-a"},
	})

	// Wait until VAPs are active in the API server by probing a forbidden create.
	deadline := time.Now().Add(10 * time.Second)
	for {
		probe := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": v1alpha1.GroupVersion.String(),
			"kind":       "SandboxSnapshot",
			"metadata": map[string]any{
				"name":      "probe-label",
				"namespace": ns,
				"labels":    map[string]any{v1alpha1.LabelSnapshotNode: "node-a"},
			},
			"spec": map[string]any{"sourceSandbox": "src-box"},
		}}
		_, perr := alice.Resource(SnapshotGVR).Namespace(ns).Create(ctx, probe, metav1.CreateOptions{})
		if perr != nil && strings.Contains(perr.Error(), "only boxe-controller may set or modify label boxe.ai/node") {
			break
		}
		if perr == nil {
			_ = admin.Resource(SnapshotGVR).Namespace(ns).Delete(ctx, "probe-label", metav1.DeleteOptions{})
		}
		if time.Now().After(deadline) {
			t.Fatalf("VAP boxe-snapshot-node-label did not become active in time (last err=%v)", perr)
		}
		time.Sleep(100 * time.Millisecond)
	}

	// 1. boxe-snapshot-node-label: alice can create without boxe.ai/node.
	snapObj := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": v1alpha1.GroupVersion.String(),
		"kind":       "SandboxSnapshot",
		"metadata":   map[string]any{"name": "snap-vap", "namespace": ns},
		"spec":       map[string]any{"sourceSandbox": "src-box"},
	}}
	created, err := alice.Resource(SnapshotGVR).Namespace(ns).Create(ctx, snapObj, metav1.CreateOptions{})
	if err != nil {
		t.Fatalf("alice create without node label failed: %v", err)
	}

	// 2. boxe-controller CAN stamp boxe.ai/node=node-a and controller-owned status.
	created.SetLabels(map[string]string{v1alpha1.LabelSnapshotNode: "node-a"})
	updated, err := ctrl.Resource(SnapshotGVR).Namespace(ns).Update(ctx, created, metav1.UpdateOptions{})
	if err != nil {
		t.Fatalf("boxe-controller stamping boxe.ai/node failed: %v", err)
	}
	updated.Object["status"] = map[string]any{
		"observedGeneration": int64(1),
		"node":               "node-a",
		"sourceSandboxUID":   "sb-uid-1",
		"sourcePodUID":       "pod-uid-1",
		"phase":              string(v1alpha1.SnapshotPending),
		"class":              map[string]any{"name": "coding", "uid": "cls-uid", "generation": int64(2)},
		"resources":          map[string]any{"cpu": "1", "memory": "256Mi"},
	}
	updated, err = ctrl.Resource(SnapshotGVR).Namespace(ns).UpdateStatus(ctx, updated, metav1.UpdateOptions{})
	if err != nil {
		t.Fatalf("boxe-controller status update failed: %v", err)
	}

	// 3. boxe-snapshot-node-label: alice CANNOT remove or modify boxe.ai/node.
	badRemove := updated.DeepCopy()
	badRemove.SetLabels(nil)
	if _, err := alice.Resource(SnapshotGVR).Namespace(ns).Update(ctx, badRemove, metav1.UpdateOptions{}); err == nil {
		t.Fatal("alice was allowed to remove boxe.ai/node label")
	}
	badChange := updated.DeepCopy()
	badChange.SetLabels(map[string]string{v1alpha1.LabelSnapshotNode: "node-b"})
	if _, err := alice.Resource(SnapshotGVR).Namespace(ns).Update(ctx, badChange, metav1.UpdateOptions{}); err == nil {
		t.Fatal("alice was allowed to modify boxe.ai/node label")
	}

	// 4. boxe-runner-snapshot-status: runner on node-a CAN update runner-owned fields.
	goodStatus := updated.DeepCopy()
	goodStatus.Object["status"].(map[string]any)["phase"] = string(v1alpha1.SnapshotReady)
	goodStatus.Object["status"].(map[string]any)["sizeBytes"] = int64(123456)
	updated, err = runnerNodeA.Resource(SnapshotGVR).Namespace(ns).UpdateStatus(ctx, goodStatus, metav1.UpdateOptions{})
	if err != nil {
		t.Fatalf("boxe-runner on node-a failed allowed status update: %v", err)
	}

	// 5. boxe-runner-snapshot-status: runner on node-a CANNOT mutate status.class.
	badClass := updated.DeepCopy()
	badClass.Object["status"].(map[string]any)["class"] = map[string]any{"name": "privileged", "uid": "evil", "generation": int64(1)}
	if _, err := runnerNodeA.Resource(SnapshotGVR).Namespace(ns).UpdateStatus(ctx, badClass, metav1.UpdateOptions{}); err == nil {
		t.Fatal("boxe-runner was allowed to mutate status.class")
	}

	// 6. boxe-runner-snapshot-status: runner on node-a CANNOT mutate status.resources.
	badRes := updated.DeepCopy()
	badRes.Object["status"].(map[string]any)["resources"] = map[string]any{"cpu": "64", "memory": "64Gi"}
	if _, err := runnerNodeA.Resource(SnapshotGVR).Namespace(ns).UpdateStatus(ctx, badRes, metav1.UpdateOptions{}); err == nil {
		t.Fatal("boxe-runner was allowed to mutate status.resources")
	}

	// 7. boxe-runner-snapshot-status: runner on node-b CANNOT update node-a's snapshot.
	runnerNodeB := clientAs(runnerSA, map[string][]string{
		"authentication.kubernetes.io/node-name": {"node-b"},
	})
	crossNode := updated.DeepCopy()
	crossNode.Object["status"].(map[string]any)["phase"] = string(v1alpha1.SnapshotFailed)
	if _, err := runnerNodeB.Resource(SnapshotGVR).Namespace(ns).UpdateStatus(ctx, crossNode, metav1.UpdateOptions{}); err == nil {
		t.Fatal("boxe-runner on node-b was allowed to update node-a's snapshot status")
	}
}
