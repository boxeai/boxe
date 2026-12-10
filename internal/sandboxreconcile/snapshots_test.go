package sandboxreconcile

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	kubefake "k8s.io/client-go/kubernetes/fake"

	"github.com/boxeai/boxe/api/v1alpha1"
	"github.com/boxeai/boxe/internal/runner/podspec"
	"github.com/boxeai/boxe/internal/sandboxcli"
)

func newSnapshotWorld(t *testing.T, kubeObjs []runtime.Object, dynObjs ...*unstructured.Unstructured) *world {
	t.Helper()
	w := &world{t: t}
	kinds := map[schema.GroupVersionResource]string{
		ClassGVR:    "SandboxClassList",
		SnapshotGVR: "SandboxSnapshotList",
	}
	for k, v := range sandboxcli.ListKinds {
		kinds[k] = v
	}
	w.dyn = dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), kinds)
	for _, o := range dynObjs {
		gvr := gvrOfWithSnap(o)
		if gvr == ClassGVR {
			if _, err := w.dyn.Resource(gvr).Create(context.Background(), o, metav1.CreateOptions{}); err != nil {
				t.Fatal(err)
			}
		} else {
			if _, err := w.dyn.Resource(gvr).Namespace(o.GetNamespace()).Create(context.Background(), o, metav1.CreateOptions{}); err != nil {
				t.Fatal(err)
			}
		}
	}
	w.kube = kubefake.NewClientset(kubeObjs...)
	w.r = &Reconciler{
		Dynamic:     w.dyn,
		Kube:        w.kube,
		TrustDomain: "boxe.local",
		Resync:      30 * time.Second,
		Render:      renderSettings,
		Log:         slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:         func() time.Time { return now },
	}
	return w
}

func gvrOfWithSnap(o *unstructured.Unstructured) schema.GroupVersionResource {
	if o.GetKind() == "SandboxSnapshot" {
		return SnapshotGVR
	}
	return gvrOf(o)
}

func toUnstructured(t *testing.T, obj any) *unstructured.Unstructured {
	t.Helper()
	m, err := runtime.DefaultUnstructuredConverter.ToUnstructured(obj)
	if err != nil {
		t.Fatal(err)
	}
	return &unstructured.Unstructured{Object: m}
}

func getSnapshot(t *testing.T, w *world, snapName string) v1alpha1.SandboxSnapshot {
	t.Helper()
	u, err := w.dyn.Resource(SnapshotGVR).Namespace(ns).Get(context.Background(), snapName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get snapshot %s: %v", snapName, err)
	}
	var out v1alpha1.SandboxSnapshot
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(u.Object, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestReconcileSnapshotFinalizerAndBinding(t *testing.T) {
	ctx := context.Background()
	snap := &v1alpha1.SandboxSnapshot{
		TypeMeta: metav1.TypeMeta{APIVersion: v1alpha1.GroupVersion.String(), Kind: "SandboxSnapshot"},
		ObjectMeta: metav1.ObjectMeta{
			Name: "snap-1", Namespace: ns, UID: "snap-uid-1", Generation: 1,
		},
		Spec: v1alpha1.SandboxSnapshotSpec{SourceSandbox: name},
	}
	sb := &v1alpha1.Sandbox{
		TypeMeta: metav1.TypeMeta{APIVersion: v1alpha1.GroupVersion.String(), Kind: "Sandbox"},
		ObjectMeta: metav1.ObjectMeta{
			Name: name, Namespace: ns, UID: boxeUID,
		},
		Spec: v1alpha1.SandboxSpec{ClassName: "coding"},
		Status: v1alpha1.SandboxStatus{
			Class: &v1alpha1.SandboxClassRef{Name: "coding", UID: "class-uid", Generation: 2},
		},
	}
	pod := ownedPod(corev1.PodRunning, true)
	pod.Spec.Containers[0].Resources.Limits = corev1.ResourceList{
		corev1.ResourceCPU:    resource.MustParse("2"),
		corev1.ResourceMemory: resource.MustParse("512Mi"),
	}
	node := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "boxe-worker"}}

	w := newSnapshotWorld(t, []runtime.Object{pod, node}, toUnstructured(t, sb), toUnstructured(t, snap))

	// First reconcile adds finalizer and requeues.
	requeue, err := w.r.ReconcileSnapshot(ctx, ns, "snap-1")
	if err != nil || requeue != RequeuePending {
		t.Fatalf("pass 1: requeue=%v err=%v", requeue, err)
	}
	got := getSnapshot(t, w, "snap-1")
	if len(got.Finalizers) != 1 || got.Finalizers[0] != v1alpha1.SnapshotFinalizer {
		t.Fatalf("finalizers = %v, want [%s]", got.Finalizers, v1alpha1.SnapshotFinalizer)
	}

	// Second reconcile binds node label and writes controller-owned status fields.
	requeue, err = w.r.ReconcileSnapshot(ctx, ns, "snap-1")
	if err != nil || requeue != 0 {
		t.Fatalf("pass 2: requeue=%v err=%v", requeue, err)
	}
	got = getSnapshot(t, w, "snap-1")
	if got.Labels[v1alpha1.LabelSnapshotNode] != "boxe-worker" {
		t.Fatalf("node label = %q, want boxe-worker", got.Labels[v1alpha1.LabelSnapshotNode])
	}
	if got.Status.Phase != v1alpha1.SnapshotPending || got.Status.SourcePodUID != podUID || got.Status.Node != "boxe-worker" {
		t.Fatalf("unexpected bound status: %+v", got.Status)
	}
	if got.Status.Resources == nil || got.Status.Resources.CPU != "2" || got.Status.Resources.Memory != "512Mi" {
		t.Fatalf("unexpected resources: %+v", got.Status.Resources)
	}
}

func TestReconcileSnapshotSourceNotFoundNoResurrection(t *testing.T) {
	ctx := context.Background()
	snap := &v1alpha1.SandboxSnapshot{
		TypeMeta: metav1.TypeMeta{APIVersion: v1alpha1.GroupVersion.String(), Kind: "SandboxSnapshot"},
		ObjectMeta: metav1.ObjectMeta{
			Name: "snap-missing", Namespace: ns, UID: "snap-uid-2",
			Finalizers: []string{v1alpha1.SnapshotFinalizer},
		},
		Spec: v1alpha1.SandboxSnapshotSpec{SourceSandbox: name},
	}
	w := newSnapshotWorld(t, nil, toUnstructured(t, snap))

	requeue, err := w.r.ReconcileSnapshot(ctx, ns, "snap-missing")
	if err != nil || requeue != 0 {
		t.Fatalf("missing source: requeue=%v err=%v", requeue, err)
	}
	got := getSnapshot(t, w, "snap-missing")
	if got.Status.Phase != v1alpha1.SnapshotFailed {
		t.Fatalf("phase = %q, want Failed", got.Status.Phase)
	}
	cond := meta.FindStatusCondition(got.Status.Conditions, v1alpha1.ConditionReady)
	if cond == nil || cond.Reason != "SourceSandboxNotFound" {
		t.Fatalf("Ready condition = %+v, want Reason=SourceSandboxNotFound", cond)
	}

	// Even if a Sandbox with the same name is later created, the Failed snapshot
	// must never resurrect or bind to it.
	sb := &v1alpha1.Sandbox{
		TypeMeta:   metav1.TypeMeta{APIVersion: v1alpha1.GroupVersion.String(), Kind: "Sandbox"},
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns, UID: "new-sb-uid"},
		Spec:       v1alpha1.SandboxSpec{ClassName: "coding"},
		Status:     v1alpha1.SandboxStatus{Class: &v1alpha1.SandboxClassRef{Name: "coding", UID: "class-uid", Generation: 2}},
	}
	if _, err := w.dyn.Resource(sandboxcli.BoxeSandboxGVR).Namespace(ns).Create(ctx, toUnstructured(t, sb), metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	requeue, err = w.r.ReconcileSnapshot(ctx, ns, "snap-missing")
	if err != nil || requeue != 0 {
		t.Fatalf("reconcile after late sandbox: requeue=%v err=%v", requeue, err)
	}
	got = getSnapshot(t, w, "snap-missing")
	if got.Status.Phase != v1alpha1.SnapshotFailed || got.Labels[v1alpha1.LabelSnapshotNode] != "" {
		t.Fatalf("snapshot resurrected: phase=%q labels=%v", got.Status.Phase, got.Labels)
	}
}

func TestReconcileSnapshotLostOnMissingNode(t *testing.T) {
	ctx := context.Background()
	snap := &v1alpha1.SandboxSnapshot{
		TypeMeta: metav1.TypeMeta{APIVersion: v1alpha1.GroupVersion.String(), Kind: "SandboxSnapshot"},
		ObjectMeta: metav1.ObjectMeta{
			Name: "snap-lost", Namespace: ns, UID: "snap-uid-3",
			Finalizers: []string{v1alpha1.SnapshotFinalizer},
			Labels:     map[string]string{v1alpha1.LabelSnapshotNode: "vanished-node"},
		},
		Spec:   v1alpha1.SandboxSnapshotSpec{SourceSandbox: name},
		Status: v1alpha1.SandboxSnapshotStatus{Phase: v1alpha1.SnapshotReady, Node: "vanished-node"},
	}
	w := newSnapshotWorld(t, nil, toUnstructured(t, snap))

	requeue, err := w.r.ReconcileSnapshot(ctx, ns, "snap-lost")
	if err != nil || requeue != w.r.Resync {
		t.Fatalf("requeue=%v err=%v", requeue, err)
	}
	got := getSnapshot(t, w, "snap-lost")
	if got.Status.Phase != v1alpha1.SnapshotLost {
		t.Fatalf("phase = %q, want Lost", got.Status.Phase)
	}
}

func TestReconcileSnapshotDeletionAndCleanedUpGC(t *testing.T) {
	ctx := context.Background()
	delTime := metav1.NewTime(now)
	node := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "boxe-worker"}}
	snap := &v1alpha1.SandboxSnapshot{
		TypeMeta: metav1.TypeMeta{APIVersion: v1alpha1.GroupVersion.String(), Kind: "SandboxSnapshot"},
		ObjectMeta: metav1.ObjectMeta{
			Name: "snap-del", Namespace: ns, UID: "snap-uid-4",
			DeletionTimestamp: &delTime,
			Finalizers:        []string{v1alpha1.SnapshotFinalizer},
			Labels:            map[string]string{v1alpha1.LabelSnapshotNode: "boxe-worker"},
		},
		Spec:   v1alpha1.SandboxSnapshotSpec{SourceSandbox: name},
		Status: v1alpha1.SandboxSnapshotStatus{Phase: v1alpha1.SnapshotReady, Node: "boxe-worker"},
	}
	w := newSnapshotWorld(t, []runtime.Object{node}, toUnstructured(t, snap))

	// Node exists and CleanedUp is not True -> finalizer must stay.
	requeue, err := w.r.ReconcileSnapshot(ctx, ns, "snap-del")
	if err != nil || requeue != RequeuePending {
		t.Fatalf("before CleanedUp: requeue=%v err=%v", requeue, err)
	}
	got := getSnapshot(t, w, "snap-del")
	if len(got.Finalizers) != 1 {
		t.Fatalf("finalizer released prematurely: %v", got.Finalizers)
	}

	// Runner marks CleanedUp=True -> controller releases finalizer.
	st := got.Status
	meta.SetStatusCondition(&st.Conditions, metav1.Condition{
		Type: v1alpha1.ConditionCleanedUp, Status: metav1.ConditionTrue, Reason: "CleanedUp",
	})
	if err := w.r.patchSnapshotStatus(ctx, ns, "snap-del", st); err != nil {
		t.Fatal(err)
	}
	requeue, err = w.r.ReconcileSnapshot(ctx, ns, "snap-del")
	if err != nil || requeue != 0 {
		t.Fatalf("after CleanedUp: requeue=%v err=%v", requeue, err)
	}
	got = getSnapshot(t, w, "snap-del")
	if len(got.Finalizers) != 0 {
		t.Fatalf("finalizer not released after CleanedUp=True: %v", got.Finalizers)
	}
}

func TestFromSnapshotNodePinningResourcesAndAnchorNetPol(t *testing.T) {
	ctx := context.Background()
	snapName := "snap-ready"
	snap := &v1alpha1.SandboxSnapshot{
		TypeMeta: metav1.TypeMeta{APIVersion: v1alpha1.GroupVersion.String(), Kind: "SandboxSnapshot"},
		ObjectMeta: metav1.ObjectMeta{
			Name: snapName, Namespace: ns, UID: "snap-uid-ready",
		},
		Spec: v1alpha1.SandboxSnapshotSpec{SourceSandbox: "src-box"},
		Status: v1alpha1.SandboxSnapshotStatus{
			Phase: v1alpha1.SnapshotReady,
			Node:  "node-a",
			Class: &v1alpha1.SandboxClassRef{Name: "coding", UID: "class-uid", Generation: 2},
			Resources: &v1alpha1.Resources{
				CPU:    "1",
				Memory: "512Mi",
			},
		},
	}
	sb := boxeWith("", map[string]any{
		"className":    "coding",
		"fromSnapshot": snapName,
	})
	w := newSnapshotWorld(t, []runtime.Object{egressService()}, class(classSpec()), toUnstructured(t, snap), sb)

	if _, err := w.r.Reconcile(ctx, ns, name); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}

	// Verify Anchor Pod was pinned to node-a, inherited 512Mi memory, and set vm-spec.fromSnapshot.
	pod, err := w.kube.CoreV1().Pods(ns).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Anchor Pod not created: %v", err)
	}
	if pod.Spec.NodeSelector["kubernetes.io/hostname"] != "node-a" {
		t.Fatalf("nodeSelector = %v, want hostname=node-a", pod.Spec.NodeSelector)
	}
	vmSpec, err := podspec.Unmarshal(pod.Annotations[podspec.AnnotationVMSpec])
	if err != nil {
		t.Fatalf("unmarshal vm-spec: %v", err)
	}
	if vmSpec.FromSnapshot != "snap-uid-ready" {
		t.Fatalf("vmSpec.FromSnapshot = %q, want snap-uid-ready", vmSpec.FromSnapshot)
	}
	if vmSpec.MemoryMiB != 512 {
		t.Fatalf("vmSpec.MemoryMiB = %d, want 512 (inherited from snapshot)", vmSpec.MemoryMiB)
	}

	// Verify deny-all NetworkPolicy was created in ns.
	np, err := w.kube.NetworkingV1().NetworkPolicies(ns).Get(ctx, AnchorDenyAllNetPolName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("deny-all NetworkPolicy not created: %v", err)
	}
	if len(np.Spec.PolicyTypes) != 2 || np.Spec.PolicyTypes[0] != networkingv1.PolicyTypeIngress || np.Spec.PolicyTypes[1] != networkingv1.PolicyTypeEgress {
		t.Fatalf("policyTypes = %v, want [Ingress Egress]", np.Spec.PolicyTypes)
	}
	if len(np.Spec.Ingress) != 0 || len(np.Spec.Egress) != 0 {
		t.Fatalf("expected empty ingress/egress rules, got %+v", np.Spec)
	}
	if len(np.Spec.PodSelector.MatchExpressions) != 1 || np.Spec.PodSelector.MatchExpressions[0].Key != "boxe.ai/class" || np.Spec.PodSelector.MatchExpressions[0].Operator != metav1.LabelSelectorOpExists {
		t.Fatalf("unexpected podSelector: %+v", np.Spec.PodSelector)
	}
}

func TestFromSnapshotRefusesClassChangedAndTerminating(t *testing.T) {
	ctx := context.Background()
	t.Run("ClassChanged", func(t *testing.T) {
		snapName := "snap-stale-class"
		snap := &v1alpha1.SandboxSnapshot{
			TypeMeta:   metav1.TypeMeta{APIVersion: v1alpha1.GroupVersion.String(), Kind: "SandboxSnapshot"},
			ObjectMeta: metav1.ObjectMeta{Name: snapName, Namespace: ns, UID: "snap-uid-stale"},
			Spec:       v1alpha1.SandboxSnapshotSpec{SourceSandbox: "src-box"},
			Status: v1alpha1.SandboxSnapshotStatus{
				Phase: v1alpha1.SnapshotReady,
				Node:  "node-a",
				Class: &v1alpha1.SandboxClassRef{Name: "coding", UID: "class-uid", Generation: 1}, // class is gen 2
			},
		}
		sb := boxeWith("", map[string]any{"className": "coding", "fromSnapshot": snapName})
		w := newSnapshotWorld(t, []runtime.Object{egressService()}, class(classSpec()), toUnstructured(t, snap), sb)

		if _, err := w.r.Reconcile(ctx, ns, name); err != nil {
			t.Fatalf("Reconcile: %v", err)
		}
		if _, err := w.kube.CoreV1().Pods(ns).Get(ctx, name, metav1.GetOptions{}); err == nil {
			t.Fatal("Pod was created despite ClassChanged")
		}
		st := readSandboxStatus(t, w)
		if st.Phase != v1alpha1.SandboxFailed {
			t.Fatalf("phase = %q, want Failed", st.Phase)
		}
		if c := meta.FindStatusCondition(st.Conditions, v1alpha1.ConditionReady); c == nil || c.Reason != v1alpha1.ReasonClassChanged {
			t.Fatalf("Ready condition = %+v, want Reason=%s", c, v1alpha1.ReasonClassChanged)
		}
	})

	t.Run("TerminatingSnapshot", func(t *testing.T) {
		snapName := "snap-term"
		delTime := metav1.NewTime(now)
		snap := &v1alpha1.SandboxSnapshot{
			TypeMeta:   metav1.TypeMeta{APIVersion: v1alpha1.GroupVersion.String(), Kind: "SandboxSnapshot"},
			ObjectMeta: metav1.ObjectMeta{Name: snapName, Namespace: ns, UID: "snap-uid-term", DeletionTimestamp: &delTime},
			Spec:       v1alpha1.SandboxSnapshotSpec{SourceSandbox: "src-box"},
			Status: v1alpha1.SandboxSnapshotStatus{
				Phase: v1alpha1.SnapshotReady,
				Node:  "node-a",
				Class: &v1alpha1.SandboxClassRef{Name: "coding", UID: "class-uid", Generation: 2},
			},
		}
		sb := boxeWith("", map[string]any{"className": "coding", "fromSnapshot": snapName})
		w := newSnapshotWorld(t, []runtime.Object{egressService()}, class(classSpec()), toUnstructured(t, snap), sb)

		if _, err := w.r.Reconcile(ctx, ns, name); err != nil {
			t.Fatalf("Reconcile: %v", err)
		}
		if _, err := w.kube.CoreV1().Pods(ns).Get(ctx, name, metav1.GetOptions{}); err == nil {
			t.Fatal("Pod was created from terminating snapshot")
		}
		st := readSandboxStatus(t, w)
		if st.Phase != v1alpha1.SandboxFailed {
			t.Fatalf("phase = %q, want Failed", st.Phase)
		}
		if c := meta.FindStatusCondition(st.Conditions, v1alpha1.ConditionReady); c == nil || c.Reason != v1alpha1.ReasonSnapshotNotReady {
			t.Fatalf("Ready condition = %+v, want Reason=%s", c, v1alpha1.ReasonSnapshotNotReady)
		}
	})
}

func TestSpecPausedPhasesAndResync(t *testing.T) {
	ctx := context.Background()

	t.Run("RunningNotReadyBecomesPausedWithResync", func(t *testing.T) {
		sb := boxeWith("", map[string]any{"className": "coding", "paused": true})
		pod := ownedPod(corev1.PodRunning, false)
		rawSpec, _ := (podspec.VMSpec{Image: "alpine", VCPUs: 1, MemoryMiB: 256, Paused: false}).Marshal()
		pod.Annotations = map[string]string{podspec.AnnotationVMSpec: rawSpec}
		w := newSnapshotWorld(t, []runtime.Object{pod}, sb)

		requeue, err := w.r.Reconcile(ctx, ns, name)
		if err != nil {
			t.Fatalf("Reconcile: %v", err)
		}
		if requeue != w.r.Resync {
			t.Fatalf("requeue = %v, want r.Resync (%v)", requeue, w.r.Resync)
		}
		st := readSandboxStatus(t, w)
		if st.Phase != v1alpha1.SandboxPaused {
			t.Fatalf("phase = %q, want Paused", st.Phase)
		}
		// Verify vm-spec annotation on Anchor Pod was patched with paused=true.
		gotPod, err := w.kube.CoreV1().Pods(ns).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		gotVM, err := podspec.Unmarshal(gotPod.Annotations[podspec.AnnotationVMSpec])
		if err != nil || !gotVM.Paused {
			t.Fatalf("Anchor Pod vm-spec paused = %v (err=%v), want true", gotVM.Paused, err)
		}
	})

	t.Run("PodPendingNotFalselyPaused", func(t *testing.T) {
		sb := boxeWith("", map[string]any{"className": "coding", "paused": true})
		pod := ownedPod(corev1.PodPending, false)
		w := newSnapshotWorld(t, []runtime.Object{pod}, sb)

		requeue, err := w.r.Reconcile(ctx, ns, name)
		if err != nil {
			t.Fatalf("Reconcile: %v", err)
		}
		if requeue != RequeuePending {
			t.Fatalf("requeue = %v, want RequeuePending (%v)", requeue, RequeuePending)
		}
		st := readSandboxStatus(t, w)
		if st.Phase != v1alpha1.SandboxPending {
			t.Fatalf("phase = %q, want Pending (PodPending must not be falsely Paused)", st.Phase)
		}
	})
}

func readSandboxStatus(t *testing.T, w *world) v1alpha1.SandboxStatus {
	t.Helper()
	u, err := w.dyn.Resource(sandboxcli.BoxeSandboxGVR).Namespace(ns).Get(context.Background(), name, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var sb v1alpha1.Sandbox
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(u.Object, &sb); err != nil {
		t.Fatal(err)
	}
	return sb.Status
}

var _ = types.UID("")
