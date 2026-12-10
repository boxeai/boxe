package sandboxreconcile

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	kubefake "k8s.io/client-go/kubernetes/fake"
	clienttesting "k8s.io/client-go/testing"

	"github.com/boxeai/boxe/api/v1alpha1"
	"github.com/boxeai/boxe/internal/installsettings"
	"github.com/boxeai/boxe/internal/sandboxcli"
	"github.com/boxeai/boxe/internal/sandboxrender"
)

const (
	ns      = "research"
	name    = "alice-coding"
	boxeUID = "boxe-uid-1"
	podUID  = "pod-uid-1"
)

var now = time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)

func u(apiVersion, kind, name, uid string, spec map[string]any) *unstructured.Unstructured {
	o := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": apiVersion, "kind": kind,
		"metadata": map[string]any{"name": name, "namespace": ns}, "spec": spec,
	}}
	if uid != "" {
		o.SetUID(types.UID(uid))
	}
	return o
}

func boxeWith(_ string, spec map[string]any) *unstructured.Unstructured {
	return u(v1alpha1.GroupVersion.String(), "Sandbox", name, boxeUID, spec)
}

func boxe(stamp string) *unstructured.Unstructured {
	return boxeWith(stamp, map[string]any{"className": "coding", "env": []any{map[string]any{"name": "TASK", "value": "test"}}})
}

func classSpec() map[string]any {
	return map[string]any{
		"runtimeClassName": "kata-qemu",
		"image":            map[string]any{"default": "python:3.13-alpine", "allowed": []any{"ghcr.io/acme/"}},
		"resources":        map[string]any{"default": map[string]any{"cpu": "1", "memory": "256Mi"}, "max": map[string]any{"memory": "1Gi"}},
		"labels":           map[string]any{"boxe.ai/profile": "coding"},
		"env":              []any{map[string]any{"name": "MODE", "value": "agent"}},
	}
}

func class(spec map[string]any) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": v1alpha1.GroupVersion.String(), "kind": "SandboxClass",
		"metadata": map[string]any{"name": "coding", "uid": "class-uid", "generation": int64(2)}, "spec": spec,
	}}
}

var renderSettings = sandboxrender.Settings{
	RuntimeClasses: []string{"kata-qemu"},
	ForwarderImage: "localhost:5001/boxe/boxe:dev",
	TrustDomain:    "boxe.local",
}

func egressService() *corev1.Service {
	return &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: installsettings.Namespace, Name: "boxe-egress"},
		Spec:       corev1.ServiceSpec{ClusterIP: "10.96.0.84"},
	}
}

func ownedPod(phase corev1.PodPhase, ready bool) *corev1.Pod {
	yes := true
	p := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ns, Name: name, UID: podUID,
			Labels:          map[string]string{"boxe.ai/profile": "coding", "boxe.ai/class": "coding"},
			OwnerReferences: []metav1.OwnerReference{{APIVersion: v1alpha1.GroupVersion.String(), Kind: "Sandbox", Name: name, UID: boxeUID, Controller: &yes}},
		},
		Spec:   corev1.PodSpec{NodeName: "boxe-worker", Containers: []corev1.Container{{Name: "main"}}},
		Status: corev1.PodStatus{Phase: phase, PodIP: "10.0.0.5"},
	}
	if ready {
		p.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}
	}
	return p
}

type world struct {
	t    *testing.T
	dyn  *dynamicfake.FakeDynamicClient
	kube *kubefake.Clientset
	r    *Reconciler
}

func newWorld(t *testing.T, kube []runtime.Object, objs ...*unstructured.Unstructured) *world {
	t.Helper()
	w := &world{t: t}
	kinds := map[schema.GroupVersionResource]string{ClassGVR: "SandboxClassList"}
	for k, v := range sandboxcli.ListKinds {
		kinds[k] = v
	}
	w.dyn = dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), kinds)
	for _, o := range objs {
		gvr := gvrOf(o)
		var err error
		if gvr == ClassGVR {
			_, err = w.dyn.Resource(gvr).Create(context.Background(), o, metav1.CreateOptions{})
		} else {
			_, err = w.dyn.Resource(gvr).Namespace(ns).Create(context.Background(), o, metav1.CreateOptions{})
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	kube = append([]runtime.Object{egressService()}, kube...)
	w.kube = kubefake.NewClientset(kube...)
	w.r = &Reconciler{
		Dynamic: w.dyn, Kube: w.kube, TrustDomain: "boxe.local",
		Resync: 30 * time.Second, Render: renderSettings,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: func() time.Time { return now },
	}
	return w
}

func gvrOf(o *unstructured.Unstructured) schema.GroupVersionResource {
	switch o.GetKind() {
	case "SandboxClass":
		return ClassGVR
	case "Sandbox":
		return sandboxcli.BoxeSandboxGVR
	}
	panic(o.GetKind())
}

func (w *world) reconcile() error {
	w.t.Helper()
	_, err := w.r.Reconcile(context.Background(), ns, name)
	return err
}

func (w *world) pod() *corev1.Pod {
	w.t.Helper()
	p, err := w.kube.CoreV1().Pods(ns).Get(context.Background(), name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		w.t.Fatal(err)
	}
	return p
}

func (w *world) status() v1alpha1.SandboxStatus {
	w.t.Helper()
	o, err := w.dyn.Resource(sandboxcli.BoxeSandboxGVR).Namespace(ns).Get(context.Background(), name, metav1.GetOptions{})
	if err != nil {
		w.t.Fatal(err)
	}
	var sb v1alpha1.Sandbox
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(o.Object, &sb); err != nil {
		w.t.Fatal(err)
	}
	return sb.Status
}

func podCreatedReason(st v1alpha1.SandboxStatus) string {
	c := meta.FindStatusCondition(st.Conditions, v1alpha1.ConditionPodCreated)
	if c == nil {
		return "<none>"
	}
	return string(c.Status) + "/" + c.Reason
}

// The Pod is the Sandbox's: same name, a controller ownerReference by UID,
// class labels, and Pending status until Running & Ready.
func TestCreatesThePod(t *testing.T) {
	w := newWorld(t, nil, boxe("alice"), class(classSpec()))
	var created *corev1.Pod
	w.kube.PrependReactor("create", "pods", func(a clienttesting.Action) (bool, runtime.Object, error) {
		created = a.(clienttesting.CreateAction).GetObject().(*corev1.Pod).DeepCopy()
		return false, nil, nil
	})
	if err := w.reconcile(); err != nil {
		t.Fatal(err)
	}
	if created == nil {
		t.Fatal("no Pod created")
	}
	if len(created.Annotations) != 1 || created.Annotations["boxe.ai/vm-spec"] == "" {
		t.Fatalf("annotations %v", created.Annotations)
	}
	if created.Labels["boxe.ai/class"] != "coding" || created.Labels["boxe.ai/profile"] != "coding" {
		t.Fatalf("labels %v", created.Labels)
	}
	refs := created.OwnerReferences
	if len(refs) != 1 || refs[0].UID != boxeUID || refs[0].Kind != "Sandbox" || refs[0].APIVersion != v1alpha1.GroupVersion.String() ||
		refs[0].Name != name || refs[0].Controller == nil || !*refs[0].Controller {
		t.Fatalf("ownerReferences %+v", refs)
	}
	st := w.status()
	if st.Phase != v1alpha1.SandboxPending || podCreatedReason(st) != "True/PodCreated" ||
		st.Class == nil || st.Class.Name != "coding" || st.Class.UID != "class-uid" || st.Class.Generation != 2 {
		t.Fatalf("status %+v", st)
	}
	if st.Labels["boxe.ai/class"] != "coding" || st.Labels["boxe.ai/sandbox"] != name {
		t.Fatalf("labels %+v", st.Labels)
	}
}

func TestClassRefusals(t *testing.T) {
	badImage := classSpec()
	badImage["image"] = map[string]any{"default": "not a valid image!!"}
	for _, tc := range []struct {
		desc   string
		spec   map[string]any
		class  *unstructured.Unstructured
		reason string
	}{
		{"no class", map[string]any{"className": "coding"}, nil, v1alpha1.ReasonClassNotFound},
		{"a Sandbox from an older boxe", map[string]any{"template": "coding"}, class(classSpec()), v1alpha1.ReasonClassNotFound},
		{"invalid class image", map[string]any{"className": "coding"}, class(badImage), v1alpha1.ReasonClassNotAccepted},
		{"image outside allowed", map[string]any{"className": "coding", "image": "docker.io/library/python:3"}, class(classSpec()), v1alpha1.ReasonImageNotAllowed},
		{"memory above max", map[string]any{"className": "coding", "resources": map[string]any{"memory": "2Gi"}}, class(classSpec()), v1alpha1.ReasonResourcesNotAllowed},
		{"cpu above default, no max", map[string]any{"className": "coding", "resources": map[string]any{"cpu": "2"}}, class(classSpec()), v1alpha1.ReasonResourcesNotAllowed},
		{"env the class sets", map[string]any{"className": "coding", "env": []any{map[string]any{"name": "MODE", "value": "root"}}}, class(classSpec()), v1alpha1.ReasonEnvNotAllowed},
	} {
		objs := []*unstructured.Unstructured{boxeWith("alice", tc.spec)}
		if tc.class != nil {
			objs = append(objs, tc.class)
		}
		w := newWorld(t, nil, objs...)
		if err := w.reconcile(); err != nil {
			t.Fatalf("%s: %v", tc.desc, err)
		}
		if st := w.status(); st.Phase != v1alpha1.SandboxFailed || podCreatedReason(st) != "False/"+tc.reason {
			t.Errorf("%s: %+v", tc.desc, st)
		}
		if w.pod() != nil {
			t.Errorf("%s: a Pod was created", tc.desc)
		}
	}
	w := newWorld(t, nil, boxeWith("alice", map[string]any{
		"className": "coding", "image": "ghcr.io/acme/agent:1",
		"resources": map[string]any{"memory": "512Mi"},
	}), class(classSpec()))
	if err := w.reconcile(); err != nil || w.pod() == nil {
		t.Fatalf("an allowed Sandbox: %v %+v", err, w.status())
	}
}

// The class is read once when the Pod is created; a later change to it or its
// deletion leaves an existing Pod alone. If the Pod is deleted, it is rendered
// again against the current class.
func TestClassReadOnce(t *testing.T) {
	w := newWorld(t, nil, boxe("alice"), class(classSpec()))
	if err := w.reconcile(); err != nil || w.pod() == nil {
		t.Fatal(err)
	}
	tightened := classSpec()
	tightened["runtimeClassName"] = "runc"
	tc := class(tightened)
	tc.SetGeneration(3)
	if _, err := w.dyn.Resource(ClassGVR).Update(context.Background(), tc, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := w.reconcile(); err != nil {
		t.Fatal(err)
	}
	if st := w.status(); podCreatedReason(st) != "True/PodCreated" || st.Class.Generation != 2 {
		t.Fatalf("a running Sandbox changed with its class: %+v", st)
	}
	if err := w.dyn.Resource(ClassGVR).Delete(context.Background(), "coding", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := w.reconcile(); err != nil || podCreatedReason(w.status()) != "True/PodCreated" {
		t.Fatalf("a running Sandbox stopped with its class: %v %+v", err, w.status())
	}
	// Delete the Pod: re-creating checks the class again (now gone) and fails closed.
	if err := w.kube.CoreV1().Pods(ns).Delete(context.Background(), name, metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := w.reconcile(); err != nil {
		t.Fatal(err)
	}
	if st := w.status(); st.Phase != v1alpha1.SandboxFailed || podCreatedReason(st) != "False/ClassNotFound" {
		t.Fatalf("%+v", st)
	}
}

func TestUnreadableNoPod(t *testing.T) {
	w := newWorld(t, nil, boxe("alice"), class(classSpec()))
	w.dyn.PrependReactor("get", "sandboxes", func(a clienttesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(sandboxcli.BoxeSandboxGVR.GroupResource(), name, errString("no get"))
	})
	if err := w.reconcile(); err == nil {
		t.Fatal("no error")
	}
	if w.pod() != nil {
		t.Fatal("a Pod was created")
	}
	w.dyn.ReactionChain = w.dyn.ReactionChain[1:]
	if st := w.status(); st.Phase != v1alpha1.SandboxFailed || podCreatedReason(st) != "False/SandboxUnreadable" {
		t.Fatalf("%+v", st)
	}
}

type errString string

func (e errString) Error() string { return string(e) }

// An active Pod of the same name not controlled by this Sandbox is never adopted.
// A terminating foreign Pod triggers a Pending requeue without failing permanently.
func TestNeverAdoptsPod(t *testing.T) {
	direct := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, UID: "direct-uid"}}
	forged := ownedPod(corev1.PodRunning, true)
	forged.OwnerReferences[0].UID = "another-uid"
	for _, p := range []*corev1.Pod{direct, forged} {
		w := newWorld(t, []runtime.Object{p}, boxe("alice"), class(classSpec()))
		before := w.pod().DeepCopy()
		var writes int
		w.kube.PrependReactor("*", "pods", func(a clienttesting.Action) (bool, runtime.Object, error) {
			if v := a.GetVerb(); v != "get" && v != "list" && v != "watch" {
				writes++
			}
			return false, nil, nil
		})
		if err := w.reconcile(); err != nil {
			t.Fatal(err)
		}
		if writes != 0 {
			t.Fatalf("%d writes to the Pod", writes)
		}
		if after := w.pod(); after.UID != before.UID || len(after.OwnerReferences) != len(before.OwnerReferences) {
			t.Fatalf("Pod changed: %v", after)
		}
		if st := w.status(); st.Phase != v1alpha1.SandboxFailed || podCreatedReason(st) != "False/PodNotOwned" {
			t.Fatalf("%+v", st)
		}
	}

	terminating := direct.DeepCopy()
	terminating.DeletionTimestamp = ptr(metav1.NewTime(now))
	w := newWorld(t, []runtime.Object{terminating}, boxe("alice"), class(classSpec()))
	after, err := w.r.Reconcile(context.Background(), ns, name)
	if err != nil || after != RequeuePending {
		t.Fatalf("terminating Pod: after=%v err=%v", after, err)
	}
}

func ptr[T any](v T) *T { return &v }

func TestRefusedCreate(t *testing.T) {
	w := newWorld(t, nil, boxe("alice"), class(classSpec()))
	w.kube.PrependReactor("create", "pods", func(clienttesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(corev1.Resource("pods"), name, errString("ValidatingAdmissionPolicy 'boxe-sandbox-pod' denied request"))
	})
	after, err := w.r.Reconcile(context.Background(), ns, name)
	if err != nil || after != RequeueFailed {
		t.Fatalf("after=%v err=%v", after, err)
	}
	if w.pod() != nil {
		t.Fatal("a Pod exists")
	}
	st := w.status()
	c := meta.FindStatusCondition(st.Conditions, v1alpha1.ConditionPodCreated)
	if st.Phase != v1alpha1.SandboxFailed || c.Reason != v1alpha1.ReasonPodRefused || !strings.Contains(c.Message, "boxe-sandbox-pod") {
		t.Fatalf("%+v", st)
	}
}

func TestReady(t *testing.T) {
	p := ownedPod(corev1.PodRunning, true)
	w := newWorld(t, []runtime.Object{p}, boxe("alice"), class(classSpec()))
	after, err := w.r.Reconcile(context.Background(), ns, name)
	if err != nil {
		t.Fatal(err)
	}
	st := w.status()
	if st.Phase != v1alpha1.SandboxReady || st.SPIFFEID != "spiffe://boxe.local/ns/research/sandbox/alice-coding" ||
		st.Pod != name || st.PodUID != podUID || after != 30*time.Second {
		t.Fatalf("%+v (requeue %s)", st, after)
	}
	var patches int
	w.dyn.PrependReactor("patch", "sandboxes", func(clienttesting.Action) (bool, runtime.Object, error) {
		patches++
		return false, nil, nil
	})
	if err := w.reconcile(); err != nil {
		t.Fatal(err)
	}
	if patches != 0 {
		t.Fatalf("an unchanged status was written %d times", patches)
	}
}

func TestClassAccepted(t *testing.T) {
	bad := classSpec()
	bad["image"] = map[string]any{"default": "not a valid image!!"}
	for _, tc := range []struct {
		spec map[string]any
		want string
		msg  string
	}{
		{classSpec(), "True/Accepted", "makes Sandboxes"},
		{bad, "False/Invalid", "image.default"},
	} {
		w := newWorld(t, nil, class(tc.spec))
		if err := w.r.ReconcileClass(context.Background(), "coding"); err != nil {
			t.Fatal(err)
		}
		o, _ := w.dyn.Resource(ClassGVR).Get(context.Background(), "coding", metav1.GetOptions{})
		var c v1alpha1.SandboxClass
		_ = runtime.DefaultUnstructuredConverter.FromUnstructured(o.Object, &c)
		cond := meta.FindStatusCondition(c.Status.Conditions, v1alpha1.ConditionAccepted)
		if cond == nil || string(cond.Status)+"/"+cond.Reason != tc.want || !strings.Contains(cond.Message, tc.msg) || c.Status.ObservedGeneration != 2 {
			t.Errorf("%+v, want %s", c.Status, tc.want)
		}
		var patches int
		w.dyn.PrependReactor("patch", "sandboxclasses", func(clienttesting.Action) (bool, runtime.Object, error) {
			patches++
			return false, nil, nil
		})
		_ = w.r.ReconcileClass(context.Background(), "coding")
		if patches != 0 {
			t.Errorf("an unchanged class status was written")
		}
	}
}

func TestTTLReaping(t *testing.T) {
	created := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	now := created.Add(5 * time.Minute)

	spec := classSpec()
	spec["maxLifetime"] = "10m"
	sb := boxe("alice")
	sb.SetCreationTimestamp(metav1.NewTime(created))

	w := newWorld(t, nil, sb, class(spec))
	w.r.Now = func() time.Time { return now }

	// First reconcile: renders backend, computes ExpiresAt = created + 10m,
	// and caps requeue to remaining lifetime (or Pending interval if shorter).
	after, err := w.r.Reconcile(context.Background(), ns, name)
	if err != nil {
		t.Fatal(err)
	}
	st := w.status()
	if st.ExpiresAt == nil || !st.ExpiresAt.Time.Equal(created.Add(10*time.Minute)) {
		t.Fatalf("ExpiresAt = %v, want %v", st.ExpiresAt, created.Add(10*time.Minute))
	}
	if after <= 0 || after > 5*time.Minute {
		t.Fatalf("after = %s, want <= 5m", after)
	}

	// Advance past ExpiresAt: reconciler deletes the Sandbox with UID precondition.
	now = created.Add(10 * time.Minute)
	after, err = w.r.Reconcile(context.Background(), ns, name)
	if err != nil {
		t.Fatal(err)
	}
	if after != 0 {
		t.Fatalf("after = %s, want 0 after reaping", after)
	}
	if _, err := w.dyn.Resource(sandboxcli.BoxeSandboxGVR).Namespace(ns).Get(context.Background(), name, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected Sandbox to be deleted, got err=%v", err)
	}
}

func TestTTLRefused(t *testing.T) {
	spec := classSpec()
	spec["maxLifetime"] = "10m"
	sb := boxeWith("alice", map[string]any{"className": "coding", "ttl": "1h"})
	w := newWorld(t, nil, sb, class(spec))
	if err := w.reconcile(); err != nil {
		t.Fatal(err)
	}
	st := w.status()
	cond := meta.FindStatusCondition(st.Conditions, v1alpha1.ConditionPodCreated)
	if st.Phase != v1alpha1.SandboxFailed || cond == nil || cond.Reason != v1alpha1.ReasonTTLNotAllowed {
		t.Fatalf("got phase=%s cond=%+v, want Failed/TTLNotAllowed", st.Phase, cond)
	}
}
