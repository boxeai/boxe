package sandboxreconcile

import (
	"context"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"

	"github.com/samueltorres/boxe/api/v1alpha1"
	"github.com/samueltorres/boxe/internal/sandboxbinding"
	"github.com/samueltorres/boxe/internal/sandboxrender"
)

const (
	spName = "coding-warm"
	spUID  = "pool-uid-1"
)

var spBackend = sandboxrender.BackendName(spUID)

func sandboxPool(name, uid string, replicas int64) *unstructured.Unstructured {
	o := &unstructured.Unstructured{Object: map[string]any{"apiVersion": v1alpha1.GroupVersion.String(), "kind": "SandboxPool",
		"metadata": map[string]any{"name": name, "namespace": ns, "generation": int64(1)},
		"spec":     map[string]any{"className": "coding", "replicas": replicas}}}
	o.SetUID(types.UID(uid))
	return o
}

// exactBoxe is a Sandbox whose spec is exactly {className: coding}.
func exactBoxe(stamp string) *unstructured.Unstructured {
	return boxeWith(stamp, map[string]any{"className": "coding"})
}

func (w *world) reconcilePool(name string) {
	w.t.Helper()
	if _, err := w.r.ReconcilePool(context.Background(), ns, name); err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) get(gvrObj *unstructured.Unstructured, name string) *unstructured.Unstructured {
	w.t.Helper()
	o, err := w.dyn.Resource(gvrOf(gvrObj)).Namespace(ns).Get(context.Background(), name, metav1.GetOptions{})
	if err != nil {
		return nil
	}
	return o
}

var (
	kindTemplate = &unstructured.Unstructured{Object: map[string]any{"kind": "SandboxTemplate"}}
	kindWarmPool = &unstructured.Unstructured{Object: map[string]any{"kind": "SandboxWarmPool"}}
	kindPool     = &unstructured.Unstructured{Object: map[string]any{"kind": "SandboxPool"}}
)

func (w *world) poolStatus(name string) v1alpha1.SandboxPoolStatus {
	w.t.Helper()
	var p v1alpha1.SandboxPool
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(w.get(kindPool, name).Object, &p); err != nil {
		w.t.Fatal(err)
	}
	return p.Status
}

func poolReady(st v1alpha1.SandboxPoolStatus) string {
	c := meta.FindStatusCondition(st.Conditions, v1alpha1.ConditionReady)
	if c == nil {
		return "<none>"
	}
	return string(c.Status) + "/" + c.Reason
}

func poolOf(o *unstructured.Unstructured) *v1alpha1.SandboxPool {
	var p v1alpha1.SandboxPool
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(o.Object, &p); err != nil {
		panic(err)
	}
	return &p
}

// A pool renders its class, with no Sandbox's choices, into a template and
// a warm pool of its replicas with the Recreate strategy, both its own.
func TestPoolRenders(t *testing.T) {
	sp := sandboxPool(spName, spUID, 2)
	w := newWorld(t, nil, class(classSpec()), sp)
	w.reconcilePool(spName)
	p := poolOf(sp)
	tm := w.get(kindTemplate, spBackend)
	wp := w.get(kindWarmPool, spBackend)
	if tm == nil || wp == nil || !sandboxrender.PoolControls(p, tm) || !sandboxrender.PoolControls(p, wp) {
		t.Fatalf("template %v, warm pool %v", tm, wp)
	}
	if tm.GetAnnotations()[sandboxrender.AnnotationRendered] == "" {
		t.Fatal("no rendered hash")
	}
	l, _, _ := unstructured.NestedStringMap(tm.Object, "spec", "podTemplate", "metadata", "labels")
	if l["boxe.dev/class"] != "coding" || l["boxe.dev/profile"] != "coding" {
		t.Fatalf("pod labels %v", l)
	}
	cs, _, _ := unstructured.NestedSlice(tm.Object, "spec", "podTemplate", "spec", "containers")
	main := cs[0].(map[string]any)
	if main["image"] != "python:3.13-alpine" || main["ports"] != nil || main["command"] != nil {
		t.Fatalf("a pool's VM takes every default: %v", main)
	}
	if r, _, _ := unstructured.NestedInt64(wp.Object, "spec", "replicas"); r != 2 {
		t.Fatalf("replicas %d", r)
	}
	if s, _, _ := unstructured.NestedString(wp.Object, "spec", "updateStrategy", "type"); s != "Recreate" {
		t.Fatalf("update strategy %q", s)
	}
	st := w.poolStatus(spName)
	if poolReady(st) != "True/Rendered" || st.WarmPool != spBackend || st.Class == nil || st.Class.Generation != 2 {
		t.Fatalf("status %+v", st)
	}
}

// The pool follows its class and its replicas: a class change renders the
// template again; a replica change updates the warm pool.
func TestPoolFollowsClass(t *testing.T) {
	sp := sandboxPool(spName, spUID, 1)
	w := newWorld(t, nil, class(classSpec()), sp)
	w.reconcilePool(spName)
	before := w.get(kindTemplate, spBackend).GetAnnotations()[sandboxrender.AnnotationRendered]

	changed := classSpec()
	changed["labels"] = map[string]any{"boxe.dev/profile": "coding-v2"}
	c := class(changed)
	c.SetGeneration(3)
	if _, err := w.dyn.Resource(ClassGVR).Update(context.Background(), c, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	sp2 := w.get(kindPool, spName)
	_ = unstructured.SetNestedField(sp2.Object, int64(3), "spec", "replicas")
	if _, err := w.dyn.Resource(PoolGVR).Namespace(ns).Update(context.Background(), sp2, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	w.reconcilePool(spName)
	tm := w.get(kindTemplate, spBackend)
	if tm.GetAnnotations()[sandboxrender.AnnotationRendered] == before {
		t.Fatal("the template was not rendered again")
	}
	if l, _, _ := unstructured.NestedStringMap(tm.Object, "spec", "podTemplate", "metadata", "labels"); l["boxe.dev/profile"] != "coding-v2" {
		t.Fatalf("pod labels %v", l)
	}
	if r, _, _ := unstructured.NestedInt64(w.get(kindWarmPool, spBackend).Object, "spec", "replicas"); r != 3 {
		t.Fatalf("replicas %d", r)
	}
	if st := w.poolStatus(spName); st.Class.Generation != 3 {
		t.Fatalf("status %+v", st)
	}
}

// A class that is gone, or no longer renders, scales the warm pool to zero:
// no warm VM is kept of a class boxe would not render now.
func TestPoolFailsClosed(t *testing.T) {
	sp := sandboxPool(spName, spUID, 2)
	w := newWorld(t, nil, class(classSpec()), sp)
	w.reconcilePool(spName)
	bad := classSpec()
	bad["runtimeClassName"] = "runc"
	if _, err := w.dyn.Resource(ClassGVR).Update(context.Background(), class(bad), metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	w.reconcilePool(spName)
	if st := w.poolStatus(spName); poolReady(st) != "False/ClassNotAccepted" {
		t.Fatalf("status %+v", st)
	}
	if r, _, _ := unstructured.NestedInt64(w.get(kindWarmPool, spBackend).Object, "spec", "replicas"); r != 0 {
		t.Fatalf("replicas %d", r)
	}
	if err := w.dyn.Resource(ClassGVR).Delete(context.Background(), "coding", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	w.reconcilePool(spName)
	if st := w.poolStatus(spName); poolReady(st) != "False/ClassNotFound" {
		t.Fatalf("status %+v", st)
	}
}

// A template or warm pool of the pool's backend name that the pool does
// not control is never adopted or changed.
func TestPoolNeverAdopts(t *testing.T) {
	sp := sandboxPool(spName, spUID, 2)
	planted := sandboxrender.PoolWarmPool(poolOf(sp))
	planted.SetOwnerReferences(nil)
	_ = unstructured.SetNestedField(planted.Object, int64(7), "spec", "replicas")
	w := newWorld(t, nil, class(classSpec()), sp, planted)
	w.reconcilePool(spName)
	if st := w.poolStatus(spName); poolReady(st) != "False/BackendNotOwned" {
		t.Fatalf("status %+v", st)
	}
	got := w.get(kindWarmPool, spBackend)
	if r, _, _ := unstructured.NestedInt64(got.Object, "spec", "replicas"); r != 7 || len(got.GetOwnerReferences()) != 0 {
		t.Fatalf("planted warm pool changed: %v", got.Object)
	}
}

// A Sandbox whose spec is exactly {className} claims from its namespace's
// rendered pool of that class, and renders nothing of its own.
func TestExactSandboxClaimsFromPool(t *testing.T) {
	// Two pools of the class: the first by name is taken.
	w := newWorld(t, nil, class(classSpec()), exactBoxe("alice"), sandboxPool("z-pool", "pool-uid-z", 1), sandboxPool(spName, spUID, 1))
	w.reconcilePool("z-pool")
	w.reconcilePool(spName)
	if err := w.reconcile(); err != nil {
		t.Fatal(err)
	}
	c := w.claim()
	if c == nil {
		t.Fatal("no claim")
	}
	if claimWarmPool(c) != spBackend {
		t.Fatalf("claim names %q, want the pool's %q", claimWarmPool(c), spBackend)
	}
	if !stamped(c, "alice") || !controls(sandboxOf(exactBoxe("alice")), c) {
		t.Fatalf("claim %v", c.Object)
	}
	if w.get(kindTemplate, poolName) != nil || w.get(kindWarmPool, poolName) != nil {
		t.Fatal("a pooled Sandbox rendered its own backend")
	}
	st := w.status()
	if st.Pool != spName || st.WarmPool != spBackend || st.Class == nil || st.Class.Generation != 2 || claimedReason(st) != "True/Claimed" {
		t.Fatalf("status %+v", st)
	}
	// Later reconciles keep it pooled, and never render.
	if err := w.reconcile(); err != nil {
		t.Fatal(err)
	}
	if st := w.status(); st.Pool != spName || w.get(kindTemplate, poolName) != nil {
		t.Fatalf("status %+v", st)
	}
}

// Any field beside className starts the Sandbox cold, pool or not; so does
// a pool of another class, or none.
func TestOverridesStartCold(t *testing.T) {
	for name, spec := range map[string]map[string]any{
		"ports":     {"className": "coding", "ports": []any{int64(8080)}},
		"image":     {"className": "coding", "image": "python:3.13-alpine"},
		"command":   {"className": "coding", "command": []any{"sleep", "1"}},
		"args":      {"className": "coding", "args": []any{"1"}},
		"env":       {"className": "coding", "env": []any{map[string]any{"name": "A", "value": "b"}}},
		"resources": {"className": "coding", "resources": map[string]any{"memory": "256Mi"}},
	} {
		w := newWorld(t, nil, class(classSpec()), boxeWith("alice", spec), sandboxPool(spName, spUID, 1))
		w.reconcilePool(spName)
		if err := w.reconcile(); err != nil {
			t.Fatal(err)
		}
		if c := w.claim(); c == nil || claimWarmPool(c) != poolName {
			t.Fatalf("%s: claim %v", name, c)
		}
		if st := w.status(); st.Pool != "" {
			t.Fatalf("%s: status %+v", name, st)
		}
	}
	other := sandboxPool(spName, spUID, 1)
	_ = unstructured.SetNestedField(other.Object, "other", "spec", "className")
	w := newWorld(t, nil, class(classSpec()), exactBoxe("alice"), other)
	if err := w.reconcile(); err != nil {
		t.Fatal(err)
	}
	if c := w.claim(); c == nil || claimWarmPool(c) != poolName {
		t.Fatalf("pool of another class: claim %v", c)
	}
}

// A pool whose template is not the class as it renders now (the class
// changed and the pool has not caught up) is not claimed from: the
// Sandbox starts cold from the class as it is. Nor is one whose backend
// another made.
func TestStalePoolNotClaimed(t *testing.T) {
	w := newWorld(t, nil, class(classSpec()), exactBoxe("alice"), sandboxPool(spName, spUID, 1))
	w.reconcilePool(spName)
	changed := classSpec()
	changed["env"] = []any{map[string]any{"name": "MODE", "value": "v2"}}
	c := class(changed)
	c.SetGeneration(3)
	if _, err := w.dyn.Resource(ClassGVR).Update(context.Background(), c, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := w.reconcile(); err != nil {
		t.Fatal(err)
	}
	if cl := w.claim(); cl == nil || claimWarmPool(cl) != poolName {
		t.Fatalf("claim %v", cl)
	}
	if st := w.status(); st.Pool != "" || st.Class.Generation != 3 {
		t.Fatalf("status %+v", st)
	}

	// A warm pool of the pool's name that the pool does not control.
	planted := sandboxrender.PoolWarmPool(poolOf(sandboxPool(spName, spUID, 1)))
	planted.SetOwnerReferences(nil)
	tm, err := sandboxrender.PoolTemplate(poolOf(sandboxPool(spName, spUID, 1)), renderPod(t))
	if err != nil {
		t.Fatal(err)
	}
	w = newWorld(t, nil, class(classSpec()), exactBoxe("alice"), sandboxPool(spName, spUID, 1), planted, tm)
	if err := w.reconcile(); err != nil {
		t.Fatal(err)
	}
	if cl := w.claim(); cl == nil || claimWarmPool(cl) != poolName {
		t.Fatalf("planted warm pool: claim %v", cl)
	}
}

func renderPod(t *testing.T) corev1.PodTemplateSpec {
	t.Helper()
	var c v1alpha1.SandboxClass
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(class(classSpec()).Object, &c); err != nil {
		t.Fatal(err)
	}
	pod, ref := sandboxrender.Render(&c, sandboxrender.PoolSandbox(poolOf(sandboxPool(spName, spUID, 1))), renderSettings)
	if ref != nil {
		t.Fatal(ref)
	}
	return pod
}

// A pooled claim whose pool went away before agent-sandbox gave it a VM is
// deleted and made again, cold; one that has a VM is left alone.
func TestPoolGoneRestartsClaim(t *testing.T) {
	w := newWorld(t, nil, class(classSpec()), exactBoxe("alice"), sandboxPool(spName, spUID, 1))
	w.reconcilePool(spName)
	if err := w.reconcile(); err != nil || claimWarmPool(w.claim()) != spBackend {
		t.Fatalf("%v %v", err, w.claim())
	}
	for _, o := range []*unstructured.Unstructured{kindPool, kindWarmPool, kindTemplate} {
		n := spBackend
		if o == kindPool {
			n = spName
		}
		if err := w.dyn.Resource(gvrOf(o)).Namespace(ns).Delete(context.Background(), n, metav1.DeleteOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.reconcile(); err != nil {
		t.Fatal(err)
	}
	if w.claim() != nil {
		t.Fatal("the unbound pooled claim was kept")
	}
	if err := w.reconcile(); err != nil {
		t.Fatal(err)
	}
	if c := w.claim(); c == nil || claimWarmPool(c) != poolName {
		t.Fatalf("not made again cold: %v", c)
	}

	// Bound: left alone.
	w = newWorld(t, nil, class(classSpec()), exactBoxe("alice"), sandboxPool(spName, spUID, 1))
	w.reconcilePool(spName)
	if err := w.reconcile(); err != nil {
		t.Fatal(err)
	}
	c := w.claim()
	_ = unstructured.SetNestedField(c.Object, sbxName, "status", "sandbox", "name")
	if _, err := w.dyn.Resource(sandboxbinding.ClaimGVR).Namespace(ns).Update(context.Background(), c, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := w.dyn.Resource(sandboxbinding.WarmPoolGVR).Namespace(ns).Delete(context.Background(), spBackend, metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := w.reconcile(); err != nil {
		t.Fatal(err)
	}
	if c := w.claim(); c == nil || claimWarmPool(c) != spBackend {
		t.Fatalf("a bound claim was touched: %v", c)
	}
	if st := w.status(); st.Pool != spName {
		t.Fatalf("status %+v", st)
	}
}

// agent-sandbox records warm and cold; the status says Warm and Cold.
func TestLaunch(t *testing.T) {
	for in, want := range map[string]string{"warm": "Warm", "cold": "Cold", "": "", "Warm": "", "other": ""} {
		if got := Launch(in); got != want {
			t.Errorf("Launch(%q) = %q, want %q", in, got, want)
		}
	}
}
