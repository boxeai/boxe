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

	"github.com/samueltorres/boxe/api/v1alpha1"
	"github.com/samueltorres/boxe/internal/certrecord"
	"github.com/samueltorres/boxe/internal/sandboxbinding"
	"github.com/samueltorres/boxe/internal/sandboxcli"
	"github.com/samueltorres/boxe/internal/sandboxrender"
)

const (
	ns       = "research"
	name     = "alice-coding"
	boxeUID  = "boxe-uid-1"
	claimUID = "claim-uid-1"
	sbxName  = "coding-x7k2"
	sbxUID   = "sbx-uid-1"
	podUID   = "pod-uid-1"
	extV     = "extensions.agents.x-k8s.io/v1beta1"
)

var now = time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)

func u(apiVersion, kind, name, uid string, spec map[string]any) *unstructured.Unstructured {
	o := &unstructured.Unstructured{Object: map[string]any{"apiVersion": apiVersion, "kind": kind,
		"metadata": map[string]any{"name": name, "namespace": ns}, "spec": spec}}
	if uid != "" {
		o.SetUID(types.UID(uid))
	}
	return o
}

var poolName = sandboxrender.BackendName(boxeUID)

func boxeWith(stamp string, spec map[string]any) *unstructured.Unstructured {
	o := u(v1alpha1.GroupVersion.String(), "Sandbox", name, boxeUID, spec)
	if stamp != "" {
		o.SetAnnotations(map[string]string{AnnotationCreator: stamp})
	}
	return o
}

func boxe(stamp string) *unstructured.Unstructured {
	return boxeWith(stamp, map[string]any{"className": "coding", "ports": []any{int64(8080)}})
}

func sandboxOf(o *unstructured.Unstructured) *v1alpha1.Sandbox {
	var sb v1alpha1.Sandbox
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(o.Object, &sb); err != nil {
		panic(err)
	}
	return &sb
}

// classSpec is SandboxClass coding: NonRoot, label
// boxe.dev/profile: coding, image allowed only under ghcr.io/acme/.
func classSpec() map[string]any {
	return map[string]any{
		"runtimeClassName": "kata-qemu",
		"image":            map[string]any{"default": "python:3.13-alpine", "allowed": []any{"ghcr.io/acme/"}},
		"resources":        map[string]any{"default": map[string]any{"cpu": "1", "memory": "256Mi"}, "max": map[string]any{"memory": "1Gi"}},
		"labels":           map[string]any{"boxe.dev/profile": "coding"},
		"env":              []any{map[string]any{"name": "MODE", "value": "agent"}},
	}
}

func class(spec map[string]any) *unstructured.Unstructured {
	o := &unstructured.Unstructured{Object: map[string]any{"apiVersion": v1alpha1.GroupVersion.String(), "kind": "SandboxClass",
		"metadata": map[string]any{"name": "coding", "uid": "class-uid", "generation": int64(2)}, "spec": spec}}
	return o
}

// template and pool are the backend objects boxe-controller renders for
// boxe("alice") of class coding.
func template() *unstructured.Unstructured {
	sb := sandboxOf(boxe("alice"))
	var c v1alpha1.SandboxClass
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(class(classSpec()).Object, &c); err != nil {
		panic(err)
	}
	pod, ref := sandboxrender.Render(&c, sb, renderSettings)
	if ref != nil {
		panic(ref)
	}
	t, err := sandboxrender.Template(sb, pod)
	if err != nil {
		panic(err)
	}
	return t
}

func pool() *unstructured.Unstructured { return sandboxrender.WarmPool(sandboxOf(boxe("alice"))) }

var renderSettings = sandboxrender.Settings{RuntimeClasses: []string{"kata-qemu"}, InitImage: "boxe/sandbox-base:dev"}

// ownedClaim is the claim boxe-controller makes for boxe("alice").
func ownedClaim(stamp string) *unstructured.Unstructured {
	sb := &v1alpha1.Sandbox{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, UID: boxeUID}}
	c := NewClaim(sb, stamp, poolName)
	c.SetUID(claimUID)
	return c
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
	w.kube = kubefake.NewClientset(kube...)
	w.r = &Reconciler{Dynamic: w.dyn, Kube: w.kube, TrustDomain: "boxe.local", IngressDomain: "sandboxes.internal",
		Resync: 30 * time.Second, Render: renderSettings, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: func() time.Time { return now }}
	return w
}

func gvrOf(o *unstructured.Unstructured) schema.GroupVersionResource {
	switch o.GetKind() {
	case "SandboxClass":
		return ClassGVR
	case "SandboxPool":
		return PoolGVR
	case "Sandbox":
		if o.GetAPIVersion() == v1alpha1.GroupVersion.String() {
			return sandboxcli.BoxeSandboxGVR
		}
		return sandboxbinding.SandboxGVR
	case "SandboxClaim":
		return sandboxbinding.ClaimGVR
	case "SandboxTemplate":
		return sandboxbinding.TemplateGVR
	case "SandboxWarmPool":
		return sandboxbinding.WarmPoolGVR
	}
	panic(o.GetKind())
}

func (w *world) reconcile() error {
	w.t.Helper()
	_, err := w.r.Reconcile(context.Background(), ns, name)
	return err
}

func (w *world) claim() *unstructured.Unstructured {
	w.t.Helper()
	c, err := w.dyn.Resource(sandboxbinding.ClaimGVR).Namespace(ns).Get(context.Background(), name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		w.t.Fatal(err)
	}
	return c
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

func claimedReason(st v1alpha1.SandboxStatus) string {
	c := meta.FindStatusCondition(st.Conditions, v1alpha1.ConditionClaimed)
	if c == nil {
		return "<none>"
	}
	return string(c.Status) + "/" + c.Reason
}

// The claim is the Sandbox's: same name, the stamp copied in both places,
// a controller ownerReference by UID, the template's warm pool, and nothing
// else.
func TestCreatesTheClaimWithTheCopiedStamp(t *testing.T) {
	w := newWorld(t, nil, boxe("alice"), class(classSpec()))
	var created *unstructured.Unstructured
	w.dyn.PrependReactor("create", "sandboxclaims", func(a clienttesting.Action) (bool, runtime.Object, error) {
		created = a.(clienttesting.CreateAction).GetObject().(*unstructured.Unstructured).DeepCopy()
		return false, nil, nil
	})
	if err := w.reconcile(); err != nil {
		t.Fatal(err)
	}
	if created == nil {
		t.Fatal("no claim")
	}
	if got := created.GetAnnotations(); len(got) != 1 || got[AnnotationCreator] != "alice" {
		t.Fatalf("annotations %v", got)
	}
	if pod, _, _ := unstructured.NestedString(created.Object, "spec", "additionalPodMetadata", "annotations", AnnotationCreator); pod != "alice" {
		t.Fatalf("pod stamp %q", pod)
	}
	if len(created.GetLabels()) != 0 {
		t.Fatalf("labels %v", created.GetLabels())
	}
	spec, _, _ := unstructured.NestedMap(created.Object, "spec")
	if len(spec) != 2 || spec["warmPoolRef"].(map[string]any)["name"] != poolName {
		t.Fatalf("spec %v", spec)
	}
	refs := created.GetOwnerReferences()
	if len(refs) != 1 || refs[0].UID != boxeUID || refs[0].Kind != "Sandbox" || refs[0].APIVersion != v1alpha1.GroupVersion.String() ||
		refs[0].Name != name || refs[0].Controller == nil || !*refs[0].Controller {
		t.Fatalf("ownerReferences %+v", refs)
	}
	st := w.status()
	if st.Phase != v1alpha1.SandboxPending || claimedReason(st) != "True/Claimed" || st.Creator != "alice" ||
		st.Class == nil || st.Class.Name != "coding" || st.Class.UID != "class-uid" || st.Class.Generation != 2 {
		t.Fatalf("status %+v", st)
	}
	// The rendered template and the empty pool are the Sandbox's.
	sb := sandboxOf(boxe("alice"))
	for _, gvr := range []schema.GroupVersionResource{sandboxbinding.TemplateGVR, sandboxbinding.WarmPoolGVR} {
		o, err := w.dyn.Resource(gvr).Namespace(ns).Get(context.Background(), poolName, metav1.GetOptions{})
		if err != nil || !sandboxrender.Controls(sb, o) {
			t.Fatalf("%s: %v %v", gvr.Resource, err, o)
		}
	}
	tm, _ := w.dyn.Resource(sandboxbinding.TemplateGVR).Namespace(ns).Get(context.Background(), poolName, metav1.GetOptions{})
	if l, _, _ := unstructured.NestedStringMap(tm.Object, "spec", "podTemplate", "metadata", "labels"); l["boxe.dev/class"] != "coding" || l["boxe.dev/profile"] != "coding" {
		t.Fatalf("pod labels %v", l)
	}
	if st.Labels["boxe.dev/class"] != "coding" || len(st.Hostnames) != 1 {
		t.Fatalf("before binding, the rendered template's labels and ports: %+v", st)
	}
}

// A Sandbox whose class is missing or not valid, or that asks for more
// than its class allows, gets no backend object and no claim, and the
// reason (D122).
func TestClassRefusals(t *testing.T) {
	notInstalled := classSpec()
	notInstalled["runtimeClassName"] = "runc"
	for _, tc := range []struct {
		desc   string
		spec   map[string]any
		class  *unstructured.Unstructured
		reason string
	}{
		{"no class", map[string]any{"className": "coding"}, nil, v1alpha1.ReasonClassNotFound},
		{"a Sandbox from before P8.4", map[string]any{"template": "coding"}, class(classSpec()), v1alpha1.ReasonClassNotFound},
		{"runtime class not installed", map[string]any{"className": "coding"}, class(notInstalled), v1alpha1.ReasonClassNotAccepted},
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
		if st := w.status(); st.Phase != v1alpha1.SandboxFailed || claimedReason(st) != "False/"+tc.reason {
			t.Errorf("%s: %+v", tc.desc, st)
		}
		if w.claim() != nil {
			t.Errorf("%s: a claim was made", tc.desc)
		}
		for _, gvr := range []schema.GroupVersionResource{sandboxbinding.TemplateGVR, sandboxbinding.WarmPoolGVR} {
			if l, _ := w.dyn.Resource(gvr).Namespace(ns).List(context.Background(), metav1.ListOptions{}); len(l.Items) != 0 {
				t.Errorf("%s: %s made", tc.desc, gvr.Resource)
			}
		}
	}
	// Inside the bounds: an allowed image, less memory.
	w := newWorld(t, nil, boxeWith("alice", map[string]any{"className": "coding", "image": "ghcr.io/acme/agent:1",
		"resources": map[string]any{"memory": "512Mi"}}), class(classSpec()))
	if err := w.reconcile(); err != nil || w.claim() == nil {
		t.Fatalf("an allowed Sandbox: %v %+v", err, w.status())
	}
}

// A template or pool of the expected name that the Sandbox does not
// control is never adopted (BackendNotOwned), and no claim is made.
func TestNeverAdoptsBackend(t *testing.T) {
	for _, mk := range []func() *unstructured.Unstructured{template, pool} {
		o := mk()
		o.SetOwnerReferences(nil)
		objs := []*unstructured.Unstructured{boxe("alice"), class(classSpec()), o}
		if o.GetKind() == "SandboxWarmPool" {
			objs = append(objs, template())
		}
		w := newWorld(t, nil, objs...)
		if err := w.reconcile(); err != nil {
			t.Fatal(err)
		}
		if st := w.status(); st.Phase != v1alpha1.SandboxFailed || claimedReason(st) != "False/BackendNotOwned" || w.claim() != nil {
			t.Fatalf("%s: %+v", o.GetKind(), st)
		}
		got, _ := w.dyn.Resource(gvrOf(o)).Namespace(ns).Get(context.Background(), poolName, metav1.GetOptions{})
		if len(got.GetOwnerReferences()) != 0 {
			t.Fatalf("%s adopted", o.GetKind())
		}
	}
}

// D116: the class is read when the backend is rendered; a later change to
// it, or its deletion, leaves a rendered Sandbox alone. A template that
// must be rendered again is checked against the class as it then is.
func TestClassReadOnce(t *testing.T) {
	w := newWorld(t, nil, boxe("alice"), class(classSpec()))
	if err := w.reconcile(); err != nil || w.claim() == nil {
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
	if st := w.status(); claimedReason(st) != "True/Claimed" || st.Class.Generation != 2 {
		t.Fatalf("a rendered Sandbox changed with its class: %+v", st)
	}
	if err := w.dyn.Resource(ClassGVR).Delete(context.Background(), "coding", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := w.reconcile(); err != nil || claimedReason(w.status()) != "True/Claimed" {
		t.Fatalf("a rendered Sandbox stopped with its class: %v %+v", err, w.status())
	}
	// Someone deletes the template: it is rendered again, against the
	// class as it now is (gone), and the Sandbox fails closed.
	if err := w.dyn.Resource(sandboxbinding.TemplateGVR).Namespace(ns).Delete(context.Background(), poolName, metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := w.reconcile(); err != nil {
		t.Fatal(err)
	}
	if st := w.status(); st.Phase != v1alpha1.SandboxFailed || claimedReason(st) != "False/ClassNotFound" {
		t.Fatalf("%+v", st)
	}
}

// No stamp, or an empty one: no claim.
func TestNoStampNoClaim(t *testing.T) {
	for _, stamp := range []string{"", "empty"} {
		b := boxe("")
		if stamp == "empty" {
			b.SetAnnotations(map[string]string{AnnotationCreator: ""})
		}
		w := newWorld(t, nil, b, class(classSpec()), template(), pool())
		if err := w.reconcile(); err != nil {
			t.Fatal(err)
		}
		if w.claim() != nil {
			t.Fatalf("%q: a claim was made", stamp)
		}
		if st := w.status(); st.Phase != v1alpha1.SandboxFailed || claimedReason(st) != "False/NoCreator" {
			t.Fatalf("%q: %+v", stamp, st)
		}
	}
}

// While the Sandbox cannot be read, there is no claim.
func TestUnreadableNoClaim(t *testing.T) {
	w := newWorld(t, nil, boxe("alice"), class(classSpec()), template(), pool())
	w.dyn.PrependReactor("get", "sandboxes", func(a clienttesting.Action) (bool, runtime.Object, error) {
		if a.GetResource().Group != v1alpha1.GroupVersion.Group {
			return false, nil, nil
		}
		return true, nil, apierrors.NewForbidden(sandboxcli.BoxeSandboxGVR.GroupResource(), name, errString("no get"))
	})
	if err := w.reconcile(); err == nil {
		t.Fatal("no error")
	}
	if w.claim() != nil {
		t.Fatal("a claim was made")
	}
	w.dyn.ReactionChain = w.dyn.ReactionChain[1:]
	if st := w.status(); st.Phase != v1alpha1.SandboxFailed || claimedReason(st) != "False/SandboxUnreadable" {
		t.Fatalf("%+v", st)
	}
}

type errString string

func (e errString) Error() string { return string(e) }

// A same-named claim this Sandbox does not control is never adopted: not
// changed, not deleted, and the Sandbox says so.
func TestNeverAdopts(t *testing.T) {
	direct := u(extV, "SandboxClaim", name, "direct-uid", map[string]any{"warmPoolRef": map[string]any{"name": "coding"}})
	_ = extV
	direct.SetAnnotations(map[string]string{AnnotationCreator: "bob"})
	forged := ownedClaim("alice")
	forged.SetOwnerReferences([]metav1.OwnerReference{{APIVersion: v1alpha1.GroupVersion.String(), Kind: "Sandbox", Name: name, UID: "another-uid", Controller: ptr(true)}})
	for _, c := range []*unstructured.Unstructured{direct, forged} {
		w := newWorld(t, nil, boxe("alice"), class(classSpec()), template(), pool(), c)
		before := w.claim().DeepCopy()
		var writes int
		w.dyn.PrependReactor("*", "sandboxclaims", func(a clienttesting.Action) (bool, runtime.Object, error) {
			if v := a.GetVerb(); v != "get" && v != "list" && v != "watch" {
				writes++
			}
			return false, nil, nil
		})
		if err := w.reconcile(); err != nil {
			t.Fatal(err)
		}
		if writes != 0 {
			t.Fatalf("%d writes to the claim", writes)
		}
		if after := w.claim(); after.GetUID() != before.GetUID() || len(after.GetOwnerReferences()) != len(before.GetOwnerReferences()) {
			t.Fatalf("claim changed: %v", after)
		}
		if st := w.status(); st.Phase != v1alpha1.SandboxFailed || claimedReason(st) != "False/ClaimNotOwned" {
			t.Fatalf("%+v", st)
		}
	}
}

func ptr[T any](v T) *T { return &v }

// A refused create leaves no claim and a Failed status with the reason.
func TestRefusedCreate(t *testing.T) {
	w := newWorld(t, nil, boxe("alice"), class(classSpec()), template(), pool())
	w.dyn.PrependReactor("create", "sandboxclaims", func(clienttesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(sandboxbinding.ClaimGVR.GroupResource(), name, errString("ValidatingAdmissionPolicy 'boxe-creator-claim' denied request"))
	})
	if err := w.reconcile(); err != nil {
		t.Fatal(err)
	}
	if w.claim() != nil {
		t.Fatal("a claim exists")
	}
	st := w.status()
	c := meta.FindStatusCondition(st.Conditions, v1alpha1.ConditionClaimed)
	if st.Phase != v1alpha1.SandboxFailed || c.Reason != v1alpha1.ReasonClaimRefused || !strings.Contains(c.Message, "boxe-creator-claim") {
		t.Fatalf("%+v", st)
	}
}

// A controlled claim whose stamps are not the Sandbox's is never Ready.
func TestCreatorMismatch(t *testing.T) {
	for _, c := range []*unstructured.Unstructured{ownedClaim("bob"), func() *unstructured.Unstructured {
		c := ownedClaim("alice")
		unstructured.RemoveNestedField(c.Object, "spec", "additionalPodMetadata")
		return c
	}()} {
		w := newWorld(t, nil, boxe("alice"), class(classSpec()), template(), pool(), c)
		if err := w.reconcile(); err != nil {
			t.Fatal(err)
		}
		if st := w.status(); st.Phase != v1alpha1.SandboxFailed || claimedReason(st) != "False/CreatorMismatch" {
			t.Fatalf("%+v", st)
		}
	}
}

// A bound claim with a current certificate record is Ready, with the
// SPIFFE ID and the claim's binding in the status; a second reconcile
// writes nothing.
func TestReady(t *testing.T) {
	yes := true
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: sbxName, UID: podUID,
			Labels:          map[string]string{"boxe.dev/profile": "coding", "boxe.dev/class": "coding", sandboxbinding.LabelClaimUID: claimUID},
			Annotations:     map[string]string{sandboxbinding.AnnotationClaimName: name, AnnotationCreator: "alice"},
			OwnerReferences: []metav1.OwnerReference{{APIVersion: "agents.x-k8s.io/v1beta1", Kind: "Sandbox", Name: sbxName, UID: sbxUID, Controller: &yes}}},
		Spec:   corev1.PodSpec{NodeName: "boxe-worker", Containers: []corev1.Container{{Name: "main", Ports: []corev1.ContainerPort{{ContainerPort: 8080}}}}},
		Status: corev1.PodStatus{Phase: corev1.PodRunning, PodIP: "10.0.0.5"},
	}
	e := certrecord.Event(certrecord.Issued{Namespace: ns, PodName: sbxName, PodUID: podUID, NodeName: "boxe-worker",
		SPIFFEID: "spiffe://boxe.local/ns/" + ns + "/sandbox/" + name, Serial: "ab12", NotAfter: now.Add(time.Hour)}, now.Add(-time.Minute))
	ev := &corev1.Event{ObjectMeta: e.ObjectMeta, EventTime: e.EventTime, ReportingController: e.ReportingController,
		ReportingInstance: e.ReportingInstance, Action: e.Action, Reason: e.Reason, Type: e.Type, InvolvedObject: e.Regarding, Message: e.Note}
	sbx := u("agents.x-k8s.io/v1beta1", "Sandbox", sbxName, sbxUID, map[string]any{})
	sbx.SetOwnerReferences([]metav1.OwnerReference{{APIVersion: extV, Kind: "SandboxClaim", Name: name, UID: claimUID}})
	w := newWorld(t, []runtime.Object{pod, ev}, boxe("alice"), class(classSpec()), template(), pool(), ownedClaim("alice"), sbx)
	after, err := w.r.Reconcile(context.Background(), ns, name)
	if err != nil {
		t.Fatal(err)
	}
	st := w.status()
	if st.Phase != v1alpha1.SandboxReady || st.SPIFFEID != "spiffe://boxe.local/ns/research/sandbox/alice-coding" ||
		st.Pod != sbxName || st.ClaimUID != claimUID || st.Certificate == nil || !st.Certificate.Issued || after != 30*time.Second {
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

// A class's Accepted condition says whether the renderer would make
// Sandboxes of it, under the install's settings (D122).
func TestClassAccepted(t *testing.T) {
	bad := classSpec()
	bad["runtimeClassName"] = "runc"
	for _, tc := range []struct {
		spec map[string]any
		want string
		msg  string
	}{
		{classSpec(), "True/Accepted", "makes Sandboxes"},
		{bad, "False/Invalid", "not one of the install's sandboxRuntimeClasses"},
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
