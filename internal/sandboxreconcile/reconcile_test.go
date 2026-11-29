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

func boxe(stamp string) *unstructured.Unstructured {
	o := u(v1alpha1.GroupVersion.String(), "Sandbox", name, boxeUID, map[string]any{"template": "coding"})
	if stamp != "" {
		o.SetAnnotations(map[string]string{AnnotationCreator: stamp})
	}
	return o
}

func template() *unstructured.Unstructured {
	return u(extV, "SandboxTemplate", "coding", "", map[string]any{"podTemplate": map[string]any{
		"metadata": map[string]any{"labels": map[string]any{"boxe.dev/profile": "coding"}},
		"spec":     map[string]any{"containers": []any{map[string]any{"name": "main", "ports": []any{map[string]any{"containerPort": int64(8080)}}}}},
	}})
}

func pool() *unstructured.Unstructured {
	return u(extV, "SandboxWarmPool", "coding", "", map[string]any{"sandboxTemplateRef": map[string]any{"name": "coding"}})
}

// ownedClaim is the claim boxe-controller makes for boxe("alice").
func ownedClaim(stamp string) *unstructured.Unstructured {
	sb := &v1alpha1.Sandbox{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, UID: boxeUID}}
	c := NewClaim(sb, stamp, "coding")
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
	w.dyn = dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), sandboxcli.ListKinds)
	for _, o := range objs {
		gvr := gvrOf(o)
		if _, err := w.dyn.Resource(gvr).Namespace(ns).Create(context.Background(), o, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	w.kube = kubefake.NewClientset(kube...)
	w.r = &Reconciler{Dynamic: w.dyn, Kube: w.kube, TrustDomain: "boxe.local", IngressDomain: "sandboxes.internal",
		Resync: 30 * time.Second, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: func() time.Time { return now }}
	return w
}

func gvrOf(o *unstructured.Unstructured) schema.GroupVersionResource {
	switch o.GetKind() {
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
	w := newWorld(t, nil, boxe("alice"), template(), pool())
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
	if len(spec) != 2 || spec["warmPoolRef"].(map[string]any)["name"] != "coding" {
		t.Fatalf("spec %v", spec)
	}
	refs := created.GetOwnerReferences()
	if len(refs) != 1 || refs[0].UID != boxeUID || refs[0].Kind != "Sandbox" || refs[0].APIVersion != v1alpha1.GroupVersion.String() ||
		refs[0].Name != name || refs[0].Controller == nil || !*refs[0].Controller {
		t.Fatalf("ownerReferences %+v", refs)
	}
	st := w.status()
	if st.Phase != v1alpha1.SandboxPending || claimedReason(st) != "True/Claimed" || st.Creator != "alice" {
		t.Fatalf("status %+v", st)
	}
}

// No stamp, or an empty one: no claim.
func TestNoStampNoClaim(t *testing.T) {
	for _, stamp := range []string{"", "empty"} {
		b := boxe("")
		if stamp == "empty" {
			b.SetAnnotations(map[string]string{AnnotationCreator: ""})
		}
		w := newWorld(t, nil, b, template(), pool())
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
	w := newWorld(t, nil, boxe("alice"), template(), pool())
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
	direct.SetAnnotations(map[string]string{AnnotationCreator: "bob"})
	forged := ownedClaim("alice")
	forged.SetOwnerReferences([]metav1.OwnerReference{{APIVersion: v1alpha1.GroupVersion.String(), Kind: "Sandbox", Name: name, UID: "another-uid", Controller: ptr(true)}})
	for _, c := range []*unstructured.Unstructured{direct, forged} {
		w := newWorld(t, nil, boxe("alice"), template(), pool(), c)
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
	w := newWorld(t, nil, boxe("alice"), template(), pool())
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

func TestTemplateProblems(t *testing.T) {
	w := newWorld(t, nil, boxe("alice"))
	_ = w.reconcile()
	if st := w.status(); claimedReason(st) != "False/TemplateNotFound" || w.claim() != nil {
		t.Fatalf("%+v", st)
	}
	w = newWorld(t, nil, boxe("alice"), template())
	_ = w.reconcile()
	if st := w.status(); claimedReason(st) != "False/TemplateUnclaimable" || w.claim() != nil {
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
		w := newWorld(t, nil, boxe("alice"), template(), pool(), c)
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
			Labels:          map[string]string{"boxe.dev/profile": "coding", sandboxbinding.LabelClaimUID: claimUID},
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
	w := newWorld(t, []runtime.Object{pod, ev}, boxe("alice"), template(), pool(), ownedClaim("alice"), sbx)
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
