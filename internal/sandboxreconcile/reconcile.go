// Package sandboxreconcile is boxe-controller's Sandbox reconciler (P8.1,
// P8.4, D100, D105, D120): it renders each boxe Sandbox's
// SandboxClass into an agent-sandbox SandboxTemplate and an empty
// SandboxWarmPool, both named boxe-<Sandbox UID> and owned by the Sandbox,
// then creates a SandboxClaim of the Sandbox's name naming that pool, and
// writes the Sandbox's status. It also writes each SandboxClass's Accepted
// condition (classes.go).
//
// The class is read once, when the backend objects are first rendered
// (D116): a later change to the class, or its deletion, does not touch a
// Sandbox already rendered. A backend object that must be rendered again
// (someone deleted it) is checked against the class as it then is, and the
// Sandbox fails closed if it no longer fits.
//
// The claim is created as boxe-controller itself, never by impersonation
// (D105). Its creator stamp, in both places admission checks, is copied
// from the boxe Sandbox's own stamp, read from the API server immediately
// before the create. Its controller ownerReference names the boxe Sandbox
// by UID, so deleting the Sandbox deletes the claim. The boxe-creator-claim
// admission policy lets only boxe-controller write a creator other than its
// own, and only on a claim of exactly that shape.
//
// Fail closed, everywhere:
//   - no claim while the Sandbox cannot be read, or carries no stamp;
//   - no backend objects for a class that does not exist or is not valid,
//     or for a Sandbox outside its class's bounds (ClassNotFound,
//     ClassNotAccepted, ImageNotAllowed, ResourcesNotAllowed,
//     EnvNotAllowed);
//   - a template or pool of the expected name that this Sandbox does not
//     control (by UID) is never adopted (BackendNotOwned);
//   - an existing claim of the same name that this Sandbox does not control
//     (by UID) is never adopted: the Sandbox reports ClaimNotOwned and the
//     claim is left alone, so it survives the Sandbox's deletion;
//   - a claim the Sandbox controls whose stamps are not the Sandbox's is
//     reported CreatorMismatch, never Ready;
//   - a refused create leaves no claim and a Failed status with the API
//     server's reason.
//
// The status reports; it never decides. Nothing in boxe enforces on it.
package sandboxreconcile

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"

	"github.com/samueltorres/boxe/api/v1alpha1"
	"github.com/samueltorres/boxe/internal/sandboxbinding"
	"github.com/samueltorres/boxe/internal/sandboxcli"
	"github.com/samueltorres/boxe/internal/sandboxrender"
)

// ClassGVR is the SandboxClass (P8.4).
var ClassGVR = v1alpha1.GroupVersion.WithResource("sandboxclasses")

// AnnotationCreator is the creator stamp (docs/dev/contracts/creator-stamp.md).
const AnnotationCreator = "boxe.dev/creator"

// FieldManager is boxe-controller's field manager on claims and status.
const FieldManager = "boxe-controller"

// How soon a Sandbox is looked at again, by phase.
const (
	RequeuePending = 2 * time.Second
	RequeueFailed  = 10 * time.Second
)

// Reconciler reconciles boxe Sandboxes. Its clients authenticate as
// boxe-controller.
type Reconciler struct {
	Dynamic       dynamic.Interface
	Kube          kubernetes.Interface
	TrustDomain   string
	IngressDomain string
	// Resync is how soon a Ready Sandbox is looked at again.
	Resync time.Duration
	// Render is the install settings the renderer needs: the
	// sandboxRuntimeClasses and the trust init image.
	Render  sandboxrender.Settings
	Log     *slog.Logger
	Now     func() time.Time
	Metrics *Metrics
}

// Metrics are the reconciler's counters.
type Metrics struct {
	Reconciles *prometheus.CounterVec
}

// NewMetrics registers boxe_sandbox_reconciles_total{result} on reg.
func NewMetrics(reg prometheus.Registerer) *Metrics {
	m := &Metrics{Reconciles: prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "boxe_sandbox_reconciles_total",
		Help: "boxe Sandbox reconciles by result: the phase written (Pending, Ready, Failed), or error when nothing could be written.",
	}, []string{"result"})}
	reg.MustRegister(m.Reconciles)
	return m
}

func (r *Reconciler) count(result string) {
	if r.Metrics != nil {
		r.Metrics.Reconciles.WithLabelValues(result).Inc()
	}
}

func (r *Reconciler) now() time.Time {
	if r.Now == nil {
		return time.Now()
	}
	return r.Now()
}

// failure is a reason the Sandbox gets no working claim.
type failure struct{ reason, message string }

// errRequeue: an object was created or found missing in a race; look again
// soon, with nothing to report yet.
var errRequeue = errors.New("requeue")

// Reconcile reconciles boxe Sandbox ns/name once and returns how soon to
// look again (0: not until it changes).
func (r *Reconciler) Reconcile(ctx context.Context, ns, name string) (time.Duration, error) {
	res := sandboxcli.BoxeSandboxGVR
	// The stamp is read live, never from a cache: what is copied is what
	// admission protects on the object now.
	u, err := r.Dynamic.Resource(res).Namespace(ns).Get(ctx, name, metav1.GetOptions{})
	switch {
	case apierrors.IsNotFound(err):
		return 0, nil
	case err != nil:
		r.count("error")
		r.Log.Warn("Sandbox unreadable; no claim", "namespace", ns, "sandbox", name, "err", err)
		// Say so if the status can be written; no claim either way.
		_ = r.patchUnreadable(ctx, ns, name, err)
		return RequeueFailed, fmt.Errorf("reading Sandbox %s/%s: %w", ns, name, err)
	}
	var sb v1alpha1.Sandbox
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(u.Object, &sb); err != nil {
		r.count("error")
		return RequeueFailed, fmt.Errorf("Sandbox %s/%s: %w", ns, name, err)
	}
	if sb.DeletionTimestamp != nil {
		// The garbage collector deletes the claim it owns.
		return 0, nil
	}
	stamp := sb.Annotations[AnnotationCreator]
	if stamp == "" {
		return r.fail(ctx, &sb, failure{v1alpha1.ReasonNoCreator,
			"the Sandbox has no boxe.dev/creator stamp, so boxe-controller makes no claim for it (were the creator-stamp admission policies installed when it was created?)"}, backend{class: sb.Status.Class, pool: sb.Status.Pool})
	}

	claims := r.Dynamic.Resource(sandboxbinding.ClaimGVR).Namespace(ns)
	claim, err := claims.Get(ctx, name, metav1.GetOptions{})
	switch {
	case apierrors.IsNotFound(err):
		claim = nil
	case err != nil:
		r.count("error")
		return RequeueFailed, fmt.Errorf("reading SandboxClaim %s/%s: %w", ns, name, err)
	}
	own := sandboxrender.BackendName(sb.UID)
	b := backend{class: sb.Status.Class, warmPool: own}
	switch {
	case claim != nil && controls(&sb, claim) && claimWarmPool(claim) != own:
		// Claimed from a SandboxPool: nothing of the Sandbox's own to render.
		b.warmPool = claimWarmPool(claim)
		pool, found, err := r.poolOwning(ctx, ns, b.warmPool)
		if err != nil {
			r.count("error")
			return RequeueFailed, err
		}
		b.pool = pool
		if b.pool == "" {
			b.pool = sb.Status.Pool
		}
		if !found && !claimBound(claim) {
			// The pool went away before agent-sandbox gave the claim a
			// VM: start again, which now starts cold.
			return r.restartClaim(ctx, &sb, claim)
		}
	case claim == nil && sandboxrender.Exact(&sb):
		pc, f, err := r.findPool(ctx, &sb)
		switch {
		case err != nil:
			r.count("error")
			return RequeueFailed, err
		case f != nil:
			return r.fail(ctx, &sb, *f, b)
		case pc != nil:
			b = backend{class: pc.class, warmPool: pc.warmPool, pool: pc.pool}
		}
	}
	if b.pool == "" {
		class, f, err := r.ensureBackend(ctx, &sb)
		b.class = class
		switch {
		case errors.Is(err, errRequeue):
			return RequeuePending, nil
		case err != nil:
			r.count("error")
			return RequeueFailed, err
		case f != nil:
			return r.fail(ctx, &sb, *f, b)
		}
	}

	if claim == nil {
		if f := r.createClaim(ctx, &sb, stamp, b); f != nil {
			return r.fail(ctx, &sb, *f, b)
		}
		claim, err = claims.Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return RequeuePending, nil
		}
	}
	if !controls(&sb, claim) {
		return r.fail(ctx, &sb, failure{v1alpha1.ReasonClaimNotOwned, fmt.Sprintf(
			"a SandboxClaim named %s already exists in %s and is not this Sandbox's: boxe never adopts a claim; delete one of them, or use another name", name, ns)}, b)
	}
	if !stamped(claim, stamp) {
		return r.fail(ctx, &sb, failure{v1alpha1.ReasonCreatorMismatch,
			"the SandboxClaim this Sandbox controls does not carry the Sandbox's creator stamp in both places"}, b)
	}

	c := &sandboxcli.Clients{Kube: r.Kube, Dynamic: r.Dynamic}
	sum, err := sandboxcli.ClaimSummary(ctx, c, ns, name, r.TrustDomain, r.IngressDomain, r.now())
	if err != nil {
		r.count("error")
		return RequeuePending, fmt.Errorf("summarizing SandboxClaim %s/%s: %w", ns, name, err)
	}
	st := sandboxcli.StatusFromSummary(sum)
	st.ClaimUID = string(claim.GetUID())
	st.Class = b.class
	st.Pool = b.pool
	st.Launch = r.launch(ctx, ns, sum.Sandbox)
	claimed := metav1.Condition{Type: v1alpha1.ConditionClaimed, Status: metav1.ConditionTrue, Reason: v1alpha1.ReasonClaimed,
		Message: "SandboxClaim " + name + " is this Sandbox's"}
	readyCond := metav1.Condition{Type: v1alpha1.ConditionReady}
	switch {
	case sum.Bound && sum.Certificate.Issued && sum.PodPhase != string(corev1.PodRunning):
		// DECISION(P8.4): Ready also needs the pod running. A class-made
		// pod has an init container, and boxe-node certifies it while
		// that still runs.
		st.Phase = v1alpha1.SandboxPending
		readyCond.Status, readyCond.Reason, readyCond.Message = metav1.ConditionFalse, v1alpha1.ReasonPodNotRunning, "the pod is "+sum.PodPhase+", not Running"
	case sum.Bound && sum.Certificate.Issued:
		st.Phase = v1alpha1.SandboxReady
		readyCond.Status, readyCond.Reason, readyCond.Message = metav1.ConditionTrue, v1alpha1.ReasonReady, "bound, with a recorded Sandbox Certificate"
	case sum.Bound:
		st.Phase = v1alpha1.SandboxPending
		readyCond.Status, readyCond.Reason, readyCond.Message = metav1.ConditionFalse, v1alpha1.ReasonCertificatePending, "boxe-node has not recorded a current Sandbox Certificate"
	default:
		st.Phase = v1alpha1.SandboxPending
		readyCond.Status, readyCond.Reason, readyCond.Message = metav1.ConditionFalse, v1alpha1.ReasonNotBound, "the claim is not bound to a Sandbox with an identity yet"
	}
	if err := r.writeStatus(ctx, &sb, st, claimed, readyCond); err != nil {
		r.count("error")
		return RequeuePending, err
	}
	r.count(string(st.Phase))
	if st.Phase == v1alpha1.SandboxReady {
		return r.Resync, nil
	}
	return RequeuePending, nil
}

// ensureBackend makes sure the Sandbox's SandboxTemplate and
// SandboxWarmPool exist and are its own, rendering the template from the
// class when it is missing. It returns the class as last read for a render
// (this time, or as the status already records it), or why there are no
// backend objects.
func (r *Reconciler) ensureBackend(ctx context.Context, sb *v1alpha1.Sandbox) (*v1alpha1.SandboxClassRef, *failure, error) {
	class := sb.Status.Class
	name := sandboxrender.BackendName(sb.UID)
	tmpls := r.Dynamic.Resource(sandboxbinding.TemplateGVR).Namespace(sb.Namespace)
	t, err := tmpls.Get(ctx, name, metav1.GetOptions{})
	switch {
	case err == nil:
		if !sandboxrender.Controls(sb, t) {
			return class, notOwned("SandboxTemplate", name, sb.Namespace), nil
		}
	case apierrors.IsNotFound(err):
		c, f, err := r.readClass(ctx, sb.Spec.ClassName)
		if f != nil || err != nil {
			return class, f, err
		}
		class = &v1alpha1.SandboxClassRef{Name: c.Name, UID: string(c.UID), Generation: c.Generation}
		pod, ref := sandboxrender.Render(c, sb, r.Render)
		if ref != nil {
			return class, &failure{ref.Reason, ref.Message}, nil
		}
		obj, err := sandboxrender.Template(sb, pod)
		if err != nil {
			return class, nil, err
		}
		if f := r.create(ctx, sandboxbinding.TemplateGVR, sb, obj); f != nil {
			return class, f, nil
		}
		r.Log.Info("SandboxTemplate rendered", "namespace", sb.Namespace, "sandbox", sb.Name, "sandbox_uid", string(sb.UID),
			"template", name, "class", c.Name, "class_uid", string(c.UID), "class_generation", c.Generation, "level", sandboxrender.Level(c))
	default:
		return class, nil, fmt.Errorf("reading SandboxTemplate %s/%s: %w", sb.Namespace, name, err)
	}
	pools := r.Dynamic.Resource(sandboxbinding.WarmPoolGVR).Namespace(sb.Namespace)
	p, err := pools.Get(ctx, name, metav1.GetOptions{})
	switch {
	case err == nil:
		if !sandboxrender.Controls(sb, p) {
			return class, notOwned("SandboxWarmPool", name, sb.Namespace), nil
		}
	case apierrors.IsNotFound(err):
		if f := r.create(ctx, sandboxbinding.WarmPoolGVR, sb, sandboxrender.WarmPool(sb)); f != nil {
			return class, f, nil
		}
	default:
		return class, nil, fmt.Errorf("reading SandboxWarmPool %s/%s: %w", sb.Namespace, name, err)
	}
	return class, nil, nil
}

func notOwned(kind, name, ns string) *failure {
	return &failure{v1alpha1.ReasonBackendNotOwned, fmt.Sprintf(
		"a %s named %s already exists in %s and is not this Sandbox's: boxe never adopts one; delete it, or the Sandbox", kind, name, ns)}
}

// readClass reads the SandboxClass live.
func (r *Reconciler) readClass(ctx context.Context, name string) (*v1alpha1.SandboxClass, *failure, error) {
	if name == "" {
		// A Sandbox stored before P8.4 (spec.template, no className).
		return nil, &failure{v1alpha1.ReasonClassNotFound,
			"the Sandbox names no SandboxClass (made before P8.4?): delete it and create it again from a class"}, nil
	}
	u, err := r.Dynamic.Resource(ClassGVR).Get(ctx, name, metav1.GetOptions{})
	switch {
	case apierrors.IsNotFound(err):
		return nil, &failure{v1alpha1.ReasonClassNotFound, fmt.Sprintf(
			"SandboxClass %s does not exist (boxectl sandbox classes lists the ones you may use)", name)}, nil
	case err != nil:
		return nil, nil, fmt.Errorf("reading SandboxClass %s: %w", name, err)
	}
	var c v1alpha1.SandboxClass
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(u.Object, &c); err != nil {
		return nil, &failure{v1alpha1.ReasonClassNotAccepted, fmt.Sprintf("SandboxClass %s does not decode: %v", name, err)}, nil
	}
	return &c, nil, nil
}

// create creates a backend object, or says why the API server refused it.
// AlreadyExists (a race) is not a failure: the next look checks the owner.
func (r *Reconciler) create(ctx context.Context, gvr schema.GroupVersionResource, sb *v1alpha1.Sandbox, obj *unstructured.Unstructured) *failure {
	return r.createFor(ctx, gvr, sb.Namespace, "sandbox", sb.Name, obj)
}

// createFor creates a backend object of the object ns/owner (a "sandbox"
// or a "pool", as logged), or says why the API server refused it.
func (r *Reconciler) createFor(ctx context.Context, gvr schema.GroupVersionResource, ns, ownerKind, owner string, obj *unstructured.Unstructured) *failure {
	_, err := r.Dynamic.Resource(gvr).Namespace(ns).Create(ctx, obj, metav1.CreateOptions{FieldManager: FieldManager})
	if err == nil || apierrors.IsAlreadyExists(err) {
		return nil
	}
	msg := apiMessage(err)
	r.Log.Warn("backend object create refused", "namespace", ns, ownerKind, owner, "kind", obj.GetKind(), "err", msg)
	return &failure{v1alpha1.ReasonBackendRefused, "the API server refused the " + obj.GetKind() + ": " + msg}
}

func apiMessage(err error) string {
	var st apierrors.APIStatus
	if errors.As(err, &st) && st.Status().Message != "" {
		return st.Status().Message
	}
	return err.Error()
}

// createClaim creates the Sandbox's claim, naming its rendered pool, or
// says why there is none.
func (r *Reconciler) createClaim(ctx context.Context, sb *v1alpha1.Sandbox, stamp string, b backend) *failure {
	pool := b.warmPool
	claim := NewClaim(sb, stamp, pool)
	_, err := r.Dynamic.Resource(sandboxbinding.ClaimGVR).Namespace(sb.Namespace).Create(ctx, claim, metav1.CreateOptions{FieldManager: FieldManager})
	switch {
	case err == nil:
		r.Log.Info("SandboxClaim created", "namespace", sb.Namespace, "sandbox", sb.Name, "sandbox_uid", string(sb.UID),
			"warm_pool", pool, "sandbox_pool", b.pool, "creator", stamp)
		return nil
	case apierrors.IsAlreadyExists(err):
		// Someone else's, made between the read and the create; the next
		// look reports it as not owned.
		return nil
	}
	msg := apiMessage(err)
	r.Log.Warn("SandboxClaim create refused", "namespace", sb.Namespace, "sandbox", sb.Name, "err", msg)
	return &failure{v1alpha1.ReasonClaimRefused, "the API server refused the SandboxClaim: " + msg}
}

// NewClaim is the claim boxe-controller writes for sb: same name and
// namespace, the creator stamp in both places admission checks, a
// controller ownerReference to sb by UID, and the warm pool (the rendered,
// empty boxe-<Sandbox UID>). DECISION(P8.4): claims stay the backend and
// the identity anchor (D120, open point 3). Nothing else:
// no labels, annotations or pod metadata of the Sandbox's choosing.
func NewClaim(sb *v1alpha1.Sandbox, stamp, pool string) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": sandboxbinding.ClaimGVR.GroupVersion().String(),
		"kind":       sandboxbinding.KindSandboxClaim,
		"metadata": map[string]any{
			"name": sb.Name, "namespace": sb.Namespace,
			"annotations": map[string]any{AnnotationCreator: stamp},
			"ownerReferences": []any{map[string]any{
				"apiVersion": v1alpha1.GroupVersion.String(), "kind": "Sandbox", "name": sb.Name, "uid": string(sb.UID),
				"controller": true, "blockOwnerDeletion": true,
			}},
		},
		"spec": map[string]any{
			"warmPoolRef":           map[string]any{"name": pool},
			"additionalPodMetadata": map[string]any{"annotations": map[string]any{AnnotationCreator: stamp}},
		},
	}}
}

// controls reports whether claim's controller is sb, by UID.
func controls(sb *v1alpha1.Sandbox, claim *unstructured.Unstructured) bool {
	ref := metav1.GetControllerOfNoCopy(claim)
	if ref == nil || ref.UID == "" || ref.UID != sb.UID || ref.Kind != "Sandbox" || ref.Name != sb.Name {
		return false
	}
	gv, err := schema.ParseGroupVersion(ref.APIVersion)
	return err == nil && gv.Group == v1alpha1.GroupVersion.Group
}

// stamped reports whether claim carries stamp in both places.
func stamped(claim *unstructured.Unstructured, stamp string) bool {
	pod, _, _ := unstructured.NestedString(claim.Object, "spec", "additionalPodMetadata", "annotations", AnnotationCreator)
	return claim.GetAnnotations()[AnnotationCreator] == stamp && pod == stamp
}

func (r *Reconciler) fail(ctx context.Context, sb *v1alpha1.Sandbox, f failure, b backend) (time.Duration, error) {
	st := v1alpha1.SandboxStatus{Phase: v1alpha1.SandboxFailed, Creator: sb.Annotations[AnnotationCreator], Class: b.class, Pool: b.pool}
	claimed := metav1.Condition{Type: v1alpha1.ConditionClaimed, Status: metav1.ConditionFalse, Reason: f.reason, Message: f.message}
	readyCond := metav1.Condition{Type: v1alpha1.ConditionReady, Status: metav1.ConditionFalse, Reason: f.reason, Message: f.message}
	if err := r.writeStatus(ctx, sb, st, claimed, readyCond); err != nil {
		r.count("error")
		return RequeueFailed, err
	}
	r.count(string(v1alpha1.SandboxFailed))
	return RequeueFailed, nil
}

// writeStatus replaces sb's status with st and the two conditions, keeping
// each condition's transition time while its status is unchanged. It
// writes nothing when the status would not change, and only to the
// Sandbox with sb's UID.
func (r *Reconciler) writeStatus(ctx context.Context, sb *v1alpha1.Sandbox, st v1alpha1.SandboxStatus, conds ...metav1.Condition) error {
	st.ObservedGeneration = sb.Generation
	st.Conditions = append([]metav1.Condition(nil), sb.Status.Conditions...)
	now := metav1.NewTime(r.now())
	for _, c := range conds {
		c.ObservedGeneration = sb.Generation
		c.LastTransitionTime = now
		meta.SetStatusCondition(&st.Conditions, c)
	}
	if equalStatus(sb.Status, st) {
		return nil
	}
	return PatchStatus(ctx, r.Dynamic, sb.Namespace, sb.Name, sb.UID, st)
}

func equalStatus(a, b v1alpha1.SandboxStatus) bool {
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	return string(ja) == string(jb)
}

// PatchStatus replaces the status of the boxe Sandbox ns/name whose UID is
// uid (a JSON patch that tests the UID first, so a recreated Sandbox of the
// same name is never given another's status).
func PatchStatus(ctx context.Context, dyn dynamic.Interface, ns, name string, uid types.UID, st v1alpha1.SandboxStatus) error {
	patch, err := json.Marshal([]map[string]any{
		{"op": "test", "path": "/metadata/uid", "value": string(uid)},
		{"op": "add", "path": "/status", "value": st},
	})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	_, err = dyn.Resource(sandboxcli.BoxeSandboxGVR).Namespace(ns).Patch(ctx, name, types.JSONPatchType, patch,
		metav1.PatchOptions{FieldManager: FieldManager}, "status")
	return err
}

// patchUnreadable reports, as far as it can, that the Sandbox could not be
// read: a merge patch of the Claimed condition and phase only.
func (r *Reconciler) patchUnreadable(ctx context.Context, ns, name string, readErr error) error {
	msg := readErr.Error()
	var as apierrors.APIStatus
	if errors.As(readErr, &as) && as.Status().Message != "" {
		msg = as.Status().Message
	}
	now := metav1.NewTime(r.now())
	patch, err := json.Marshal(map[string]any{"status": map[string]any{
		"phase": v1alpha1.SandboxFailed,
		"conditions": []metav1.Condition{
			{Type: v1alpha1.ConditionClaimed, Status: metav1.ConditionFalse, Reason: v1alpha1.ReasonSandboxUnreadable,
				Message: "boxe-controller cannot read the Sandbox, so it makes no claim: " + msg, LastTransitionTime: now},
			{Type: v1alpha1.ConditionReady, Status: metav1.ConditionFalse, Reason: v1alpha1.ReasonSandboxUnreadable,
				Message: "boxe-controller cannot read the Sandbox", LastTransitionTime: now},
		},
	}})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	_, err = r.Dynamic.Resource(sandboxcli.BoxeSandboxGVR).Namespace(ns).Patch(ctx, name, types.MergePatchType, patch,
		metav1.PatchOptions{FieldManager: FieldManager}, "status")
	return err
}

// backend is what a Sandbox's claim is made from: the class as read for
// it, the warm pool the claim names, and the SandboxPool that warm pool
// is (empty when it is the Sandbox's own).
type backend struct {
	class    *v1alpha1.SandboxClassRef
	warmPool string
	pool     string
}

func claimWarmPool(claim *unstructured.Unstructured) string {
	s, _, _ := unstructured.NestedString(claim.Object, "spec", "warmPoolRef", "name")
	return s
}

// claimBound reports whether agent-sandbox has given the claim a Sandbox.
func claimBound(claim *unstructured.Unstructured) bool {
	s, _, _ := unstructured.NestedString(claim.Object, "status", "sandbox", "name")
	return s != ""
}

// restartClaim deletes the Sandbox's claim, by UID, so the next reconcile
// makes another. Only for a claim no VM was given to yet.
func (r *Reconciler) restartClaim(ctx context.Context, sb *v1alpha1.Sandbox, claim *unstructured.Unstructured) (time.Duration, error) {
	uid := claim.GetUID()
	err := r.Dynamic.Resource(sandboxbinding.ClaimGVR).Namespace(sb.Namespace).Delete(ctx, claim.GetName(),
		metav1.DeleteOptions{Preconditions: &metav1.Preconditions{UID: &uid}})
	if err != nil && !apierrors.IsNotFound(err) {
		r.count("error")
		return RequeueFailed, fmt.Errorf("deleting SandboxClaim %s/%s: %w", sb.Namespace, claim.GetName(), err)
	}
	r.Log.Info("SandboxClaim deleted: its SandboxPool is gone and it has no VM yet", "namespace", sb.Namespace, "sandbox", sb.Name,
		"warm_pool", claimWarmPool(claim))
	return RequeuePending, nil
}

// launch is how agent-sandbox says the claim got agent-sandbox Sandbox
// ns/name: Warm or Cold, or "" before it says.
func (r *Reconciler) launch(ctx context.Context, ns, name string) string {
	if name == "" {
		return ""
	}
	s, err := r.Dynamic.Resource(sandboxbinding.SandboxGVR).Namespace(ns).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return ""
	}
	return Launch(s.GetLabels()[sandboxbinding.LabelLaunchType])
}

// Launch is the status value for agent-sandbox's launch-type label value:
// Warm or Cold, or "" for anything else.
func Launch(v string) string {
	switch v {
	case "warm":
		return "Warm"
	case "cold":
		return "Cold"
	}
	return ""
}
