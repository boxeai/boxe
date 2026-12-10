// Package sandboxreconcile is boxe-controller's Sandbox reconciler: it
// renders each boxe Sandbox's SandboxClass into a Kata Pod of the Sandbox's
// name owned by the Sandbox, and writes the Sandbox's status. It also writes
// each SandboxClass's Accepted condition (classes.go).
//
// The class is read once, when the Pod is created: a later change to the
// class, or its deletion, does not touch a Sandbox whose Pod already exists.
// If the Pod is deleted, it is rendered again against the class as it then
// is, and the Sandbox fails closed if it no longer fits.
//
// Fail closed, everywhere:
//   - no Pod while the Sandbox cannot be read;
//   - no Pod for a class that does not exist or is not valid, or for a
//     Sandbox outside its class's bounds (ClassNotFound, ClassNotAccepted,
//     ImageNotAllowed, ResourcesNotAllowed, EnvNotAllowed);
//   - an existing active Pod of the same name that this Sandbox does not
//     control (by UID) is never adopted (PodNotOwned); if the old Pod is
//     still terminating (deletionTimestamp set), wait for it to disappear;
//   - a refused create leaves no Pod and a Failed status with the reason.
//
// The status reports; it never decides. Nothing in boxe enforces on it.
package sandboxreconcile

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"

	"github.com/boxeai/boxe/api/v1alpha1"
	"github.com/boxeai/boxe/internal/runner/podspec"
	"github.com/boxeai/boxe/internal/sandboxcli"
	"github.com/boxeai/boxe/internal/sandboxrender"
)

// ClassGVR is the SandboxClass.
var ClassGVR = v1alpha1.GroupVersion.WithResource("sandboxclasses")

// FieldManager is boxe-controller's field manager on Pods and status.
const FieldManager = "boxe-controller"

// How soon a Sandbox is looked at again, by phase.
const (
	RequeuePending = 2 * time.Second
	RequeueFailed  = 10 * time.Second
)

// Reconciler reconciles boxe Sandboxes. Its clients authenticate as
// boxe-controller.
type Reconciler struct {
	Dynamic     dynamic.Interface
	Kube        kubernetes.Interface
	TrustDomain string
	// Resync is how soon a Ready Sandbox is looked at again.
	Resync time.Duration
	// Render is the install settings the renderer needs.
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

type failure struct{ reason, message string }

// Reconcile reconciles boxe Sandbox ns/name once and returns how soon to
// look again (0: not until it changes).
func (r *Reconciler) Reconcile(ctx context.Context, ns, name string) (time.Duration, error) {
	u, err := r.Dynamic.Resource(sandboxcli.BoxeSandboxGVR).Namespace(ns).Get(ctx, name, metav1.GetOptions{})
	switch {
	case apierrors.IsNotFound(err):
		return 0, nil
	case err != nil:
		r.count("error")
		r.Log.Warn("Sandbox unreadable; no Pod created", "namespace", ns, "sandbox", name, "err", err)
		_ = r.patchUnreadable(ctx, ns, name, err)
		return RequeueFailed, fmt.Errorf("reading Sandbox %s/%s: %w", ns, name, err)
	}
	var sb v1alpha1.Sandbox
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(u.Object, &sb); err != nil {
		r.count("error")
		return RequeueFailed, fmt.Errorf("Sandbox %s/%s: %w", ns, name, err)
	}
	if sb.DeletionTimestamp != nil {
		// The garbage collector deletes the Pod it owns.
		return 0, nil
	}

	expiresAt := existingExpiresAt(&sb)
	if expiresAt != nil && !r.now().Before(expiresAt.Time) {
		return r.reapExpired(ctx, &sb, expiresAt.Time)
	}

	pods := r.Kube.CoreV1().Pods(ns)
	pod, err := pods.Get(ctx, name, metav1.GetOptions{})
	class := sb.Status.Class
	var ttl time.Duration
	switch {
	case err == nil:
		if !sandboxrender.Controls(&sb, pod) {
			if pod.DeletionTimestamp != nil {
				return requeueWithExpiry(RequeuePending, expiresAt, r.now()), nil
			}
			after, ferr := r.fail(ctx, &sb, failure{
				v1alpha1.ReasonPodNotOwned,
				fmt.Sprintf("a Pod named %s already exists in %s and is not this Sandbox's: boxe never adopts a Pod; delete one of them, or use another name", name, ns),
			}, class, expiresAt, RequeueFailed)
			return requeueWithExpiry(after, expiresAt, r.now()), ferr
		}
		if sb.Status.ObservedGeneration == 0 && sb.Status.ExpiresAt == nil && sb.Spec.TTL == nil {
			if c, _, cerr := r.readClass(ctx, sb.Spec.ClassName); cerr == nil && c != nil && c.Spec.MaxLifetime != nil && c.Spec.MaxLifetime.Duration > 0 {
				ttl = c.Spec.MaxLifetime.Duration
			}
		}
		if rawSpec := pod.Annotations[podspec.AnnotationVMSpec]; rawSpec != "" {
			if vmSpec, uerr := podspec.Unmarshal(rawSpec); uerr == nil && vmSpec.Paused != sb.Spec.Paused {
				vmSpec.Paused = sb.Spec.Paused
				updated, merr := vmSpec.Marshal()
				if merr != nil {
					r.count("error")
					return requeueWithExpiry(RequeuePending, expiresAt, r.now()), fmt.Errorf("marshalling paused vm-spec for %s/%s: %w", ns, name, merr)
				}
				patch, _ := json.Marshal(map[string]any{
					"metadata": map[string]any{
						"annotations": map[string]string{podspec.AnnotationVMSpec: updated},
					},
				})
				patched, perr := pods.Patch(ctx, name, types.MergePatchType, patch, metav1.PatchOptions{FieldManager: FieldManager})
				if perr != nil {
					r.count("error")
					return requeueWithExpiry(RequeuePending, expiresAt, r.now()), fmt.Errorf("patching paused state on Anchor Pod %s/%s: %w", ns, name, perr)
				}
				pod = patched
			}
		}
	case apierrors.IsNotFound(err):
		var f *failure
		pod, class, ttl, f, err = r.createPod(ctx, &sb)
		if expiresAt == nil && ttl > 0 && !sb.CreationTimestamp.IsZero() {
			t := metav1.NewTime(sb.CreationTimestamp.Add(ttl))
			expiresAt = &t
		}
		if expiresAt != nil && !r.now().Before(expiresAt.Time) {
			return r.reapExpired(ctx, &sb, expiresAt.Time)
		}
		switch {
		case err != nil:
			r.count("error")
			return requeueWithExpiry(RequeueFailed, expiresAt, r.now()), err
		case f != nil:
			after, ferr := r.fail(ctx, &sb, *f, class, expiresAt, RequeueFailed)
			return requeueWithExpiry(after, expiresAt, r.now()), ferr
		case pod == nil:
			return requeueWithExpiry(RequeuePending, expiresAt, r.now()), nil
		}
	default:
		r.count("error")
		return requeueWithExpiry(RequeueFailed, expiresAt, r.now()), fmt.Errorf("reading Pod %s/%s: %w", ns, name, err)
	}
	if expiresAt == nil && ttl > 0 && !sb.CreationTimestamp.IsZero() {
		t := metav1.NewTime(sb.CreationTimestamp.Add(ttl))
		expiresAt = &t
	}
	if expiresAt != nil && !r.now().Before(expiresAt.Time) {
		return r.reapExpired(ctx, &sb, expiresAt.Time)
	}

	c := &sandboxcli.Clients{Kube: r.Kube, Dynamic: r.Dynamic}
	sum := sandboxcli.SandboxSummary(ctx, c, &sb, pod, r.TrustDomain)
	st := sandboxcli.StatusFromSummary(sum)
	st.Class = class
	st.ExpiresAt = expiresAt
	podCreated := metav1.Condition{
		Type:    v1alpha1.ConditionPodCreated,
		Status:  metav1.ConditionTrue,
		Reason:  v1alpha1.ReasonPodCreated,
		Message: "Pod " + name + " is this Sandbox's",
	}
	readyCond := metav1.Condition{Type: v1alpha1.ConditionReady}
	switch {
	case sb.Spec.Paused && sum.Bound && sum.PodPhase == string(corev1.PodRunning) && !sum.PodReady:
		st.Phase = v1alpha1.SandboxPaused
		readyCond.Status, readyCond.Reason, readyCond.Message = metav1.ConditionFalse, v1alpha1.ReasonPaused, "the Sandbox is paused in place"
	case sum.Bound && sum.PodPhase != string(corev1.PodRunning):
		st.Phase = v1alpha1.SandboxPending
		readyCond.Status, readyCond.Reason, readyCond.Message = metav1.ConditionFalse, v1alpha1.ReasonPodNotRunning, "the pod is "+sum.PodPhase+", not Running"
	case sum.Bound && !sum.PodReady:
		st.Phase = v1alpha1.SandboxPending
		readyCond.Status, readyCond.Reason, readyCond.Message = metav1.ConditionFalse, v1alpha1.ReasonPodNotReady, "the pod is Running, waiting for Ready"
	case sum.Bound:
		st.Phase = v1alpha1.SandboxReady
		readyCond.Status, readyCond.Reason, readyCond.Message = metav1.ConditionTrue, v1alpha1.ReasonReady, "bound, pod Running and Ready"
	default:
		st.Phase = v1alpha1.SandboxPending
		readyCond.Status, readyCond.Reason, readyCond.Message = metav1.ConditionFalse, v1alpha1.ReasonNotBound, "the Pod is not bound to this Sandbox"
	}
	if err := r.writeStatus(ctx, &sb, st, podCreated, readyCond); err != nil {
		r.count("error")
		return requeueWithExpiry(RequeuePending, expiresAt, r.now()), err
	}
	r.count(string(st.Phase))
	if st.Phase == v1alpha1.SandboxReady || st.Phase == v1alpha1.SandboxPaused {
		return requeueWithExpiry(r.Resync, expiresAt, r.now()), nil
	}
	return requeueWithExpiry(RequeuePending, expiresAt, r.now()), nil
}

func (r *Reconciler) createPod(ctx context.Context, sb *v1alpha1.Sandbox) (*corev1.Pod, *v1alpha1.SandboxClassRef, time.Duration, *failure, error) {
	class := sb.Status.Class
	c, f, err := r.readClass(ctx, sb.Spec.ClassName)
	if f != nil || err != nil {
		return nil, class, 0, f, err
	}
	class = &v1alpha1.SandboxClassRef{Name: c.Name, UID: string(c.UID), Generation: c.Generation}
	var pinNode, snapUID string
	renderSB := sb
	if sb.Spec.FromSnapshot != nil {
		su, serr := r.Dynamic.Resource(SnapshotGVR).Namespace(sb.Namespace).Get(ctx, *sb.Spec.FromSnapshot, metav1.GetOptions{})
		if apierrors.IsNotFound(serr) {
			return nil, class, 0, &failure{v1alpha1.ReasonSnapshotNotFound, fmt.Sprintf("SandboxSnapshot %s/%s not found", sb.Namespace, *sb.Spec.FromSnapshot)}, nil
		}
		if serr != nil {
			return nil, class, 0, nil, fmt.Errorf("reading SandboxSnapshot %s/%s: %w", sb.Namespace, *sb.Spec.FromSnapshot, serr)
		}
		var snap v1alpha1.SandboxSnapshot
		if derr := runtime.DefaultUnstructuredConverter.FromUnstructured(su.Object, &snap); derr != nil {
			return nil, class, 0, nil, derr
		}
		if snap.DeletionTimestamp != nil {
			return nil, class, 0, &failure{v1alpha1.ReasonSnapshotNotReady, fmt.Sprintf("SandboxSnapshot %s/%s is being deleted", sb.Namespace, snap.Name)}, nil
		}
		if snap.Status.Phase != v1alpha1.SnapshotReady || snap.Status.Node == "" {
			return nil, class, 0, &failure{v1alpha1.ReasonSnapshotNotReady, fmt.Sprintf("SandboxSnapshot %s/%s is %q, not Ready", sb.Namespace, snap.Name, snap.Status.Phase)}, nil
		}
		if snap.Status.Class == nil || snap.Status.Class.Name != c.Name || snap.Status.Class.UID != string(c.UID) || snap.Status.Class.Generation != c.Generation {
			return nil, class, 0, &failure{v1alpha1.ReasonClassChanged, fmt.Sprintf("SandboxClass %s changed since SandboxSnapshot %s was taken", c.Name, snap.Name)}, nil
		}
		pinNode = snap.Status.Node
		snapUID = string(snap.UID)
		if snap.Status.Resources != nil {
			cp := sb.DeepCopy()
			cpu := snap.Status.Resources.CPU
			mem := snap.Status.Resources.Memory
			cp.Spec.Resources = &v1alpha1.ResourcesMax{
				CPU:    &cpu,
				Memory: &mem,
			}
			renderSB = cp
		}
	}
	pod, ref := sandboxrender.Pod(c, renderSB, r.Render)
	if ref != nil {
		return nil, class, 0, &failure{ref.Reason, ref.Message}, nil //nolint:nilerr // typed render refusal recorded in Sandbox status, not a controller error
	}
	var ttl time.Duration
	if res, _ := sandboxrender.Resolve(c, renderSB); res.TTL > 0 {
		ttl = res.TTL
	}
	if pinNode != "" {
		if pod.Spec.NodeSelector == nil {
			pod.Spec.NodeSelector = map[string]string{}
		}
		if existing, ok := pod.Spec.NodeSelector["kubernetes.io/hostname"]; ok && existing != pinNode {
			return nil, class, ttl, &failure{v1alpha1.ReasonSnapshotNotReady, fmt.Sprintf("class placement pins node %q, conflicting with snapshot node %q", existing, pinNode)}, nil
		}
		pod.Spec.NodeSelector["kubernetes.io/hostname"] = pinNode
		vmSpec, uerr := podspec.Unmarshal(pod.Annotations[podspec.AnnotationVMSpec])
		if uerr != nil {
			return nil, class, ttl, nil, fmt.Errorf("decoding rendered vm-spec: %w", uerr)
		}
		vmSpec.FromSnapshot = snapUID
		updated, merr := vmSpec.Marshal()
		if merr != nil {
			return nil, class, ttl, nil, fmt.Errorf("encoding snapshot vm-spec: %w", merr)
		}
		pod.Annotations[podspec.AnnotationVMSpec] = updated
	}
	if err := r.ensureAnchorDenyAllNetPol(ctx, sb.Namespace); err != nil {
		return nil, class, ttl, nil, fmt.Errorf("reconcile anchor NetworkPolicy in %s: %w", sb.Namespace, err)
	}
	created, err := r.Kube.CoreV1().Pods(sb.Namespace).Create(ctx, pod, metav1.CreateOptions{FieldManager: FieldManager})
	switch {
	case err == nil:
		r.Log.Info("Sandbox Pod created", "namespace", sb.Namespace, "sandbox", sb.Name, "sandbox_uid", string(sb.UID),
			"class", c.Name, "class_uid", string(c.UID), "class_generation", c.Generation, "level", sandboxrender.Level(c))
		return created, class, ttl, nil, nil
	case apierrors.IsAlreadyExists(err):
		return nil, class, ttl, nil, nil
	}
	msg := apiMessage(err)
	r.Log.Warn("Sandbox Pod create refused", "namespace", sb.Namespace, "sandbox", sb.Name, "err", msg)
	return nil, class, ttl, &failure{v1alpha1.ReasonPodRefused, "the API server refused the Pod: " + msg}, nil //nolint:nilerr // API server refusal recorded in Sandbox status
}

// AnchorDenyAllNetPolName is the per-namespace deny-all NetworkPolicy that
// boxe-controller reconciles for Anchor Pods before creating any Pod in a
// Sandbox namespace.
const AnchorDenyAllNetPolName = "boxe-anchor-deny-all"

func anchorDenyAllNetPol(ns string) *networkingv1.NetworkPolicy {
	return &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name:      AnchorDenyAllNetPolName,
			Namespace: ns,
			Labels: map[string]string{
				"app.kubernetes.io/part-of":    "boxe",
				"app.kubernetes.io/managed-by": FieldManager,
			},
		},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{
				MatchExpressions: []metav1.LabelSelectorRequirement{{
					Key:      "boxe.ai/class",
					Operator: metav1.LabelSelectorOpExists,
				}},
			},
			PolicyTypes: []networkingv1.PolicyType{
				networkingv1.PolicyTypeIngress,
				networkingv1.PolicyTypeEgress,
			},
		},
	}
}

func (r *Reconciler) ensureAnchorDenyAllNetPol(ctx context.Context, ns string) error {
	npClient := r.Kube.NetworkingV1().NetworkPolicies(ns)
	desired := anchorDenyAllNetPol(ns)
	existing, err := npClient.Get(ctx, AnchorDenyAllNetPolName, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		if _, cerr := npClient.Create(ctx, desired, metav1.CreateOptions{FieldManager: FieldManager}); cerr != nil && !apierrors.IsAlreadyExists(cerr) {
			return cerr
		}
		return nil
	}
	if err != nil {
		return err
	}
	if reflect.DeepEqual(existing.Spec, desired.Spec) {
		return nil
	}
	updated := existing.DeepCopy()
	updated.Spec = desired.Spec
	_, err = npClient.Update(ctx, updated, metav1.UpdateOptions{FieldManager: FieldManager})
	return err
}

// readClass reads the SandboxClass live.
func (r *Reconciler) readClass(ctx context.Context, name string) (*v1alpha1.SandboxClass, *failure, error) {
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

func apiMessage(err error) string {
	var st apierrors.APIStatus
	if errors.As(err, &st) && st.Status().Message != "" {
		return st.Status().Message
	}
	return err.Error()
}

func existingExpiresAt(sb *v1alpha1.Sandbox) *metav1.Time {
	if sb.Status.ExpiresAt != nil {
		t := *sb.Status.ExpiresAt
		return &t
	}
	if sb.Spec.TTL != nil && sb.Spec.TTL.Duration > 0 && !sb.CreationTimestamp.IsZero() {
		t := metav1.NewTime(sb.CreationTimestamp.Add(sb.Spec.TTL.Duration))
		return &t
	}
	return nil
}

func requeueWithExpiry(after time.Duration, expiresAt *metav1.Time, now time.Time) time.Duration {
	if expiresAt == nil {
		return after
	}
	rem := expiresAt.Sub(now)
	if rem <= 0 {
		return time.Second
	}
	if after <= 0 || rem < after {
		return rem
	}
	return after
}

// reapExpired deletes an expired Sandbox, guarded by its UID so a recreated
// Sandbox of the same name is never deleted.
func (r *Reconciler) reapExpired(ctx context.Context, sb *v1alpha1.Sandbox, expiresAt time.Time) (time.Duration, error) {
	uid := sb.UID
	err := r.Dynamic.Resource(sandboxcli.BoxeSandboxGVR).Namespace(sb.Namespace).Delete(ctx, sb.Name, metav1.DeleteOptions{
		Preconditions: &metav1.Preconditions{UID: &uid},
	})
	switch {
	case err == nil:
		r.Log.Info("Sandbox expired; reaped", "namespace", sb.Namespace, "sandbox", sb.Name, "sandbox_uid", string(sb.UID),
			"expires_at", expiresAt.UTC().Format(time.RFC3339))
		r.count("expired")
		return 0, nil
	case apierrors.IsNotFound(err), apierrors.IsConflict(err):
		return 0, nil
	default:
		r.count("error")
		return RequeueFailed, fmt.Errorf("reaping expired Sandbox %s/%s: %w", sb.Namespace, sb.Name, err)
	}
}

func (r *Reconciler) fail(ctx context.Context, sb *v1alpha1.Sandbox, f failure, class *v1alpha1.SandboxClassRef, expiresAt *metav1.Time, requeue time.Duration) (time.Duration, error) {
	st := v1alpha1.SandboxStatus{Phase: v1alpha1.SandboxFailed, Class: class, ExpiresAt: expiresAt}
	podCreated := metav1.Condition{Type: v1alpha1.ConditionPodCreated, Status: metav1.ConditionFalse, Reason: f.reason, Message: f.message}
	readyCond := metav1.Condition{Type: v1alpha1.ConditionReady, Status: metav1.ConditionFalse, Reason: f.reason, Message: f.message}
	if err := r.writeStatus(ctx, sb, st, podCreated, readyCond); err != nil {
		r.count("error")
		return requeue, err
	}
	r.count(string(v1alpha1.SandboxFailed))
	return requeue, nil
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

// PatchStatus replaces the status of the boxe Sandbox ns/name whose UID is uid.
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

func (r *Reconciler) patchUnreadable(ctx context.Context, ns, name string, readErr error) error {
	msg := apiMessage(readErr)
	now := metav1.NewTime(r.now())
	patch, err := json.Marshal(map[string]any{"status": map[string]any{
		"phase": v1alpha1.SandboxFailed,
		"conditions": []metav1.Condition{
			{Type: v1alpha1.ConditionPodCreated, Status: metav1.ConditionFalse, Reason: v1alpha1.ReasonSandboxUnreadable,
				Message: "boxe-controller cannot read the Sandbox, so it creates no Pod: " + msg, LastTransitionTime: now},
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
