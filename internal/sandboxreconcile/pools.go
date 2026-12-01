package sandboxreconcile

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"

	"github.com/samueltorres/boxe/api/v1alpha1"
	"github.com/samueltorres/boxe/internal/sandboxbinding"
	"github.com/samueltorres/boxe/internal/sandboxcli"
	"github.com/samueltorres/boxe/internal/sandboxrender"
)

// PoolGVR is the SandboxPool.
var PoolGVR = sandboxcli.SandboxPoolGVR

// ReconcilePool renders SandboxPool ns/name once and returns how soon to
// look again. The pool follows its class: every reconcile reads the class
// live and renders it, with none of a Sandbox's choices, into the pool's
// SandboxTemplate; a different render replaces the template's spec, and
// the SandboxWarmPool's Recreate strategy replaces the warm VMs made from
// the old one. A class that is missing or no longer renders scales the
// warm pool to zero: no warm VM is kept of a class boxe would not render
// now.
func (r *Reconciler) ReconcilePool(ctx context.Context, ns, name string) (time.Duration, error) {
	u, err := r.Dynamic.Resource(PoolGVR).Namespace(ns).Get(ctx, name, metav1.GetOptions{})
	switch {
	case apierrors.IsNotFound(err):
		return 0, nil
	case err != nil:
		return RequeueFailed, fmt.Errorf("reading SandboxPool %s/%s: %w", ns, name, err)
	}
	var p v1alpha1.SandboxPool
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(u.Object, &p); err != nil {
		return RequeueFailed, fmt.Errorf("SandboxPool %s/%s: %w", ns, name, err)
	}
	if p.DeletionTimestamp != nil {
		// The garbage collector deletes the template and the warm pool.
		return 0, nil
	}
	st := v1alpha1.SandboxPoolStatus{Class: p.Status.Class, WarmPool: sandboxrender.BackendName(p.UID)}
	cond := metav1.Condition{Type: v1alpha1.ConditionReady, Status: metav1.ConditionTrue, Reason: v1alpha1.ReasonRendered}
	class, f, err := r.ensurePool(ctx, &p)
	switch {
	case errors.Is(err, errRequeue):
		return RequeuePending, nil
	case err != nil:
		return RequeueFailed, err
	case f != nil:
		cond.Status, cond.Reason, cond.Message = metav1.ConditionFalse, f.reason, f.message
		if err := r.scaleDown(ctx, &p); err != nil {
			return RequeueFailed, err
		}
	default:
		st.Class = class
		cond.Message = fmt.Sprintf("rendered from SandboxClass %s generation %d", class.Name, class.Generation)
	}
	wp, err := r.Dynamic.Resource(sandboxbinding.WarmPoolGVR).Namespace(ns).Get(ctx, st.WarmPool, metav1.GetOptions{})
	if err == nil && sandboxrender.PoolControls(&p, wp) {
		n, _, _ := unstructured.NestedInt64(wp.Object, "status", "replicas")
		ready, _, _ := unstructured.NestedInt64(wp.Object, "status", "readyReplicas")
		st.Replicas, st.ReadyReplicas = int32(n), int32(ready)
	}
	if err := r.writePoolStatus(ctx, &p, st, cond); err != nil {
		return RequeuePending, err
	}
	if f != nil {
		return RequeueFailed, nil
	}
	return r.Resync, nil
}

// ensurePool makes sure pool p's template holds the class as it renders
// now and its warm pool has p's replicas, creating or updating either. It
// never touches an object of that name that p does not control.
func (r *Reconciler) ensurePool(ctx context.Context, p *v1alpha1.SandboxPool) (*v1alpha1.SandboxClassRef, *failure, error) {
	want, class, f, err := r.renderPool(ctx, p.Spec.ClassName, p)
	if f != nil || err != nil {
		return nil, f, err
	}
	name := sandboxrender.BackendName(p.UID)
	hash := want.GetAnnotations()[sandboxrender.AnnotationRendered]
	tmpls := r.Dynamic.Resource(sandboxbinding.TemplateGVR).Namespace(p.Namespace)
	t, err := tmpls.Get(ctx, name, metav1.GetOptions{})
	switch {
	case apierrors.IsNotFound(err):
		if f := r.createFor(ctx, sandboxbinding.TemplateGVR, p.Namespace, "pool", p.Name, want); f != nil {
			return nil, f, nil
		}
		r.Log.Info("SandboxPool template rendered", "namespace", p.Namespace, "pool", p.Name, "template", name,
			"class", class.Name, "class_uid", class.UID, "class_generation", class.Generation)
	case err != nil:
		return nil, nil, fmt.Errorf("reading SandboxTemplate %s/%s: %w", p.Namespace, name, err)
	case !sandboxrender.PoolControls(p, t):
		return nil, notOwned("SandboxTemplate", name, p.Namespace), nil
	case t.GetAnnotations()[sandboxrender.AnnotationRendered] != hash:
		t.Object["spec"] = want.Object["spec"]
		ann := t.GetAnnotations()
		if ann == nil {
			ann = map[string]string{}
		}
		ann[sandboxrender.AnnotationRendered] = hash
		t.SetAnnotations(ann)
		if _, err := tmpls.Update(ctx, t, metav1.UpdateOptions{FieldManager: FieldManager}); err != nil {
			if apierrors.IsConflict(err) {
				return nil, nil, errRequeue
			}
			return nil, &failure{v1alpha1.ReasonBackendRefused, "the API server refused the SandboxTemplate update: " + apiMessage(err)}, nil
		}
		r.Log.Info("SandboxPool template rendered again", "namespace", p.Namespace, "pool", p.Name, "template", name,
			"class", class.Name, "class_uid", class.UID, "class_generation", class.Generation)
	}

	pools := r.Dynamic.Resource(sandboxbinding.WarmPoolGVR).Namespace(p.Namespace)
	wp, err := pools.Get(ctx, name, metav1.GetOptions{})
	switch {
	case apierrors.IsNotFound(err):
		if f := r.createFor(ctx, sandboxbinding.WarmPoolGVR, p.Namespace, "pool", p.Name, sandboxrender.PoolWarmPool(p)); f != nil {
			return nil, f, nil
		}
	case err != nil:
		return nil, nil, fmt.Errorf("reading SandboxWarmPool %s/%s: %w", p.Namespace, name, err)
	case !sandboxrender.PoolControls(p, wp):
		return nil, notOwned("SandboxWarmPool", name, p.Namespace), nil
	default:
		if err := r.updateWarmPool(ctx, p, wp, sandboxrender.PoolWarmPoolSpec(p)); err != nil {
			return nil, &failure{v1alpha1.ReasonBackendRefused, "the API server refused the SandboxWarmPool update: " + apiMessage(err)}, nil
		}
	}
	return class, nil, nil
}

// renderPool reads class className live and renders the template a pool of
// it holds, for pool p (or, with p nil, only its hash: the template's spec
// does not depend on which pool holds it).
func (r *Reconciler) renderPool(ctx context.Context, className string, p *v1alpha1.SandboxPool) (*unstructured.Unstructured, *v1alpha1.SandboxClassRef, *failure, error) {
	c, f, err := r.readClass(ctx, className)
	if f != nil || err != nil {
		return nil, nil, f, err
	}
	if p == nil {
		p = &v1alpha1.SandboxPool{Spec: v1alpha1.SandboxPoolSpec{ClassName: className}}
	}
	pod, ref := sandboxrender.Render(c, sandboxrender.PoolSandbox(p), r.Render)
	if ref != nil {
		return nil, nil, &failure{ref.Reason, ref.Message}, nil
	}
	t, err := sandboxrender.PoolTemplate(p, pod)
	if err != nil {
		return nil, nil, nil, err
	}
	return t, &v1alpha1.SandboxClassRef{Name: c.Name, UID: string(c.UID), Generation: c.Generation}, nil, nil
}

// updateWarmPool sets the fields of want on warm pool wp, if any differs.
func (r *Reconciler) updateWarmPool(ctx context.Context, p *v1alpha1.SandboxPool, wp *unstructured.Unstructured, want map[string]any) error {
	spec, _, _ := unstructured.NestedMap(wp.Object, "spec")
	if spec == nil {
		spec = map[string]any{}
	}
	changed := false
	for k, v := range want {
		a, _ := json.Marshal(spec[k])
		b, _ := json.Marshal(v)
		if string(a) != string(b) {
			spec[k] = v
			changed = true
		}
	}
	if !changed {
		return nil
	}
	if err := unstructured.SetNestedMap(wp.Object, spec, "spec"); err != nil {
		return err
	}
	_, err := r.Dynamic.Resource(sandboxbinding.WarmPoolGVR).Namespace(p.Namespace).Update(ctx, wp, metav1.UpdateOptions{FieldManager: FieldManager})
	if err == nil {
		r.Log.Info("SandboxWarmPool updated", "namespace", p.Namespace, "pool", p.Name, "warm_pool", wp.GetName(), "replicas", want["replicas"])
	}
	return err
}

// scaleDown sets pool p's warm pool to no replicas, if p controls it.
func (r *Reconciler) scaleDown(ctx context.Context, p *v1alpha1.SandboxPool) error {
	wp, err := r.Dynamic.Resource(sandboxbinding.WarmPoolGVR).Namespace(p.Namespace).Get(ctx, sandboxrender.BackendName(p.UID), metav1.GetOptions{})
	switch {
	case apierrors.IsNotFound(err):
		return nil
	case err != nil:
		return err
	case !sandboxrender.PoolControls(p, wp):
		return nil
	}
	return r.updateWarmPool(ctx, p, wp, map[string]any{"replicas": int64(0)})
}

func (r *Reconciler) writePoolStatus(ctx context.Context, p *v1alpha1.SandboxPool, st v1alpha1.SandboxPoolStatus, cond metav1.Condition) error {
	st.ObservedGeneration = p.Generation
	st.Conditions = append([]metav1.Condition(nil), p.Status.Conditions...)
	cond.ObservedGeneration = p.Generation
	cond.LastTransitionTime = metav1.NewTime(r.now())
	meta.SetStatusCondition(&st.Conditions, cond)
	a, _ := json.Marshal(p.Status)
	b, _ := json.Marshal(st)
	if string(a) == string(b) {
		return nil
	}
	patch, err := json.Marshal([]map[string]any{
		{"op": "test", "path": "/metadata/uid", "value": string(p.UID)},
		{"op": "add", "path": "/status", "value": st},
	})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	_, err = r.Dynamic.Resource(PoolGVR).Namespace(p.Namespace).Patch(ctx, p.Name, types.JSONPatchType, patch,
		metav1.PatchOptions{FieldManager: FieldManager}, "status")
	return err
}

// poolChoice is the SandboxPool a Sandbox claims from.
type poolChoice struct {
	pool, warmPool string
	class          *v1alpha1.SandboxClassRef
}

// findPool returns the SandboxPool Sandbox sb claims from, if any: the
// first by name in sb's namespace of sb's class whose template holds the
// class as it renders now, read live, and whose warm pool names that
// template, both controlled by the pool. It never reads a pool's status.
// A class that does not render is the Sandbox's own failure, as on a cold
// start.
func (r *Reconciler) findPool(ctx context.Context, sb *v1alpha1.Sandbox) (*poolChoice, *failure, error) {
	l, err := r.Dynamic.Resource(PoolGVR).Namespace(sb.Namespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, nil, fmt.Errorf("listing SandboxPools in %s: %w", sb.Namespace, err)
	}
	var pools []v1alpha1.SandboxPool
	for _, u := range l.Items {
		var p v1alpha1.SandboxPool
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(u.Object, &p); err != nil {
			continue
		}
		if p.Spec.ClassName == sb.Spec.ClassName && p.DeletionTimestamp == nil && p.UID != "" {
			pools = append(pools, p)
		}
	}
	if len(pools) == 0 {
		return nil, nil, nil
	}
	slices.SortFunc(pools, func(a, b v1alpha1.SandboxPool) int {
		switch {
		case a.Name < b.Name:
			return -1
		case a.Name > b.Name:
			return 1
		}
		return 0
	})
	want, class, f, err := r.renderPool(ctx, sb.Spec.ClassName, nil)
	if f != nil || err != nil {
		return nil, f, err
	}
	hash := want.GetAnnotations()[sandboxrender.AnnotationRendered]
	for i := range pools {
		p := &pools[i]
		name := sandboxrender.BackendName(p.UID)
		t, err := r.Dynamic.Resource(sandboxbinding.TemplateGVR).Namespace(p.Namespace).Get(ctx, name, metav1.GetOptions{})
		if err != nil || !sandboxrender.PoolControls(p, t) || t.GetAnnotations()[sandboxrender.AnnotationRendered] != hash {
			continue
		}
		wp, err := r.Dynamic.Resource(sandboxbinding.WarmPoolGVR).Namespace(p.Namespace).Get(ctx, name, metav1.GetOptions{})
		if err != nil || !sandboxrender.PoolControls(p, wp) {
			continue
		}
		if ref, _, _ := unstructured.NestedString(wp.Object, "spec", "sandboxTemplateRef", "name"); ref != name {
			continue
		}
		return &poolChoice{pool: p.Name, warmPool: name, class: class}, nil, nil
	}
	return nil, nil, nil
}

// poolOwning names the SandboxPool that controls warm pool ns/name, or ""
// when it is gone or no pool's.
func (r *Reconciler) poolOwning(ctx context.Context, ns, name string) (string, bool, error) {
	wp, err := r.Dynamic.Resource(sandboxbinding.WarmPoolGVR).Namespace(ns).Get(ctx, name, metav1.GetOptions{})
	switch {
	case apierrors.IsNotFound(err):
		return "", false, nil
	case err != nil:
		return "", false, err
	}
	ref := metav1.GetControllerOfNoCopy(wp)
	if ref == nil || ref.Kind != "SandboxPool" {
		return "", true, nil
	}
	return ref.Name, true, nil
}
