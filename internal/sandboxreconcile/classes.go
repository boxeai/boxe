package sandboxreconcile

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"

	"github.com/samueltorres/boxe/api/v1alpha1"
	"github.com/samueltorres/boxe/internal/sandboxrender"
)

// ReconcileClass writes SandboxClass name's Accepted condition (D122): True
// when the renderer would make Sandboxes of it (sandboxrender.ValidateClass
// under the install's settings), False with every problem otherwise. It
// reports; it never decides: the Sandbox reconciler validates the class
// again on every render and does not read this condition.
func (r *Reconciler) ReconcileClass(ctx context.Context, name string) error {
	u, err := r.Dynamic.Resource(ClassGVR).Get(ctx, name, metav1.GetOptions{})
	switch {
	case apierrors.IsNotFound(err):
		return nil
	case err != nil:
		return err
	}
	var c v1alpha1.SandboxClass
	cond := metav1.Condition{Type: v1alpha1.ConditionAccepted, Status: metav1.ConditionTrue, Reason: v1alpha1.ReasonAccepted,
		Message: "boxe-controller makes Sandboxes of this class"}
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(u.Object, &c); err != nil {
		cond.Status, cond.Reason, cond.Message = metav1.ConditionFalse, v1alpha1.ReasonInvalid, "the class does not decode: "+err.Error()
		c.Name, c.UID, c.Generation = u.GetName(), u.GetUID(), u.GetGeneration()
	} else if err := sandboxrender.ValidateClass(&c, r.Render); err != nil {
		cond.Status, cond.Reason, cond.Message = metav1.ConditionFalse, v1alpha1.ReasonInvalid, strings.ReplaceAll(err.Error(), "\n", "; ")
	}
	cond.ObservedGeneration = c.Generation
	st := v1alpha1.SandboxClassStatus{ObservedGeneration: c.Generation, Conditions: append([]metav1.Condition(nil), c.Status.Conditions...)}
	cond.LastTransitionTime = metav1.NewTime(r.now())
	meta.SetStatusCondition(&st.Conditions, cond)
	a, _ := json.Marshal(c.Status)
	b, _ := json.Marshal(st)
	if string(a) == string(b) {
		return nil
	}
	patch, err := json.Marshal([]map[string]any{
		{"op": "test", "path": "/metadata/uid", "value": string(c.UID)},
		{"op": "add", "path": "/status", "value": st},
	})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	_, err = r.Dynamic.Resource(ClassGVR).Patch(ctx, c.Name, types.JSONPatchType, patch, metav1.PatchOptions{FieldManager: FieldManager}, "status")
	if err == nil {
		r.Log.Info("SandboxClass status", "class", c.Name, "accepted", cond.Status, "message", cond.Message)
	}
	return err
}
