package sandboxreconcile

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"

	"github.com/boxeai/boxe/api/v1alpha1"
	"github.com/boxeai/boxe/internal/sandboxcli"
	"github.com/boxeai/boxe/internal/sandboxrender"
)

// SnapshotGVR is the SandboxSnapshot resource.
var SnapshotGVR = v1alpha1.GroupVersion.WithResource("sandboxsnapshots")

// ReconcileSnapshot owns SandboxSnapshot metadata (finalizer boxe.ai/runner-snapshot
// and immutable label boxe.ai/node) and controller-owned status fields (class,
// sourceSandboxUID, sourcePodUID, node, resources). boxe-runner writes only
// status (phase, runtime, sizeBytes, conditions) under boxe-runner-snapshot-status.
func (r *Reconciler) ReconcileSnapshot(ctx context.Context, ns, name string) (time.Duration, error) {
	snaps := r.Dynamic.Resource(SnapshotGVR).Namespace(ns)
	u, err := snaps.Get(ctx, name, metav1.GetOptions{})
	switch {
	case apierrors.IsNotFound(err):
		return 0, nil
	case err != nil:
		return RequeueFailed, fmt.Errorf("reading SandboxSnapshot %s/%s: %w", ns, name, err)
	}
	var snap v1alpha1.SandboxSnapshot
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(u.Object, &snap); err != nil {
		return RequeueFailed, fmt.Errorf("decoding SandboxSnapshot %s/%s: %w", ns, name, err)
	}

	// Deletion path: remove controller-owned finalizer once runner sets
	// CleanedUp=True, or when the snapshot was never placed on a node, or when
	// its node no longer exists (Lost).
	if snap.DeletionTimestamp != nil {
		if !slices.Contains(snap.Finalizers, v1alpha1.SnapshotFinalizer) {
			return 0, nil
		}
		nodeName := snap.Labels[v1alpha1.LabelSnapshotNode]
		canRelease := nodeName == "" ||
			snap.Status.Phase == v1alpha1.SnapshotLost ||
			meta.IsStatusConditionTrue(snap.Status.Conditions, v1alpha1.ConditionCleanedUp)
		if !canRelease && nodeName != "" {
			if _, nerr := r.Kube.CoreV1().Nodes().Get(ctx, nodeName, metav1.GetOptions{}); apierrors.IsNotFound(nerr) {
				canRelease = true
			}
		}
		if !canRelease {
			return RequeuePending, nil
		}
		var kept []string
		for _, f := range snap.Finalizers {
			if f != v1alpha1.SnapshotFinalizer {
				kept = append(kept, f)
			}
		}
		patch, _ := json.Marshal(map[string]any{"metadata": map[string]any{"finalizers": kept}})
		if _, err := snaps.Patch(ctx, name, types.MergePatchType, patch, metav1.PatchOptions{FieldManager: FieldManager}); err != nil && !apierrors.IsNotFound(err) {
			return RequeuePending, fmt.Errorf("removing finalizer on SandboxSnapshot %s/%s: %w", ns, name, err)
		}
		return 0, nil
	}

	// Ensure finalizer is present before stamping node label.
	if !slices.Contains(snap.Finalizers, v1alpha1.SnapshotFinalizer) {
		fins := append(slices.Clone(snap.Finalizers), v1alpha1.SnapshotFinalizer)
		patch, _ := json.Marshal(map[string]any{"metadata": map[string]any{"finalizers": fins}})
		if _, err := snaps.Patch(ctx, name, types.MergePatchType, patch, metav1.PatchOptions{FieldManager: FieldManager}); err != nil {
			return RequeuePending, fmt.Errorf("adding finalizer to SandboxSnapshot %s/%s: %w", ns, name, err)
		}
		return RequeuePending, nil
	}

	// Already bound to a node: monitor for node disappearance (-> Lost).
	if nodeName := snap.Labels[v1alpha1.LabelSnapshotNode]; nodeName != "" {
		if snap.Status.Phase != v1alpha1.SnapshotLost {
			if _, nerr := r.Kube.CoreV1().Nodes().Get(ctx, nodeName, metav1.GetOptions{}); apierrors.IsNotFound(nerr) {
				st := snap.Status
				st.Phase = v1alpha1.SnapshotLost
				st.ObservedGeneration = snap.Generation
				if err := r.patchSnapshotStatus(ctx, ns, name, st); err != nil {
					return RequeuePending, err
				}
			}
		}
		return r.Resync, nil
	}

	// Terminal failure on an unbound snapshot is final: never re-resolve or
	// resurrect if a new Sandbox later reuses the same name.
	if snap.Status.Phase == v1alpha1.SnapshotFailed {
		return 0, nil
	}

	// New snapshot: resolve source Sandbox and its running, ready Anchor Pod.
	srcName := snap.Spec.SourceSandbox
	su, err := r.Dynamic.Resource(sandboxcli.BoxeSandboxGVR).Namespace(ns).Get(ctx, srcName, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return r.failSnapshot(ctx, &snap, "SourceSandboxNotFound", fmt.Sprintf("source Sandbox %s/%s not found", ns, srcName))
	}
	if err != nil {
		return RequeueFailed, fmt.Errorf("reading source Sandbox %s/%s: %w", ns, srcName, err)
	}
	var sb v1alpha1.Sandbox
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(su.Object, &sb); err != nil {
		return RequeueFailed, err
	}
	if sb.DeletionTimestamp != nil {
		return r.failSnapshot(ctx, &snap, "SourceSandboxTerminating", fmt.Sprintf("source Sandbox %s/%s is terminating", ns, srcName))
	}
	pod, err := r.Kube.CoreV1().Pods(ns).Get(ctx, srcName, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return RequeuePending, nil
	}
	if err != nil {
		return RequeueFailed, err
	}
	if pod.DeletionTimestamp != nil {
		return r.failSnapshot(ctx, &snap, "SourceSandboxTerminating", fmt.Sprintf("source Anchor Pod %s/%s is terminating", ns, srcName))
	}
	if !sandboxrender.Controls(&sb, pod) || pod.Status.Phase != corev1.PodRunning || pod.Spec.NodeName == "" {
		return RequeuePending, nil
	}
	if !sb.Spec.Paused && !podConditionReady(pod) {
		return RequeuePending, nil
	}
	classRef := sb.Status.Class
	if classRef == nil {
		return RequeuePending, nil
	}
	var res *v1alpha1.Resources
	if len(pod.Spec.Containers) > 0 {
		reqs := pod.Spec.Containers[0].Resources.Limits
		if cpu, ok := reqs[corev1.ResourceCPU]; ok {
			if mem, ok2 := reqs[corev1.ResourceMemory]; ok2 {
				res = &v1alpha1.Resources{
					CPU:    v1alpha1.Quantity(cpu.String()),
					Memory: v1alpha1.Quantity(mem.String()),
				}
			}
		}
	}

	// Write controller-owned status fields BEFORE stamping boxe.ai/node so
	// boxe-runner sees complete source metadata as soon as its node-filtered
	// watch delivers the snapshot.
	st := v1alpha1.SandboxSnapshotStatus{
		ObservedGeneration: snap.Generation,
		Class:              classRef,
		SourceSandboxUID:   string(sb.UID),
		SourcePodUID:       string(pod.UID),
		Node:               pod.Spec.NodeName,
		Resources:          res,
		Phase:              v1alpha1.SnapshotPending,
	}
	if err := r.patchSnapshotStatus(ctx, ns, name, st); err != nil {
		return RequeuePending, err
	}

	lblPatch, _ := json.Marshal(map[string]any{
		"metadata": map[string]any{
			"labels": map[string]string{
				v1alpha1.LabelSnapshotNode: pod.Spec.NodeName,
			},
		},
	})
	if _, err := snaps.Patch(ctx, name, types.MergePatchType, lblPatch, metav1.PatchOptions{FieldManager: FieldManager}); err != nil {
		return RequeuePending, fmt.Errorf("stamping node label on SandboxSnapshot %s/%s: %w", ns, name, err)
	}
	r.Log.Info("SandboxSnapshot bound to node", "namespace", ns, "snapshot", name, "source", srcName, "node", pod.Spec.NodeName)
	return 0, nil
}

func podConditionReady(pod *corev1.Pod) bool {
	for _, c := range pod.Status.Conditions {
		if c.Type == corev1.PodReady && c.Status == corev1.ConditionTrue {
			return true
		}
	}
	return false
}

func (r *Reconciler) failSnapshot(ctx context.Context, snap *v1alpha1.SandboxSnapshot, reason, msg string) (time.Duration, error) {
	st := snap.Status
	st.ObservedGeneration = snap.Generation
	st.Phase = v1alpha1.SnapshotFailed
	meta.SetStatusCondition(&st.Conditions, metav1.Condition{
		Type:               v1alpha1.ConditionReady,
		Status:             metav1.ConditionFalse,
		Reason:             reason,
		Message:            msg,
		ObservedGeneration: snap.Generation,
	})
	if err := r.patchSnapshotStatus(ctx, snap.Namespace, snap.Name, st); err != nil {
		return RequeuePending, err
	}
	return 0, nil
}

func (r *Reconciler) patchSnapshotStatus(ctx context.Context, ns, name string, st v1alpha1.SandboxSnapshotStatus) error {
	pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	body, err := json.Marshal(map[string]any{"status": st})
	if err != nil {
		return err
	}
	_, err = r.Dynamic.Resource(SnapshotGVR).Namespace(ns).Patch(pctx, name, types.MergePatchType, body, metav1.PatchOptions{FieldManager: FieldManager}, "status")
	return err
}
