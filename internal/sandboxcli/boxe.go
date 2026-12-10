package sandboxcli

import (
	"context"
	"fmt"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/runtime"

	"github.com/boxeai/boxe/api/v1alpha1"
	"github.com/boxeai/boxe/internal/sandboxbinding"
)

// BoxeSandboxGVR is the boxe Sandbox resource.
var BoxeSandboxGVR = v1alpha1.GroupVersion.WithResource("sandboxes")

// BoxeSnapshotGVR is the boxe SandboxSnapshot resource.
var BoxeSnapshotGVR = v1alpha1.GroupVersion.WithResource("sandboxsnapshots")

// KindBoxeSandbox is the kind a Summary is of: a boxe Sandbox.
const KindBoxeSandbox = "Sandbox"

// Warning texts for a boxe Sandbox. Tests match on these prefixes.
const (
	warnNotReported = "boxe-controller has not reported on this Sandbox yet"
	warnStale       = "boxe-controller's status is for generation %d, the Sandbox is at %d"
)

// SandboxSummary summarizes sb with its live pod and namespace policies under trustDomain.
func SandboxSummary(ctx context.Context, c *Clients, sb *v1alpha1.Sandbox, pod *corev1.Pod, trustDomain string) Summary {
	egress, egressBad, egressErr := c.listEgress(ctx, sb.Namespace)
	return Summarize(sb, pod, egress, egressBad, egressErr, trustDomain)
}

// StatusFromSummary is the boxe Sandbox status boxe-controller writes for a summary.
func StatusFromSummary(s Summary) v1alpha1.SandboxStatus {
	st := v1alpha1.SandboxStatus{
		Binding: s.State, Pod: s.Pod, PodUID: s.PodUID, Node: s.Node,
		PodPhase: s.PodPhase, SPIFFEID: s.SPIFFEID,
		Labels: s.Labels, Warnings: s.Warnings,
	}
	for _, p := range s.EgressPolicies {
		st.EgressPolicies = append(st.EgressPolicies, v1alpha1.SandboxPolicyStatus{
			Name: p.Name, Mode: p.Mode, Accepted: p.Accepted, Reason: p.Reason,
			Message: p.Message, Source: p.Source,
		})
	}
	if len(st.Labels) == 0 {
		st.Labels = nil
	}
	if len(st.Warnings) == 0 {
		st.Warnings = nil
	}
	return st
}

// SummaryOfSandbox is what boxectl prints for a boxe Sandbox: its status,
// as boxe-controller wrote it.
func SummaryOfSandbox(sb *v1alpha1.Sandbox) Summary {
	st := sb.Status
	s := Summary{
		Kind: KindBoxeSandbox, Name: sb.Name, Namespace: sb.Namespace, Class: sb.Spec.ClassName,
		State: st.Binding, Sandbox: sb.Name, Pod: st.Pod, PodUID: st.PodUID, Node: st.Node,
		PodPhase: st.PodPhase, SPIFFEID: st.SPIFFEID, Labels: map[string]string{}, Phase: string(st.Phase),
		Conditions: st.Conditions, EgressPolicies: []PolicyStatus{}, ExpiresAt: st.ExpiresAt, Warnings: []string{},
	}
	for k, v := range st.Labels {
		s.Labels[k] = v
	}
	s.Bound = st.Binding == string(sandboxbinding.Bound) && st.Pod != ""
	s.PodReady = st.Phase == v1alpha1.SandboxReady && s.Bound
	for _, p := range st.EgressPolicies {
		s.EgressPolicies = append(s.EgressPolicies, PolicyStatus{
			Name: p.Name, Mode: p.Mode, Accepted: p.Accepted, Reason: p.Reason, Message: p.Message,
			Source: p.Source,
		})
	}
	s.Warnings = append(s.Warnings, st.Warnings...)
	switch {
	case len(st.Conditions) == 0:
		s.Warnings = append(s.Warnings, warnNotReported)
		s.State, s.Bound, s.PodReady = "NotReported", false, false
	case st.ObservedGeneration < sb.Generation:
		s.Warnings = append(s.Warnings, fmt.Sprintf(warnStale, st.ObservedGeneration, sb.Generation))
		s.PodReady = false
	}
	if c := meta.FindStatusCondition(st.Conditions, v1alpha1.ConditionPodCreated); c != nil && c.Status != metav1.ConditionTrue {
		s.Warnings = append(s.Warnings, fmt.Sprintf("boxe-controller created no Pod (%s): %s", c.Reason, c.Message))
	}
	if s.State == "" {
		s.State = "NotBound"
	}
	return s
}

func ready(s Summary) bool {
	if s.Phase != string(v1alpha1.SandboxReady) || !s.Bound {
		return false
	}
	stale := warnStale[:strings.IndexByte(warnStale, '%')]
	return !slices.ContainsFunc(s.Warnings, func(w string) bool { return strings.HasPrefix(w, stale) })
}

func podFailed(s Summary) *metav1.Condition {
	c := meta.FindStatusCondition(s.Conditions, v1alpha1.ConditionPodCreated)
	if c != nil && c.Status == metav1.ConditionFalse {
		return c
	}
	return nil
}

func (c *Clients) getBoxe(ctx context.Context, ns, name string) (*v1alpha1.Sandbox, error) {
	u, err := c.Dynamic.Resource(BoxeSandboxGVR).Namespace(ns).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return nil, err
	}
	var sb v1alpha1.Sandbox
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(u.Object, &sb); err != nil {
		return nil, fmt.Errorf("Sandbox %s/%s: %w", ns, name, err)
	}
	return &sb, nil
}

func (c *Clients) watchBoxe(ctx context.Context, ns, name string) <-chan struct{} {
	w, err := c.Dynamic.Resource(BoxeSandboxGVR).Namespace(ns).Watch(ctx, metav1.ListOptions{
		FieldSelector: fields.OneTermEqualSelector("metadata.name", name).String(),
	})
	if err != nil {
		return nil
	}
	changed := make(chan struct{}, 1)
	go func() {
		defer w.Stop()
		for range w.ResultChan() {
			select {
			case changed <- struct{}{}:
			default:
			}
		}
	}()
	return changed
}

func noBoxe(err error) bool {
	if apierrors.IsNotFound(err) {
		return true
	}
	return meta.IsNoMatchError(err)
}
