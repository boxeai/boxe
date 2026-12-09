package sandboxcli

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/runtime"

	"github.com/boxeai/boxe/api/v1alpha1"
	"github.com/boxeai/boxe/internal/sandboxbinding"
)

// BoxeSandboxGVR is the boxe Sandbox, addressed by explicit group,
// version and resource: a bare "sandboxes" also names agent-sandbox's kind.
var BoxeSandboxGVR = v1alpha1.GroupVersion.WithResource("sandboxes")

// KindBoxeSandbox is the kind a Summary is of: a boxe Sandbox.
const KindBoxeSandbox = "Sandbox"

// Warning texts for a boxe Sandbox. Tests match on these prefixes.
const (
	warnNotReported = "boxe-controller has not reported on this Sandbox yet"
	warnStale       = "boxe-controller's status is for generation %d, the Sandbox is at %d"
)

// ClaimSummary reads a boxe Sandbox's claim ns/name, and everything its
// summary needs, with c and summarizes it under trustDomain.
// boxe-controller writes the boxe Sandbox's status from it
// (internal/sandboxreconcile); boxectl reads that status.
func ClaimSummary(ctx context.Context, c *Clients, ns, name, trustDomain string, now time.Time) (Summary, error) {
	o, err := c.gather(ctx, ns, name)
	if err != nil {
		return Summary{}, err
	}
	return Summarize(o, site{TrustDomain: trustDomain}, now), nil
}

// StatusFromSummary is the boxe Sandbox status boxe-controller writes for a
// claim's summary. Phase and conditions are the reconciler's.
func StatusFromSummary(s Summary) v1alpha1.SandboxStatus {
	st := v1alpha1.SandboxStatus{
		WarmPool: s.WarmPool, Binding: s.State, AgentSandbox: s.Sandbox,
		Pod: s.Pod, PodUID: s.PodUID, Node: s.Node, PodPhase: s.PodPhase, SPIFFEID: s.SPIFFEID,
		Labels: s.Labels, Warnings: s.Warnings,
	}
	for _, p := range s.EgressPolicies {
		st.EgressPolicies = append(st.EgressPolicies, v1alpha1.SandboxPolicyStatus{Name: p.Name, Mode: p.Mode, Accepted: p.Accepted, Reason: p.Reason,
			Message: p.Message, Source: p.Source})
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
// as boxe-controller wrote it. A status for an older generation, or none,
// is reported as such.
func SummaryOfSandbox(sb *v1alpha1.Sandbox, _ time.Time) Summary {
	st := sb.Status
	s := Summary{
		Kind: KindBoxeSandbox, Name: sb.Name, Namespace: sb.Namespace, Class: sb.Spec.ClassName, WarmPool: st.WarmPool,
		State: st.Binding, Sandbox: st.AgentSandbox, Pod: st.Pod, PodUID: st.PodUID, Node: st.Node,
		PodPhase: st.PodPhase, SPIFFEID: st.SPIFFEID, Labels: map[string]string{}, Phase: string(st.Phase),
		Conditions: st.Conditions, EgressPolicies: []PolicyStatus{}, Warnings: []string{},
	}
	for k, v := range st.Labels {
		s.Labels[k] = v
	}
	s.Bound = st.Binding == string(sandboxbinding.Claimed) && st.Pod != ""
	s.PodReady = st.Phase == v1alpha1.SandboxReady && s.Bound
	for _, p := range st.EgressPolicies {
		s.EgressPolicies = append(s.EgressPolicies, PolicyStatus{Name: p.Name, Mode: p.Mode, Accepted: p.Accepted, Reason: p.Reason, Message: p.Message,
			Source: p.Source})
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
	if c := meta.FindStatusCondition(st.Conditions, v1alpha1.ConditionClaimed); c != nil && c.Status != metav1.ConditionTrue {
		s.Warnings = append(s.Warnings, fmt.Sprintf("boxe-controller made no claim (%s): %s", c.Reason, c.Message))
	}
	if s.State == "" {
		s.State = "NotBound"
	}
	return s
}

// ready reports whether a boxe Sandbox's summary says it is wired: phase
// Ready for the current generation and bound.
func ready(s Summary) bool {
	if s.Phase != string(v1alpha1.SandboxReady) || !s.Bound {
		return false
	}
	stale := warnStale[:strings.IndexByte(warnStale, '%')]
	return !slices.ContainsFunc(s.Warnings, func(w string) bool { return strings.HasPrefix(w, stale) })
}

// claimFailed is the Claimed condition when it is False: boxe-controller
// made no claim and will not until something changes.
func claimFailed(s Summary) *metav1.Condition {
	c := meta.FindStatusCondition(s.Conditions, v1alpha1.ConditionClaimed)
	if c != nil && c.Status == metav1.ConditionFalse {
		return c
	}
	return nil
}

// getBoxe reads boxe Sandbox ns/name.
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

// watchBoxe returns a channel that receives (coalesced) whenever the boxe
// Sandbox changes, until ctx is done. If the watch cannot be opened (no
// watch permission, an old API server), it returns nil: a nil channel never
// receives, and the caller's poll still runs.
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

// noBoxe reports whether err says there is no such boxe Sandbox, or no boxe
// Sandbox kind at all (an older install).
func noBoxe(err error) bool {
	if apierrors.IsNotFound(err) {
		return true
	}
	return meta.IsNoMatchError(err)
}
