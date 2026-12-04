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
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/samueltorres/boxe/api/v1alpha1"
	"github.com/samueltorres/boxe/internal/sandboxbinding"
)

// BoxeSandboxGVR is the boxe Sandbox (P8.1), addressed by explicit group,
// version and resource: a bare "sandboxes" also names agent-sandbox's kind
// (D106).
var BoxeSandboxGVR = v1alpha1.GroupVersion.WithResource("sandboxes")

// SandboxPoolGVR is the boxe SandboxPool.
var SandboxPoolGVR = v1alpha1.GroupVersion.WithResource("sandboxpools")

// The kinds a Summary can be of.
const (
	KindBoxeSandbox = "Sandbox"
	KindClaim       = sandboxbinding.KindSandboxClaim
)

// Warning texts for a boxe Sandbox. Tests match on these prefixes.
const (
	warnNotReported = "boxe-controller has not reported on this Sandbox yet"
	warnStale       = "boxe-controller's status is for generation %d, the Sandbox is at %d"
)

// ClaimSummary reads claim ns/name, and everything its summary needs, with
// c and summarizes it under trustDomain and ingressDomain. boxe-controller
// writes a boxe Sandbox's status from it (internal/sandboxreconcile).
func ClaimSummary(ctx context.Context, c *Clients, ns, name, trustDomain, ingressDomain string, now time.Time) (Summary, error) {
	o, err := c.gather(ctx, ns, name)
	if err != nil {
		return Summary{}, err
	}
	return Summarize(o, site{TrustDomain: trustDomain, IngressDomain: ingressDomain}, now), nil
}

// StatusFromSummary is the boxe Sandbox status boxe-controller writes for a
// claim's summary. Phase and conditions are the reconciler's.
func StatusFromSummary(s Summary) v1alpha1.SandboxStatus {
	st := v1alpha1.SandboxStatus{
		Creator: s.Creator, WarmPool: s.WarmPool, Binding: s.State, AgentSandbox: s.Sandbox,
		Pod: s.Pod, PodUID: s.PodUID, Node: s.Node, PodPhase: s.PodPhase, SPIFFEID: s.SPIFFEID,
		Labels: s.Labels, Warnings: s.Warnings,
	}
	c := s.Certificate
	st.Certificate = &v1alpha1.SandboxCertificate{Issued: c.Issued, Known: c.Known, Serial: c.Serial}
	if c.NotAfter != nil {
		t := metav1.NewTime(*c.NotAfter)
		st.Certificate.NotAfter = &t
	}
	if c.At != nil {
		t := metav1.NewTime(*c.At)
		st.Certificate.RecordedAt = &t
	}
	conv := func(ps []PolicyStatus) []v1alpha1.SandboxPolicyStatus {
		var out []v1alpha1.SandboxPolicyStatus
		for _, p := range ps {
			out = append(out, v1alpha1.SandboxPolicyStatus{Name: p.Name, Mode: p.Mode, Accepted: p.Accepted, Reason: p.Reason,
				Message: p.Message, Source: p.Source, Ports: p.Ports})
		}
		return out
	}
	st.EgressPolicies, st.IngressPolicies = conv(s.EgressPolicies), conv(s.IngressPolicies)
	for _, h := range s.Hostnames {
		st.Hostnames = append(st.Hostnames, v1alpha1.SandboxHostname{Port: h.Port, Host: h.Host, OpenedBy: h.OpenedBy})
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
// as boxe-controller wrote it. It adds two checks of its own, each of which
// only takes away: a status for an older generation, or none, is reported
// as such; and a certificate that has expired since the status was written
// is not shown as issued.
func SummaryOfSandbox(sb *v1alpha1.Sandbox, now time.Time) Summary {
	st := sb.Status
	s := Summary{
		Kind: KindBoxeSandbox, Name: sb.Name, Namespace: sb.Namespace, Class: sb.Spec.ClassName, WarmPool: st.WarmPool,
		Creator: st.Creator, State: st.Binding, Sandbox: st.AgentSandbox, Pod: st.Pod, PodUID: st.PodUID, Node: st.Node,
		PodPhase: st.PodPhase, SPIFFEID: st.SPIFFEID, Labels: map[string]string{}, Phase: string(st.Phase),
		Conditions: st.Conditions, EgressPolicies: []PolicyStatus{}, IngressPolicies: []PolicyStatus{},
		Hostnames: []Hostname{}, Warnings: []string{},
	}
	if s.Creator == "" {
		s.Creator = sb.Annotations[annotationCreator]
	}
	for k, v := range st.Labels {
		s.Labels[k] = v
	}
	s.Bound = st.Binding == string(sandboxbinding.Claimed) && st.Pod != ""
	expired := false
	if c := st.Certificate; c != nil {
		s.Certificate = Certificate{Issued: c.Issued, Known: c.Known, Serial: c.Serial}
		if c.NotAfter != nil {
			t := c.NotAfter.Time
			s.Certificate.NotAfter = &t
			if c.Issued && !now.Before(t) {
				s.Certificate.Issued, expired = false, true
			}
		}
		if c.RecordedAt != nil {
			t := c.RecordedAt.Time
			s.Certificate.At = &t
		}
	}
	conv := func(ps []v1alpha1.SandboxPolicyStatus) []PolicyStatus {
		out := []PolicyStatus{}
		for _, p := range ps {
			out = append(out, PolicyStatus{Name: p.Name, Mode: p.Mode, Accepted: p.Accepted, Reason: p.Reason, Message: p.Message,
				Source: p.Source, Ports: p.Ports})
		}
		return out
	}
	s.EgressPolicies, s.IngressPolicies = conv(st.EgressPolicies), conv(st.IngressPolicies)
	for _, h := range st.Hostnames {
		by := h.OpenedBy
		if by == nil {
			by = []string{}
		}
		s.Hostnames = append(s.Hostnames, Hostname{Port: h.Port, Host: h.Host, OpenedBy: by})
	}
	s.Warnings = append(s.Warnings, st.Warnings...)
	switch {
	case len(st.Conditions) == 0:
		s.Warnings = append(s.Warnings, warnNotReported)
		s.State, s.Bound, s.Certificate.Issued = "NotReported", false, false
	case st.ObservedGeneration < sb.Generation:
		s.Warnings = append(s.Warnings, fmt.Sprintf(warnStale, st.ObservedGeneration, sb.Generation))
		s.Certificate.Issued = false
	}
	if expired {
		s.Warnings = append(s.Warnings, fmt.Sprintf(warnCertExpired, s.Pod, st.Certificate.NotAfter.UTC().Format(time.RFC3339)))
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
// Ready for the current generation, bound, and its certificate current.
func ready(s Summary) bool {
	if s.Phase != string(v1alpha1.SandboxReady) || !s.Bound || !s.Certificate.Issued {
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
// Sandbox kind at all (an install from before P8.1).
func noBoxe(err error) bool {
	if apierrors.IsNotFound(err) {
		return true
	}
	return meta.IsNoMatchError(err)
}

// ownedByBoxe reports whether a claim is controlled by a boxe Sandbox.
func ownedByBoxe(refs []metav1.OwnerReference) bool {
	for _, r := range refs {
		gv, err := schema.ParseGroupVersion(r.APIVersion)
		if err == nil && gv.Group == v1alpha1.GroupVersion.Group && r.Kind == "Sandbox" {
			return true
		}
	}
	return false
}
