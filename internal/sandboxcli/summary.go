package sandboxcli

import (
	"fmt"
	"sort"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/boxeai/boxe/api/v1alpha1"
	"github.com/boxeai/boxe/internal/policy"
	"github.com/boxeai/boxe/internal/sandboxbinding"
)

// Summary is what get, list and create print for one boxe Sandbox, and
// what boxe-controller computes from its claim to write its status. It
// reports what the cluster's objects say; it decides nothing.
type Summary struct {
	// Kind is always Sandbox: a boxe Sandbox.
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	Namespace string `json:"namespace"`
	// Phase and Conditions are a boxe Sandbox's.
	Phase      string             `json:"phase,omitempty"`
	Conditions []metav1.Condition `json:"conditions,omitempty"`
	// Class is the boxe Sandbox's SandboxClass.
	Class string `json:"class,omitempty"`
	// WarmPool is the empty SandboxWarmPool the claim names
	// (boxe-<Sandbox UID>), rendered by boxe-controller.
	WarmPool string `json:"warmPool,omitempty"`

	// Bound: a live pod in binding state Claimed for this claim
	// (docs/dev/contracts/sandbox-binding.md), so the Sandbox has an identity.
	Bound    bool   `json:"bound"`
	State    string `json:"state"`
	Sandbox  string `json:"sandbox,omitempty"`
	Pod      string `json:"pod,omitempty"`
	PodUID   string `json:"podUID,omitempty"`
	Node     string `json:"node,omitempty"`
	PodPhase string `json:"podPhase,omitempty"`
	PodReady bool   `json:"podReady,omitempty"`

	// SPIFFEID is the expected SPIFFE ID under the install's published trust
	// domain (<trust-domain> when the settings cannot be read).
	SPIFFEID string `json:"spiffeID"`

	// Labels are the labels policies select on: the bound pod's binding's,
	// or before that the template's boxe.dev/ labels plus boxe.dev/sandbox
	// for the claim's name.
	Labels map[string]string `json:"labels"`

	EgressPolicies []PolicyStatus `json:"egressPolicies"`

	Warnings []string `json:"warnings"`
}

// PolicyStatus is one selecting policy and its Accepted condition.
type PolicyStatus struct {
	Name string `json:"name"`
	Mode string `json:"mode,omitempty"`
	// Accepted is True, False or Unknown.
	Accepted string `json:"accepted"`
	Reason   string `json:"reason,omitempty"`
	Message  string `json:"message,omitempty"`
	// Source is "status" (the policy's own status, written by boxe) or
	// "computed" (boxectl ran the engine's own validation).
	Source string `json:"source"`
}

// observed is everything Summarize reads, fetched by gather.
type observed struct {
	claim claimInfo
	// template is the claim's template, when it could be read.
	template *templateInfo
	// pods are the pods labelled with the claim's UID, with their Sandboxes
	// (nil when not found).
	pods      []*corev1.Pod
	sandboxes map[string]*metav1.ObjectMeta

	egress    []*v1alpha1.EgressPolicy
	egressBad map[policy.PolicyRef][]string
	egressErr error
}

type claimInfo struct {
	Name, Namespace string
	UID             string
	WarmPool        string
	SandboxName     string
	// Ready is the claim's Ready condition, if any, for the not-bound
	// warning.
	Ready *metav1.Condition
}

type templateInfo struct {
	Name   string
	Labels map[string]string
}

const unknownTrustDomain = "<trust-domain>"

// Warning texts. Tests match on these prefixes.
const (
	warnNotBound          = "the claim is not bound to a Sandbox yet"
	warnNoEgress          = "no EgressPolicy selects this Sandbox: it has no egress at all, not even DNS"
	warnEgressNotAccepted = "EgressPolicy %s is not Accepted (%s): it allows nothing"
	warnEgressPending     = "EgressPolicy %s has no Accepted condition for its current generation yet"
	warnEgressUnreadable  = "cannot read EgressPolicies in %s: %v"
	warnAmbiguous         = "%d live pods claim this Sandbox's identity: boxe refuses it until one remains"
	warnPodNotActive      = "pod %s is not running (phase %s)"
	warnPodNotReady       = "pod %s is not Ready yet"
)

// Summarize builds the summary under trustDomain (placeholder when empty).
func Summarize(o observed, trustDomain string) Summary {
	s := Summary{
		Kind: KindBoxeSandbox, Name: o.claim.Name, Namespace: o.claim.Namespace, WarmPool: o.claim.WarmPool,
		Sandbox: o.claim.SandboxName, Labels: map[string]string{},
		EgressPolicies: []PolicyStatus{}, Warnings: []string{},
	}
	warn := func(f string, a ...any) { s.Warnings = append(s.Warnings, fmt.Sprintf(f, a...)) }
	if trustDomain == "" {
		trustDomain = unknownTrustDomain
	}

	// Binding: the one live pod in state Claimed for this claim.
	var bound []sandboxbinding.Binding
	var boundPods []*corev1.Pod
	var other *sandboxbinding.Binding
	for _, p := range o.pods {
		b := sandboxbinding.Compute(p, o.sandboxes[sandboxbinding.SandboxName(p)], trustDomain)
		if b.State == sandboxbinding.Claimed && b.ClaimName == o.claim.Name && string(b.ClaimUID) == o.claim.UID {
			if b.Active {
				bound = append(bound, b)
				boundPods = append(boundPods, p)
				continue
			}
		}
		if other == nil {
			other = &b
		}
	}
	expected := "spiffe://" + trustDomain + "/ns/" + o.claim.Namespace + "/sandbox/" + o.claim.Name
	s.SPIFFEID = expected
	var pod *corev1.Pod
	switch {
	case len(bound) == 1:
		b := bound[0]
		pod = boundPods[0]
		s.Bound, s.State = true, string(b.State)
		s.Sandbox, s.Pod, s.PodUID, s.Node, s.PodPhase = b.SandboxName, b.PodName, string(b.PodUID), b.NodeName, string(pod.Status.Phase)
		s.PodReady = podReady(pod)
		s.Labels = b.SelectionLabels
		if pod.Status.Phase != corev1.PodRunning {
			warn(warnPodNotActive, pod.Name, pod.Status.Phase)
		} else if !s.PodReady {
			warn(warnPodNotReady, pod.Name)
		}
	case len(bound) > 1:
		s.State = string(sandboxbinding.Ambiguous)
		warn(warnAmbiguous, len(bound))
	default:
		s.State = "NotBound"
		if other != nil {
			s.State = string(other.State)
			s.Pod, s.PodPhase = other.PodName, ""
		}
		msg := warnNotBound
		if c := o.claim.Ready; c != nil && c.Status != metav1.ConditionTrue && c.Message != "" {
			msg += " (" + c.Reason + ": " + c.Message + ")"
		}
		warn("%s", msg)
	}
	if !s.Bound && o.template != nil {
		s.Labels = sandboxbinding.SelectionLabels(o.template.Labels, o.claim.Name)
	}

	// Egress Policies.
	if o.egressErr != nil {
		warn(warnEgressUnreadable, o.claim.Namespace, o.egressErr)
	} else {
		sel, errs := policy.Select(o.egress, o.claim.Namespace, s.Labels)
		for _, err := range errs {
			warn("%v", err)
		}
		sort.Slice(sel, func(i, j int) bool { return sel[i].Name < sel[j].Name })
		for _, p := range sel {
			ps := egressStatus(p, o.egressBad[policy.PolicyRef{Namespace: p.Namespace, Name: p.Name}])
			s.EgressPolicies = append(s.EgressPolicies, ps)
			switch ps.Accepted {
			case string(metav1.ConditionTrue):
			case string(metav1.ConditionFalse):
				warn(warnEgressNotAccepted, p.Name, reasonText(ps))
			default:
				warn(warnEgressPending, p.Name)
			}
		}
		if len(sel) == 0 {
			warn("%s", warnNoEgress)
		}
	}

	return s
}

func podReady(p *corev1.Pod) bool {
	if p == nil {
		return false
	}
	for _, c := range p.Status.Conditions {
		if c.Type == corev1.PodReady {
			return c.Status == corev1.ConditionTrue
		}
	}
	return false
}

func reasonText(ps PolicyStatus) string {
	if ps.Message == "" {
		return ps.Reason
	}
	return ps.Reason + ": " + ps.Message
}

// egressStatus reads the Accepted condition boxe-controller writes. A
// condition for an older generation is Unknown: the controller has not
// reported on the policy as it now is.
//
// problems are the fields of p this build does not know (policy.Decode):
// the Egress Gateway rejects such a policy as Invalid. Unless the
// condition already says it is not accepted, it is shown Invalid, Source
// "computed": never presented as open, or pending, when the gateway
// refuses it.
func egressStatus(p *v1alpha1.EgressPolicy, problems []string) PolicyStatus {
	ps := PolicyStatus{Name: p.Name, Mode: string(p.Spec.EnforcementMode), Source: "status"}
	if ps.Mode == "" {
		ps.Mode = string(v1alpha1.EnforcementModeEnforce)
	}
	c := meta.FindStatusCondition(p.Status.Conditions, v1alpha1.ConditionAccepted)
	switch {
	case c == nil:
		ps.Accepted, ps.Reason = string(metav1.ConditionUnknown), "NoStatus"
	case c.ObservedGeneration < p.Generation || p.Status.ObservedGeneration < p.Generation:
		ps.Accepted, ps.Reason, ps.Message = string(metav1.ConditionUnknown), "Pending",
			fmt.Sprintf("status is for generation %d, the policy is at %d", max(c.ObservedGeneration, p.Status.ObservedGeneration), p.Generation)
	default:
		ps.Accepted, ps.Reason, ps.Message = string(c.Status), c.Reason, c.Message
	}
	if len(problems) > 0 && ps.Accepted != string(metav1.ConditionFalse) {
		ps.Accepted, ps.Reason, ps.Message, ps.Source = string(metav1.ConditionFalse), v1alpha1.ReasonInvalid, strings.Join(problems, "; "), "computed"
	}
	return ps
}
