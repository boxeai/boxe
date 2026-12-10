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
// what boxe-controller computes from the Sandbox and its Pod to write its
// status. It reports what the cluster's objects say; it decides nothing.
type Summary struct {
	// Kind is always Sandbox: a boxe Sandbox.
	Kind       string             `json:"kind"`
	Name       string             `json:"name"`
	Namespace  string             `json:"namespace"`
	Phase      string             `json:"phase,omitempty"`
	Conditions []metav1.Condition `json:"conditions,omitempty"`
	Class      string             `json:"class,omitempty"`

	// Bound: pod is in binding state Bound for this Sandbox (so it has an identity).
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

	// Labels are the labels policies select on (boxe.ai/* plus boxe.ai/sandbox).
	Labels map[string]string `json:"labels"`

	EgressPolicies []PolicyStatus `json:"egressPolicies"`

	ExpiresAt *metav1.Time `json:"expiresAt,omitempty"`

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

const unknownTrustDomain = "<trust-domain>"

// Warning texts. Tests match on these prefixes.
const (
	warnNotBound          = "the Sandbox has no bound Pod yet"
	warnNoEgress          = "no EgressPolicy selects this Sandbox: it has no egress at all, not even DNS"
	warnEgressNotAccepted = "EgressPolicy %s is not Accepted (%s): it allows nothing"
	warnEgressPending     = "EgressPolicy %s has no Accepted condition for its current generation yet"
	warnEgressUnreadable  = "cannot read EgressPolicies in %s: %v"
	warnPodNotActive      = "pod %s is not running (phase %s)"
	warnPodNotReady       = "pod %s is not Ready yet"
)

// Summarize builds the summary for sb and its live pod under trustDomain.
func Summarize(sb *v1alpha1.Sandbox, pod *corev1.Pod, egress []*v1alpha1.EgressPolicy, egressBad map[policy.PolicyRef][]string, egressErr error, trustDomain string) Summary {
	if trustDomain == "" {
		trustDomain = unknownTrustDomain
	}
	s := Summary{
		Kind: KindBoxeSandbox, Name: sb.Name, Namespace: sb.Namespace, Class: sb.Spec.ClassName,
		Sandbox: sb.Name, Labels: map[string]string{},
		SPIFFEID:       "spiffe://" + trustDomain + "/ns/" + sb.Namespace + "/sandbox/" + sb.Name,
		EgressPolicies: []PolicyStatus{}, Warnings: []string{},
	}
	warn := func(f string, a ...any) { s.Warnings = append(s.Warnings, fmt.Sprintf(f, a...)) }

	if pod != nil {
		b := sandboxbinding.Compute(pod, &sb.ObjectMeta, trustDomain)
		s.State = string(b.State)
		s.Pod, s.PodUID, s.Node, s.PodPhase = b.PodName, string(b.PodUID), b.NodeName, string(pod.Status.Phase)
		s.Labels = b.SelectionLabels
		if b.State == sandboxbinding.Bound && b.Active {
			s.Bound = true
			s.Sandbox = b.SandboxName
			s.PodReady = podReady(pod)
			if pod.Status.Phase != corev1.PodRunning {
				warn(warnPodNotActive, pod.Name, pod.Status.Phase)
			} else if !s.PodReady {
				warn(warnPodNotReady, pod.Name)
			}
		} else {
			warn("%s", warnNotBound)
		}
	} else {
		s.State = "NotBound"
		warn("%s", warnNotBound)
	}

	if egressErr != nil {
		warn(warnEgressUnreadable, sb.Namespace, egressErr)
	} else {
		sel, errs := policy.Select(egress, sb.Namespace, s.Labels)
		for _, err := range errs {
			warn("%v", err)
		}
		sort.Slice(sel, func(i, j int) bool { return sel[i].Name < sel[j].Name })
		for _, p := range sel {
			ps := egressStatus(p, egressBad[policy.PolicyRef{Namespace: p.Namespace, Name: p.Name}])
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
