package sandboxcli

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/samueltorres/boxe/api/v1alpha1"
	"github.com/samueltorres/boxe/internal/certrecord"
	"github.com/samueltorres/boxe/internal/ingresspolicy"
	"github.com/samueltorres/boxe/internal/policy"
	"github.com/samueltorres/boxe/internal/sandboxbinding"
)

// Summary is what get, list and create print for one claim. It reports what
// the cluster's objects say; it decides nothing.
type Summary struct {
	// Kind is what the summary is of: Sandbox, a boxe Sandbox, read from
	// the status boxe-controller writes; or SandboxClaim, a claim written
	// directly, which boxectl reads and summarizes itself.
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	Namespace string `json:"namespace"`
	// Phase and Conditions are a boxe Sandbox's.
	Phase      string             `json:"phase,omitempty"`
	Conditions []metav1.Condition `json:"conditions,omitempty"`
	// Class is the boxe Sandbox's SandboxClass (P8.4).
	Class string `json:"class,omitempty"`
	// Template and WarmPool are what the claim was made from: for a boxe
	// Sandbox, the pool boxe-controller rendered (boxe-<Sandbox UID>).
	Template string `json:"template,omitempty"`
	WarmPool string `json:"warmPool,omitempty"`
	// Creator is the claim's creator stamp (boxe.dev/creator).
	Creator string `json:"creator,omitempty"`

	// Bound: a live pod in binding state Claimed for this claim
	// (docs/dev/contracts/sandbox-binding.md), so the Sandbox has an identity.
	Bound    bool   `json:"bound"`
	State    string `json:"state"`
	Sandbox  string `json:"sandbox,omitempty"`
	Pod      string `json:"pod,omitempty"`
	PodUID   string `json:"podUID,omitempty"`
	Node     string `json:"node,omitempty"`
	PodPhase string `json:"podPhase,omitempty"`

	// SPIFFEID is the one in boxe-node's certificate record when there is
	// one, else the expected one under the install's published trust domain
	// (<trust-domain> when the settings cannot be read).
	SPIFFEID    string      `json:"spiffeID"`
	Certificate Certificate `json:"certificate"`

	// Labels are the boxe.dev/ labels policies select on: the pod's once
	// bound, the template's before.
	Labels map[string]string `json:"labels"`

	EgressPolicies  []PolicyStatus `json:"egressPolicies"`
	IngressPolicies []PolicyStatus `json:"ingressPolicies"`
	Hostnames       []Hostname     `json:"hostnames"`

	Warnings []string `json:"warnings"`
}

// Certificate is what boxe-node recorded about the Sandbox Certificate
// (internal/certrecord).
type Certificate struct {
	// Issued: a record for the current pod whose certificate has not
	// expired.
	Issued   bool       `json:"issued"`
	Known    bool       `json:"known"`
	Serial   string     `json:"serial,omitempty"`
	NotAfter *time.Time `json:"notAfter,omitempty"`
	At       *time.Time `json:"recordedAt,omitempty"`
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
	// "computed" (no status is written for the kind yet; boxectl ran the
	// engine's own validation).
	Source string `json:"source"`
	// Ports are, for an IngressPolicy, the ports its rules open.
	Ports []int32 `json:"ports,omitempty"`
}

// Hostname is one declared port's ingress hostname.
type Hostname struct {
	Port     int32    `json:"port"`
	Host     string   `json:"host"`
	OpenedBy []string `json:"openedBy"`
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

	events    []corev1.Event
	eventsErr error

	egress     []*v1alpha1.EgressPolicy
	egressBad  map[policy.PolicyRef][]string
	egressErr  error
	ingress    []*v1alpha1.IngressPolicy
	ingressBad map[ingresspolicy.PolicyRef]error
	ingressErr error
}

type claimInfo struct {
	Name, Namespace string
	UID             string
	WarmPool        string
	Template        string
	Creator         string
	SandboxName     string
	// Ready is the claim's Ready condition, if any, for the not-bound
	// warning.
	Ready *metav1.Condition
}

type templateInfo struct {
	Name   string
	Labels map[string]string
	Ports  []int32
}

// Warning texts. Tests match on these prefixes.
const (
	warnNotBound          = "the claim is not bound to a Sandbox yet"
	warnNoEgress          = "no EgressPolicy selects this Sandbox: it has no egress at all, not even DNS"
	warnEgressNotAccepted = "EgressPolicy %s is not Accepted (%s): it allows nothing"
	warnEgressPending     = "EgressPolicy %s has no Accepted condition for its current generation yet"
	warnIngressNotAccept  = "IngressPolicy %s is not Accepted (%s): it allows nothing"
	warnNoIngress         = "no IngressPolicy selects this Sandbox: nobody can reach its ports"
	warnPortClosed        = "port %d: no Ingress Rule opens it"
	warnCertNotIssued     = "boxe-node has not recorded a Sandbox Certificate for pod %s: no egress until it does"
	warnCertExpired       = "the last Sandbox Certificate recorded for pod %s expired at %s: boxe-node may have been refused a renewal; no egress"
	warnCertUnknown       = "cannot read the certificate record (Events in %s): %v"
	warnEgressUnreadable  = "cannot read EgressPolicies in %s: %v"
	warnIngressUnreadable = "cannot read IngressPolicies in %s: %v"
	warnAmbiguous         = "%d live pods claim this Sandbox's identity: boxe refuses it until one remains"
	warnSPIFFEMismatch    = "the certificate record names %s, not this claim's identity"
	warnPodNotActive      = "pod %s is not running (phase %s)"
)

// Summarize builds the summary. st names the trust domain and the
// hostnames' domain; now decides whether the recorded certificate has
// expired.
func Summarize(o observed, st site, now time.Time) Summary {
	s := Summary{
		Kind: KindClaim, Name: o.claim.Name, Namespace: o.claim.Namespace, WarmPool: o.claim.WarmPool, Template: o.claim.Template,
		Creator: o.claim.Creator, Sandbox: o.claim.SandboxName, Labels: map[string]string{},
		EgressPolicies: []PolicyStatus{}, IngressPolicies: []PolicyStatus{}, Hostnames: []Hostname{}, Warnings: []string{},
	}
	if o.template != nil {
		s.Template = o.template.Name
	}
	warn := func(f string, a ...any) { s.Warnings = append(s.Warnings, fmt.Sprintf(f, a...)) }
	s.Warnings = append(s.Warnings, st.Warnings...)
	trustDomain := st.trustDomain()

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
		s.Labels = b.SelectionLabels
		if pod.Status.Phase != corev1.PodRunning {
			warn(warnPodNotActive, pod.Name, pod.Status.Phase)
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
		s.Labels = selectionOnly(o.template.Labels)
	}

	// Certificate record.
	switch {
	case !s.Bound:
	case o.eventsErr != nil:
		warn(warnCertUnknown, o.claim.Namespace, shortErr(o.eventsErr))
	default:
		s.Certificate.Known = true
		rec, ok := certrecord.Latest(o.events, pod)
		switch {
		case !ok:
			warn(warnCertNotIssued, pod.Name)
		default:
			na, at := rec.NotAfter, rec.At
			s.Certificate.Serial, s.Certificate.NotAfter, s.Certificate.At = rec.Serial, &na, &at
			wantSuffix := "/ns/" + o.claim.Namespace + "/sandbox/" + o.claim.Name
			switch {
			case st.TrustDomain != "" && rec.SPIFFEID != expected,
				!strings.HasPrefix(rec.SPIFFEID, "spiffe://") || !strings.HasSuffix(rec.SPIFFEID, wantSuffix) ||
					strings.Contains(strings.TrimSuffix(strings.TrimPrefix(rec.SPIFFEID, "spiffe://"), wantSuffix), "/"):
				warn(warnSPIFFEMismatch, rec.SPIFFEID)
			case !now.Before(rec.NotAfter):
				s.SPIFFEID = rec.SPIFFEID
				warn(warnCertExpired, pod.Name, rec.NotAfter.UTC().Format(time.RFC3339))
			default:
				s.SPIFFEID = rec.SPIFFEID
				s.Certificate.Issued = true
			}
		}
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

	// Ingress Policies and hostnames.
	ports := declaredPorts(pod, o.template)
	opened := map[int32][]string{}
	if o.ingressErr != nil {
		warn(warnIngressUnreadable, o.claim.Namespace, o.ingressErr)
	} else {
		sel, invalid := ingresspolicy.Select(o.ingress, o.claim.Namespace, s.Labels)
		idx := make([]int, len(sel))
		for i := range idx {
			idx[i] = i
		}
		sort.Slice(idx, func(a, b int) bool { return sel[idx[a]].Name < sel[idx[b]].Name })
		for _, i := range idx {
			p := sel[i]
			ps := ingressStatus(p, errors.Join(o.ingressBad[ingresspolicy.PolicyRef{Namespace: p.Namespace, Name: p.Name}], invalid[i]))
			s.IngressPolicies = append(s.IngressPolicies, ps)
			if ps.Accepted == string(metav1.ConditionTrue) {
				for _, port := range ps.Ports {
					opened[port] = append(opened[port], p.Name)
				}
			} else {
				warn(warnIngressNotAccept, p.Name, reasonText(ps))
			}
		}
		if len(sel) == 0 && len(ports) > 0 {
			warn("%s", warnNoIngress)
		}
	}
	for _, port := range ports {
		h := Hostname{Port: port, Host: hostname(port, o.claim.Name, o.claim.Namespace, st.ingressDomain()), OpenedBy: opened[port]}
		if h.OpenedBy == nil {
			h.OpenedBy = []string{}
			if o.ingressErr == nil && len(s.IngressPolicies) > 0 {
				warn(warnPortClosed, port)
			}
		}
		s.Hostnames = append(s.Hostnames, h)
	}
	return s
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
// the Egress Gateway rejects such a policy as Invalid (Q218). Unless the
// condition already says it is not accepted, it is shown Invalid, Source
// "computed", as ingressStatus shows a policy boxectl's own validation
// refuses (DECISION(P5.6)): never presented as open, or pending, when the
// gateway refuses it.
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

// ingressStatus reads the Accepted condition boxe-controller writes (P5.6)
// for the policy's current generation, Source "status". Only while there is
// none for that generation (no status yet, or not yet for this generation)
// does boxectl report the result of ingresspolicy.Validate, the check the
// Ingress Gateway applies before using a policy, marked Source "computed".
//
// DECISION(P5.6): a written True is not shown when boxectl's own
// validation refuses the policy: the refusal is shown, computed. That
// allows less: a policy is never presented as open when this build would
// refuse it.
func ingressStatus(p *v1alpha1.IngressPolicy, invalid error) PolicyStatus {
	ps := PolicyStatus{Name: p.Name, Source: "status"}
	seen := map[int32]bool{}
	for _, r := range p.Spec.Rules {
		for _, port := range r.Ports {
			if !seen[int32(port)] {
				seen[int32(port)] = true
				ps.Ports = append(ps.Ports, int32(port))
			}
		}
	}
	slices.Sort(ps.Ports)
	c := meta.FindStatusCondition(p.Status.Conditions, v1alpha1.ConditionAccepted)
	switch {
	case c != nil && c.ObservedGeneration >= p.Generation && !(invalid != nil && c.Status == metav1.ConditionTrue):
		ps.Accepted, ps.Reason, ps.Message = string(c.Status), c.Reason, c.Message
	case invalid != nil:
		ps.Accepted, ps.Reason, ps.Message, ps.Source = string(metav1.ConditionFalse), v1alpha1.ReasonInvalid, invalid.Error(), "computed"
	default:
		ps.Accepted, ps.Reason, ps.Source = string(metav1.ConditionTrue), v1alpha1.ReasonAccepted, "computed"
	}
	return ps
}

func selectionOnly(l map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range l {
		if strings.HasPrefix(k, sandboxbinding.SelectionLabelPrefix) {
			out[k] = v
		}
	}
	return out
}

// declaredPorts are the TCP ports the pod's containers declare (the only
// ones ingress delivers to, internal/sandboxport), or the template's before
// there is a pod.
func declaredPorts(pod *corev1.Pod, t *templateInfo) []int32 {
	if pod != nil {
		return tcpPorts(pod.Spec.Containers)
	}
	if t != nil {
		return t.Ports
	}
	return nil
}

func tcpPorts(cs []corev1.Container) []int32 {
	set := map[int32]bool{}
	for _, c := range cs {
		for _, p := range c.Ports {
			if p.ContainerPort > 0 && (p.Protocol == "" || p.Protocol == corev1.ProtocolTCP) {
				set[p.ContainerPort] = true
			}
		}
	}
	return slices.Sorted(maps.Keys(set))
}

// hostname is ingress.Host{Port, Name, Namespace}.String(domain) for a
// claimed Sandbox (architecture section 8). It is written out rather than
// imported so boxectl does not link the gateway; TestHostnameMatchesIngress
// keeps the two equal.
func hostname(port int32, claim, namespace, domain string) string {
	return fmt.Sprintf("%d-%s.%s.%s", port, claim, namespace, domain)
}
