package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

// IngressPolicy holds Ingress Rules: which Callers may reach which ports of
// the Sandboxes it selects in its own namespace. Ingress is default deny: a
// Sandbox no policy selects is reachable by nobody, and a selected one only
// on the ports and by the Callers some rule names. When several policies
// select one Sandbox, its Ingress Rules are the union of their rules
// (internal/ingresspolicy implements the semantics,
// docs/dev/contracts/ingress-decision.md describes them).
//
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Namespaced,categories=boxe
// +kubebuilder:printcolumn:name="Accepted",type=string,JSONPath=`.status.conditions[?(@.type=="Accepted")].status`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
type IngressPolicy struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	// +required
	Spec IngressPolicySpec `json:"spec"`
	// +optional
	Status IngressPolicyStatus `json:"status,omitempty"`
}

// IngressPolicySpec is which Callers may reach which ports, and of which
// Sandboxes.
type IngressPolicySpec struct {
	// SandboxSelector selects the target Sandboxes in the policy's namespace
	// by label. Only keys with the prefix boxe.dev/ are allowed: those are
	// the labels a SandboxTemplate sets and a SandboxClaim cannot choose
	// (docs/dev/contracts/sandbox-binding.md). An empty selector selects every
	// Sandbox in the namespace.
	// +required
	SandboxSelector SandboxLabelSelector `json:"sandboxSelector"`

	// Rules are the Ingress Rules. A Caller may reach a port when any rule
	// names the port and has a from entry that matches the Caller.
	// +required
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=32
	// +listType=atomic
	Rules []IngressRule `json:"rules"`
}

// IngressRule allows the Callers its from entries match to reach its ports.
type IngressRule struct {
	// Ports are the Sandbox ports the rule opens.
	// +required
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=16
	// +listType=set
	Ports []Port `json:"ports"`
	// From lists who may call. A Caller matches the rule when it matches any
	// entry.
	// +required
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=16
	// +listType=atomic
	From []CallerSelector `json:"from"`
}

// CallerSelector matches Callers of one kind. Exactly one field is set.
// +kubebuilder:validation:ExactlyOneOf=creator;groups;emails;spiffeIDs;sandboxes
type CallerSelector struct {
	// Creator matches the Person who created the target Sandbox, as stamped
	// on it at admission. It never matches a Service or a Sandbox, and
	// matches nobody when the target carries no creator.
	// +optional
	Creator *CreatorSelector `json:"creator,omitempty"`
	// Groups matches a Person in any of these groups of the organisation's
	// OIDC login. Compared exactly.
	// +optional
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=32
	// +listType=set
	Groups []Group `json:"groups,omitempty"`
	// Emails matches a Person whose verified email is one of these. Compared
	// exactly; an unverified email matches nothing.
	// +optional
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=32
	// +listType=set
	Emails []Email `json:"emails,omitempty"`
	// SPIFFEIDs matches a Service whose verified component certificate names
	// one of these. Only component IDs (spiffe://<trust-domain>/ns/<ns>/sa/<sa>)
	// are allowed; Sandboxes are matched by sandboxes, never by SPIFFE ID.
	// +optional
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=32
	// +listType=set
	SPIFFEIDs []ComponentSPIFFEID `json:"spiffeIDs,omitempty"`
	// Sandboxes matches a calling Sandbox in the policy's own namespace whose
	// boxe.dev/ labels the selector matches. Sandboxes in other namespaces
	// never match. An empty selector matches every Sandbox in the namespace.
	// +optional
	Sandboxes *SandboxLabelSelector `json:"sandboxes,omitempty"`
}

// SandboxLabelSelector is a Kubernetes label selector (same fields, same
// meaning as metav1.LabelSelector) restricted to keys with the prefix
// boxe.dev/: the labels a SandboxTemplate sets and a SandboxClaim cannot
// choose (docs/dev/contracts/sandbox-binding.md). It is bounded so the API
// server can validate it. The requirements are ANDed; an empty selector
// matches every Sandbox.
type SandboxLabelSelector struct {
	// MatchLabels requires each key to have exactly this value.
	// +optional
	// +kubebuilder:validation:MaxProperties=16
	// +kubebuilder:validation:XValidation:rule="self.all(k, k.matches('^boxe[.]dev/[A-Za-z0-9]([-A-Za-z0-9_.]{0,61}[A-Za-z0-9])?$'))",message="only labels with the prefix boxe.dev/ may be selected on"
	MatchLabels map[string]string `json:"matchLabels,omitempty"`
	// MatchExpressions are set-based requirements.
	// +optional
	// +kubebuilder:validation:MaxItems=16
	// +listType=atomic
	MatchExpressions []SandboxSelectorRequirement `json:"matchExpressions,omitempty"`
}

// SandboxSelectorRequirement is one set-based requirement, as in
// metav1.LabelSelectorRequirement.
// +kubebuilder:validation:XValidation:rule="(self.operator in ['In', 'NotIn']) == (has(self.values) && size(self.values) > 0)",message="values must be non-empty for In and NotIn, and empty for Exists and DoesNotExist"
type SandboxSelectorRequirement struct {
	// Key is the label key, with the prefix boxe.dev/.
	// +required
	// +kubebuilder:validation:MaxLength=72
	// +kubebuilder:validation:Pattern=`^boxe[.]dev/[A-Za-z0-9]([-A-Za-z0-9_.]{0,61}[A-Za-z0-9])?$`
	Key string `json:"key"`
	// Operator is In, NotIn, Exists or DoesNotExist.
	// +required
	// +kubebuilder:validation:Enum=In;NotIn;Exists;DoesNotExist
	Operator metav1.LabelSelectorOperator `json:"operator"`
	// Values for In and NotIn.
	// +optional
	// +kubebuilder:validation:MaxItems=16
	// +listType=atomic
	Values []string `json:"values,omitempty"`
}

// AsLabelSelector returns s as a metav1.LabelSelector, for
// metav1.LabelSelectorAsSelector. A nil s gives nil.
func (s *SandboxLabelSelector) AsLabelSelector() *metav1.LabelSelector {
	if s == nil {
		return nil
	}
	out := &metav1.LabelSelector{}
	if s.MatchLabels != nil {
		out.MatchLabels = make(map[string]string, len(s.MatchLabels))
		for k, v := range s.MatchLabels {
			out.MatchLabels[k] = v
		}
	}
	for _, r := range s.MatchExpressions {
		out.MatchExpressions = append(out.MatchExpressions, metav1.LabelSelectorRequirement{
			Key: r.Key, Operator: r.Operator, Values: append([]string(nil), r.Values...),
		})
	}
	return out
}

// CreatorSelector is the empty object written as `creator: {}`.
type CreatorSelector struct{}

// Group is an OIDC group name.
// +kubebuilder:validation:MinLength=1
// +kubebuilder:validation:MaxLength=256
type Group string

// Email is an email address as the OIDC login reports it.
// +kubebuilder:validation:MinLength=3
// +kubebuilder:validation:MaxLength=254
// +kubebuilder:validation:Pattern=`^[^@\s]+@[^@\s]+$`
type Email string

// ComponentSPIFFEID is the SPIFFE ID of a Kubernetes service account:
// spiffe://<trust-domain>/ns/<namespace>/sa/<service-account>.
// +kubebuilder:validation:MaxLength=512
// +kubebuilder:validation:Pattern=`^spiffe://[a-z0-9._-]+/ns/[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?/sa/[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$`
type ComponentSPIFFEID string

// IngressPolicyStatus is written by the policy controller.
type IngressPolicyStatus struct {
	// ObservedGeneration is the generation the conditions describe.
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
	// Conditions holds the Accepted condition (ConditionAccepted): True with
	// reason Accepted when the policy is in force, False with reason Invalid
	// when the engine refused it. A refused policy allows nothing.
	// +optional
	// +listType=map
	// +listMapKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// IngressPolicyList is a list of IngressPolicy.
//
// +kubebuilder:object:root=true
type IngressPolicyList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []IngressPolicy `json:"items"`
}

func init() {
	SchemeBuilder.Register(func(s *runtime.Scheme) error {
		s.AddKnownTypes(GroupVersion, &IngressPolicy{}, &IngressPolicyList{})
		return nil
	})
}
