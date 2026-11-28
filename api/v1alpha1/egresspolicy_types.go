package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// EgressPolicy is a Team-owned set of allow rules for the outbound traffic of
// the Sandboxes it selects in its own namespace. Anything no rule allows is
// denied; a Sandbox no policy selects has no egress at all, including DNS.
// When several policies select one Sandbox, its effective policy is the
// union of their rules (internal/policy implements the semantics).
//
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Namespaced,categories=boxe
// +kubebuilder:printcolumn:name="Mode",type=string,JSONPath=`.spec.enforcementMode`
// +kubebuilder:printcolumn:name="Accepted",type=string,JSONPath=`.status.conditions[?(@.type=="Accepted")].status`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
type EgressPolicy struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	// +required
	Spec EgressPolicySpec `json:"spec"`
	// +optional
	Status EgressPolicyStatus `json:"status,omitempty"`
}

// EgressPolicySpec is what an EgressPolicy allows and for whom.
type EgressPolicySpec struct {
	// SandboxSelector selects Sandboxes in the policy's namespace by label.
	// Policies should select on labels the SandboxTemplate sets
	// (boxe.dev/*), which a SandboxClaim cannot choose. An empty selector
	// selects every Sandbox in the namespace.
	// +required
	SandboxSelector metav1.LabelSelector `json:"sandboxSelector"`

	// EnforcementMode is Enforce (deny what no rule allows) or Audit (allow,
	// and record what would be denied). Audit behaviour arrives in phase 2;
	// until then every policy is enforced.
	// +optional
	// +kubebuilder:default=Enforce
	EnforcementMode EnforcementMode `json:"enforcementMode,omitempty"`

	// Rules are the allow rules. Each names exactly one kind.
	// +required
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=128
	// +listType=atomic
	Rules []EgressRule `json:"rules"`
}

// EnforcementMode says what happens to traffic a policy does not allow.
// +kubebuilder:validation:Enum=Enforce;Audit
type EnforcementMode string

const (
	// EnforcementModeEnforce denies what no rule allows.
	EnforcementModeEnforce EnforcementMode = "Enforce"
	// EnforcementModeAudit allows, and records what would have been denied.
	EnforcementModeAudit EnforcementMode = "Audit"
)

// EgressRule allows one kind of traffic to a set of hosts. Exactly one field
// is set.
// +kubebuilder:validation:ExactlyOneOf=http;https;tlsPassthrough
type EgressRule struct {
	// HTTP allows cleartext HTTP to the hosts; each request is decided.
	// +optional
	HTTP *HTTPRule `json:"http,omitempty"`
	// HTTPS allows TLS to the hosts. The gateway terminates TLS with a leaf
	// it mints for the server name and decides each request (Inspect).
	// +optional
	HTTPS *HTTPSRule `json:"https,omitempty"`
	// TLSPassthrough allows opaque TLS to the hosts by server name, without
	// inspection or credentials (Passthrough).
	// +optional
	TLSPassthrough *TLSPassthroughRule `json:"tlsPassthrough,omitempty"`
}

// HTTPRule allows cleartext HTTP. Phase 2 adds routes and a credential
// effect here.
type HTTPRule struct {
	// Hosts the rule allows, as named by the request's Host header.
	// +required
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=64
	// +listType=set
	Hosts []HostPattern `json:"hosts"`
	// Ports the Guest may dial. Defaults to 80.
	// +optional
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=16
	// +listType=set
	Ports []Port `json:"ports,omitempty"`
}

// HTTPSRule allows TLS that the gateway terminates and inspects. Phase 2 adds
// routes and a credential effect here.
type HTTPSRule struct {
	// Hosts the rule allows, as named by the TLS server name and by each
	// inner request's :authority or Host.
	// +required
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=64
	// +listType=set
	Hosts []HostPattern `json:"hosts"`
	// Ports the Guest may dial. Defaults to 443.
	// +optional
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=16
	// +listType=set
	Ports []Port `json:"ports,omitempty"`
}

// TLSPassthroughRule allows opaque TLS by server name. It has no default
// port: a passthrough rule must say where it applies.
type TLSPassthroughRule struct {
	// Hosts the rule allows, as named by the TLS server name.
	// +required
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=64
	// +listType=set
	Hosts []HostPattern `json:"hosts"`
	// Ports the Guest may dial.
	// +required
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=16
	// +listType=set
	Ports []Port `json:"ports"`
}

// HostPattern is an exact DNS name, "*.name" (any one leftmost label, so
// "*.example.com" matches "api.example.com" but neither "example.com" nor
// "a.b.example.com"), or "*" (every name and every IP address). Names are
// lowercase DNS-1123 subdomains with no trailing dot whose last label is not
// all digits; IP literals, ports and URLs are rejected.
// +kubebuilder:validation:MinLength=1
// +kubebuilder:validation:MaxLength=253
// +kubebuilder:validation:Pattern=`^(\*|(\*\.)?[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?(\.[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?)*)$`
// +kubebuilder:validation:XValidation:rule="self == '*' || !self.matches('(^|[.])[0-9]+$')",message="the last label of a host must not be all digits; IP literals are not hosts"
type HostPattern string

// Port is a TCP port number.
// +kubebuilder:validation:Minimum=1
// +kubebuilder:validation:Maximum=65535
type Port int32

// EgressPolicyStatus is written by the policy controller (P2.5).
type EgressPolicyStatus struct {
	// ObservedGeneration is the generation the conditions describe.
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
	// Conditions holds the Accepted condition.
	// +optional
	// +listType=map
	// +listMapKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// ConditionAccepted is True when the policy is in force for every Sandbox it
// selects, and False when it was rejected for at least one of them. A
// rejected policy allows nothing and keeps denying its hosts.
const ConditionAccepted = "Accepted"

// Reasons for the Accepted condition.
const (
	// ReasonAccepted: the policy is valid and conflicts with no other.
	ReasonAccepted = "Accepted"
	// ReasonConflict: a rule names the same host and port as a rule of
	// another policy selecting the same Sandbox, with a different verdict
	// (https versus tlsPassthrough) or, from phase 2, a different credential.
	ReasonConflict = "Conflict"
	// ReasonInvalid: the policy holds something the engine cannot compile,
	// such as a host pattern the schema should have refused.
	ReasonInvalid = "Invalid"
)

// EgressPolicyList is a list of EgressPolicy.
//
// +kubebuilder:object:root=true
type EgressPolicyList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []EgressPolicy `json:"items"`
}
