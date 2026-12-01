package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

// Sandbox is a boxe Sandbox: one microVM with one identity, made from a
// SandboxClass an admin wrote. boxe-controller
// renders the class and the Sandbox's few choices into an agent-sandbox
// SandboxTemplate and an empty SandboxWarmPool, both named
// boxe-<Sandbox UID> and owned by it, then a SandboxClaim of the Sandbox's
// name naming that pool, created as boxe-controller with the creator stamp
// copied from this object. Deleting the Sandbox deletes all
// three. A Sandbox whose spec is exactly {className}, in a namespace with
// a rendered SandboxPool of that class, renders nothing of its own: its
// claim names the pool's SandboxWarmPool and takes a warm VM.
//
// Nothing in the spec sets labels, annotations, security or a policy: the
// class alone decides which policies can select the Sandbox (its labels and
// boxe.dev/class), beside boxe.dev/sandbox, the Sandbox's name. The spec may choose an image, command, args, env and
// size, each inside the class's bounds, and the TCP ports it declares; a
// Sandbox outside them gets no backend objects and condition Claimed False with the
// reason. The name is the identity name (the last segment of the SPIFFE ID
// and the first label of every ingress hostname), so it is a DNS label of
// at most 63 characters.
//
// The status reports what the claim, the agent-sandbox Sandbox, its pod,
// the selecting policies and boxe-node's certificate record say. It never
// decides: the gateways and boxe-node enforce from their own reads.
//
// Kind name: shortName box, category boxe; never shortName sandbox,
// which agent-sandbox registers. Scripts and docs use the full resource
// name sandboxes.boxe.samueltorres.github.io.
//
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Namespaced,shortName=box,categories=boxe
// +kubebuilder:validation:XValidation:rule="size(self.metadata.name) <= 63 && self.metadata.name.matches('^[a-z0-9]([-a-z0-9]*[a-z0-9])?$')",message="a Sandbox name is its identity name: a DNS label (lower-case letters, digits and '-') of at most 63 characters"
// +kubebuilder:printcolumn:name="Class",type=string,JSONPath=`.spec.className`
// +kubebuilder:printcolumn:name="Phase",type=string,JSONPath=`.status.phase`
// +kubebuilder:printcolumn:name="SPIFFE ID",type=string,JSONPath=`.status.spiffeID`,priority=1
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
type Sandbox struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	// +required
	Spec SandboxSpec `json:"spec"`
	// +optional
	Status SandboxStatus `json:"status,omitempty"`
}

// SandboxSpec is what the Sandbox is made from. It is immutable: a
// different class or image is a different Sandbox.
//
// v1alpha1 has no lifetime fields. Every field's absence must allow less:
// an absent image or size is the class's default,
// an absent command, args or env is the image's own and the class's, and
// absent ports are none.
//
// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="a Sandbox's spec cannot be changed; delete it and create another"
type SandboxSpec struct {
	// ClassName names the SandboxClass the Sandbox is made from. The
	// requester needs the verb use on that class in the Sandbox's
	// namespace.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
	ClassName string `json:"className"`
	// Image replaces the class's default image. It must equal the default
	// or match the class's image.allowed, else the Sandbox is refused
	// (ImageNotAllowed).
	// +optional
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=512
	// +kubebuilder:validation:Pattern=`^[^\s]+$`
	Image string `json:"image,omitempty"`
	// Command replaces the image's ENTRYPOINT. Literal: no $(VAR)
	// expansion.
	// +optional
	// +kubebuilder:validation:MaxItems=64
	// +listType=atomic
	Command []CommandArg `json:"command,omitempty"`
	// Args replaces the image's CMD. Literal: no $(VAR) expansion.
	// +optional
	// +kubebuilder:validation:MaxItems=64
	// +listType=atomic
	Args []CommandArg `json:"args,omitempty"`
	// Env adds variables to container main. A name the class or boxe
	// already sets is refused (EnvNotAllowed): env only adds.
	// +optional
	// +kubebuilder:validation:MaxItems=32
	// +listType=map
	// +listMapKey=name
	Env []EnvVar `json:"env,omitempty"`
	// Resources replaces the class's default size. Each value set must be
	// above zero and at most the class's max (its default when the class
	// sets no max), else the Sandbox is refused (ResourcesNotAllowed).
	// +optional
	Resources *ResourcesMax `json:"resources,omitempty"`
	// Ports are the TCP ports the Sandbox's pod declares. Ingress
	// delivers only to a declared port, and an IngressPolicy still
	// decides who may reach it; absent, no port can be reached.
	// +optional
	// +kubebuilder:validation:MaxItems=16
	// +listType=set
	Ports []Port `json:"ports,omitempty"`
}

// SandboxPhase summarises the Sandbox's state for people. Read the
// conditions for the reason.
// +kubebuilder:validation:Enum=Pending;Ready;Failed
type SandboxPhase string

const (
	// SandboxPending: the claim exists, and the Sandbox is not yet bound
	// to a pod with an identity, or boxe-node has not recorded its
	// certificate.
	SandboxPending SandboxPhase = "Pending"
	// SandboxReady: bound, with a recorded, unexpired Sandbox Certificate.
	SandboxReady SandboxPhase = "Ready"
	// SandboxFailed: boxe-controller made no claim, or the claim of this
	// name is not this Sandbox's (condition Claimed is False).
	SandboxFailed SandboxPhase = "Failed"
)

// Sandbox condition types and reasons.
const (
	// ConditionClaimed is True when the same-named SandboxClaim exists, is
	// controlled by this Sandbox, and carries its creator stamp.
	ConditionClaimed = "Claimed"
	// ConditionReady is True when the phase is Ready.
	ConditionReady = "Ready"

	ReasonClaimed             = "Claimed"
	ReasonNoCreator           = "NoCreator"
	ReasonSandboxUnreadable   = "SandboxUnreadable"
	ReasonClassNotFound       = "ClassNotFound"
	ReasonClassNotAccepted    = "ClassNotAccepted"
	ReasonImageNotAllowed     = "ImageNotAllowed"
	ReasonResourcesNotAllowed = "ResourcesNotAllowed"
	ReasonEnvNotAllowed       = "EnvNotAllowed"
	ReasonPortsNotAllowed     = "PortsNotAllowed"
	ReasonBackendNotOwned     = "BackendNotOwned"
	ReasonBackendRefused      = "BackendRefused"
	ReasonClaimNotOwned       = "ClaimNotOwned"
	ReasonCreatorMismatch     = "CreatorMismatch"
	ReasonClaimRefused        = "ClaimRefused"
	ReasonNotBound            = "NotBound"
	ReasonCertificatePending  = "CertificateNotIssued"
	ReasonPodNotRunning       = "PodNotRunning"
	ReasonReady               = "Ready"
)

// SandboxStatus is what boxe-controller last observed. It reports; it never
// decides.
type SandboxStatus struct {
	// ObservedGeneration is the generation this status is for.
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
	// +optional
	Phase SandboxPhase `json:"phase,omitempty"`
	// Class is the SandboxClass as boxe-controller last read it to render
	// the Sandbox's backend objects. A later change to the class
	// does not change a Sandbox already rendered.
	// +optional
	Class *SandboxClassRef `json:"class,omitempty"`
	// Creator is the creator stamp (boxe.dev/creator) the claim carries.
	// +optional
	Creator string `json:"creator,omitempty"`
	// WarmPool is the SandboxWarmPool the claim names: the Sandbox's own
	// boxe-<Sandbox UID>, rendered by boxe-controller with no replicas, or
	// the SandboxPool's it claims from.
	// +optional
	WarmPool string `json:"warmPool,omitempty"`
	// Pool is the SandboxPool the Sandbox claims from, when its spec is
	// exactly {className} and its namespace has a rendered pool of that
	// class; empty when it was rendered on its own.
	// +optional
	Pool string `json:"pool,omitempty"`
	// Launch is Warm when the Sandbox took a warm VM from its pool, and
	// Cold when one was started for it, as agent-sandbox records it.
	// +optional
	Launch string `json:"launch,omitempty"`
	// ClaimUID is the UID of the SandboxClaim this Sandbox controls.
	// +optional
	ClaimUID string `json:"claimUID,omitempty"`
	// Binding is the pod's binding state (docs/dev/contracts/sandbox-binding.md),
	// or NotBound.
	// +optional
	Binding string `json:"binding,omitempty"`
	// AgentSandbox is the agent-sandbox Sandbox the claim is bound to.
	// +optional
	AgentSandbox string `json:"agentSandbox,omitempty"`
	// +optional
	Pod string `json:"pod,omitempty"`
	// +optional
	PodUID string `json:"podUID,omitempty"`
	// +optional
	Node string `json:"node,omitempty"`
	// +optional
	PodPhase string `json:"podPhase,omitempty"`
	// SPIFFEID is the one boxe-node recorded for the pod's certificate,
	// else the one the Sandbox will get.
	// +optional
	SPIFFEID string `json:"spiffeID,omitempty"`
	// +optional
	Certificate *SandboxCertificate `json:"certificate,omitempty"`
	// Labels are the boxe.dev/ labels policies select on: the pod's once
	// bound, the rendered template's before.
	// +optional
	Labels map[string]string `json:"labels,omitempty"`
	// EgressPolicies are the EgressPolicies that select the Sandbox.
	// +optional
	// +listType=atomic
	EgressPolicies []SandboxPolicyStatus `json:"egressPolicies,omitempty"`
	// IngressPolicies are the IngressPolicies that select the Sandbox.
	// +optional
	// +listType=atomic
	IngressPolicies []SandboxPolicyStatus `json:"ingressPolicies,omitempty"`
	// Hostnames are the ingress hostnames of the declared TCP ports.
	// +optional
	// +listType=atomic
	Hostnames []SandboxHostname `json:"hostnames,omitempty"`
	// Warnings say what keeps the Sandbox from working as its creator
	// probably expects.
	// +optional
	// +listType=atomic
	Warnings []string `json:"warnings,omitempty"`
	// +optional
	// +listType=map
	// +listMapKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// SandboxClassRef is one read of a SandboxClass.
type SandboxClassRef struct {
	// +required
	Name string `json:"name"`
	// +optional
	UID string `json:"uid,omitempty"`
	// +optional
	Generation int64 `json:"generation,omitempty"`
}

// SandboxCertificate is what boxe-node recorded about the Sandbox
// Certificate (internal/certrecord).
type SandboxCertificate struct {
	// Issued: a record for the current pod whose certificate had not
	// expired when the status was written.
	// +optional
	Issued bool `json:"issued,omitempty"`
	// Known: the record could be read.
	// +optional
	Known bool `json:"known,omitempty"`
	// +optional
	Serial string `json:"serial,omitempty"`
	// +optional
	NotAfter *metav1.Time `json:"notAfter,omitempty"`
	// +optional
	RecordedAt *metav1.Time `json:"recordedAt,omitempty"`
}

// SandboxPolicyStatus is one selecting policy and its Accepted condition.
type SandboxPolicyStatus struct {
	// +required
	Name string `json:"name"`
	// +optional
	Mode string `json:"mode,omitempty"`
	// Accepted is True, False or Unknown.
	// +optional
	Accepted string `json:"accepted,omitempty"`
	// +optional
	Reason string `json:"reason,omitempty"`
	// +optional
	Message string `json:"message,omitempty"`
	// Source is status (the policy's own status) or computed.
	// +optional
	Source string `json:"source,omitempty"`
	// Ports are, for an IngressPolicy, the ports its rules open.
	// +optional
	// +listType=atomic
	Ports []int32 `json:"ports,omitempty"`
}

// SandboxHostname is one declared port's ingress hostname.
type SandboxHostname struct {
	// +required
	Port int32 `json:"port"`
	// +required
	Host string `json:"host"`
	// OpenedBy names the IngressPolicies whose rules open the port.
	// +optional
	// +listType=atomic
	OpenedBy []string `json:"openedBy,omitempty"`
}

// +kubebuilder:object:root=true

// SandboxList is a list of Sandboxes.
type SandboxList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []Sandbox `json:"items"`
}

func init() {
	SchemeBuilder.Register(func(s *runtime.Scheme) error {
		s.AddKnownTypes(GroupVersion, &Sandbox{}, &SandboxList{})
		return nil
	})
}
