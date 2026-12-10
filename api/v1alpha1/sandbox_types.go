package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

// Sandbox is a boxe Sandbox: one microVM with one identity, made from a
// SandboxClass an admin wrote. boxe-controller renders the class and the
// Sandbox's choices into a Pod of the same name owned by the Sandbox. Deleting
// the Sandbox deletes the Pod.
//
// Nothing in the spec sets labels, annotations, security or a policy: the
// class alone decides which policies can select the Sandbox (its labels and
// boxe.ai/class), beside boxe.ai/sandbox, the Sandbox's name. The spec may
// choose an image, command, args, env and size, each inside the class's
// bounds; a Sandbox outside them gets no Pod and condition PodCreated False
// with the reason. The name is the identity name (the last segment of the
// SPIFFE ID), so it is a DNS label of at most 63 characters.
//
// The status reports what the Pod and the selecting policies say. It never
// decides: the gateway enforces from its own reads.
//
// Kind name: shortName box, category boxe.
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

// SandboxSpec is what the Sandbox is made from. Every field except paused is
// immutable: a different class, image, or snapshot is a different Sandbox.
//
// Every field's absence must allow less: an absent image or size is the
// class's default, an absent ttl is the class's maxLifetime (when set),
// and an absent command, args or env is the image's own and the class's.
//
// +kubebuilder:validation:XValidation:rule="has(self.image) == has(oldSelf.image) && has(self.command) == has(oldSelf.command) && has(self.args) == has(oldSelf.args) && has(self.env) == has(oldSelf.env) && has(self.resources) == has(oldSelf.resources) && has(self.fromSnapshot) == has(oldSelf.fromSnapshot)",message="only spec.paused may be changed on an existing Sandbox; delete it and create another"
// +kubebuilder:validation:XValidation:rule="!has(self.fromSnapshot) || (!has(self.image) && !has(self.command) && !has(self.args) && !has(self.env) && !has(self.resources))",message="fromSnapshot cannot be combined with image, command, args, env, or resources"
type SandboxSpec struct {
	// ClassName names the SandboxClass the Sandbox is made from. The
	// requester needs the verb use on that class in the Sandbox's
	// namespace.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="spec.className is immutable"
	ClassName string `json:"className"`
	// Image replaces the class's default image. It must equal the default
	// or match the class's image.allowed, else the Sandbox is refused
	// (ImageNotAllowed).
	// +optional
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=512
	// +kubebuilder:validation:Pattern=`^[^\s]+$`
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="spec.image is immutable"
	Image string `json:"image,omitempty"`
	// Command replaces the image's ENTRYPOINT. Literal: no $(VAR)
	// expansion.
	// +optional
	// +kubebuilder:validation:MaxItems=64
	// +listType=atomic
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="spec.command is immutable"
	Command []CommandArg `json:"command,omitempty"`
	// Args replaces the image's CMD. Literal: no $(VAR) expansion.
	// +optional
	// +kubebuilder:validation:MaxItems=64
	// +listType=atomic
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="spec.args is immutable"
	Args []CommandArg `json:"args,omitempty"`
	// Env adds variables to container main. A name the class or boxe
	// already sets is refused (EnvNotAllowed): env only adds.
	// +optional
	// +kubebuilder:validation:MaxItems=32
	// +listType=map
	// +listMapKey=name
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="spec.env is immutable"
	Env []EnvVar `json:"env,omitempty"`
	// Resources replaces the class's default size. Each value set must be
	// above zero and at most the class's max (its default when the class
	// sets no max), else the Sandbox is refused (ResourcesNotAllowed).
	// +optional
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="spec.resources is immutable"
	Resources *ResourcesMax `json:"resources,omitempty"`
	// FromSnapshot names a Ready SandboxSnapshot in the same namespace to
	// restore (template resume or live N-way fork). Cannot be combined with
	// image, command, args, or env.
	// +optional
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="spec.fromSnapshot is immutable"
	FromSnapshot *string `json:"fromSnapshot,omitempty"`
	// Paused suspends the Firecracker VM's vCPUs in place and immediately
	// closes its host-side egress terminator while retaining RAM and disk.
	// +optional
	Paused bool `json:"paused,omitempty"`
	// TTL is how long the Sandbox may live from its creationTimestamp before
	// boxe-controller deletes it. Must be above zero and at most the class's
	// maxLifetime (when set), else the Sandbox is refused (TTLNotAllowed).
	// +optional
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="spec.ttl is immutable"
	// +kubebuilder:validation:XValidation:rule="duration(self) > duration('0s')",message="ttl must be above zero"
	TTL *metav1.Duration `json:"ttl,omitempty"`
}

// SandboxPhase summarises the Sandbox's state for people. Read the
// conditions for the reason.
// +kubebuilder:validation:Enum=Pending;Ready;Paused;Failed
type SandboxPhase string

const (
	// SandboxPending: the Pod exists or is being created, and the Sandbox is
	// not yet bound to a running, ready Pod with an identity.
	SandboxPending SandboxPhase = "Pending"
	// SandboxReady: bound to a running, ready Pod with an identity.
	SandboxReady SandboxPhase = "Ready"
	// SandboxPaused: vCPUs paused in place and host egress terminator closed.
	SandboxPaused SandboxPhase = "Paused"
	// SandboxFailed: boxe-controller created no Pod, or the Pod of this
	// name is not this Sandbox's (condition PodCreated is False).
	SandboxFailed SandboxPhase = "Failed"
)

// Sandbox condition types and reasons.
const (
	// ConditionPodCreated is True when the same-named Pod exists and is
	// controlled by this Sandbox.
	ConditionPodCreated = "PodCreated"
	// ConditionReady is True when the phase is Ready.
	ConditionReady = "Ready"

	ReasonPodCreated          = "PodCreated"
	ReasonSandboxUnreadable   = "SandboxUnreadable"
	ReasonClassNotFound       = "ClassNotFound"
	ReasonClassNotAccepted    = "ClassNotAccepted"
	ReasonImageNotAllowed     = "ImageNotAllowed"
	ReasonResourcesNotAllowed = "ResourcesNotAllowed"
	ReasonEnvNotAllowed       = "EnvNotAllowed"
	ReasonTTLNotAllowed       = "TTLNotAllowed"
	ReasonSnapshotNotFound    = "SnapshotNotFound"
	ReasonSnapshotNotReady    = "SnapshotNotReady"
	ReasonClassChanged        = "ClassChanged"
	ReasonPaused              = "Paused"
	ReasonPodNotOwned         = "PodNotOwned"
	ReasonPodRefused          = "PodRefused"
	ReasonNotBound            = "NotBound"
	ReasonPodNotRunning       = "PodNotRunning"
	ReasonPodNotReady         = "PodNotReady"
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
	// the Sandbox's Pod. A later change to the class does not change a
	// Sandbox already rendered.
	// +optional
	Class *SandboxClassRef `json:"class,omitempty"`
	// Binding is the pod's binding state (Bound, Ambiguous or NotSandbox),
	// or NotBound.
	// +optional
	Binding string `json:"binding,omitempty"`
	// +optional
	Pod string `json:"pod,omitempty"`
	// +optional
	PodUID string `json:"podUID,omitempty"`
	// +optional
	Node string `json:"node,omitempty"`
	// +optional
	PodPhase string `json:"podPhase,omitempty"`
	// SPIFFEID is the Sandbox's SPIFFE ID under the install's trust domain.
	// +optional
	SPIFFEID string `json:"spiffeID,omitempty"`
	// Labels are the boxe.ai/ labels policies select on: the pod's once
	// bound, the rendered template's before.
	// +optional
	Labels map[string]string `json:"labels,omitempty"`
	// EgressPolicies are the EgressPolicies that select the Sandbox.
	// +optional
	// +listType=atomic
	EgressPolicies []SandboxPolicyStatus `json:"egressPolicies,omitempty"`
	// Warnings say what keeps the Sandbox from working as expected.
	// +optional
	// +listType=atomic
	Warnings []string `json:"warnings,omitempty"`
	// ExpiresAt is when boxe-controller will delete the Sandbox, computed
	// from creationTimestamp plus the effective TTL (spec.ttl or the class's
	// maxLifetime). Absent when neither sets a lifetime.
	// +optional
	ExpiresAt *metav1.Time `json:"expiresAt,omitempty"`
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
