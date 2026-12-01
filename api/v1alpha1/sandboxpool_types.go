package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

// SandboxPool keeps warm microVMs of one SandboxClass in its namespace, so
// that Sandboxes of that class start warm. boxe-controller renders the
// class, with none of a Sandbox's choices, into an agent-sandbox
// SandboxTemplate and a SandboxWarmPool of spec.replicas, both named
// boxe-<SandboxPool UID> and owned by the pool. The pool follows its class:
// when the class or the install's settings change, the template is rendered
// again and the warm VMs made from the old one are replaced; a warm VM is
// not yet a Sandbox, so nothing that has an identity changes.
//
// A Sandbox claims from a pool only when its spec is exactly {className}:
// any other field (image, command, args, env, resources, ports) is
// something a warm VM was not made with, so that Sandbox starts cold from
// its own rendering. A warm VM has no identity and no egress until a
// Sandbox's claim binds it.
//
// Creating a pool of class x in namespace n needs the verb use on
// sandboxclasses, resource name x, in n, as creating a Sandbox does (the
// admission policy boxe-sandbox-class-use).
//
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Namespaced,shortName=boxpool,categories=boxe
// +kubebuilder:printcolumn:name="Class",type=string,JSONPath=`.spec.className`
// +kubebuilder:printcolumn:name="Replicas",type=integer,JSONPath=`.spec.replicas`
// +kubebuilder:printcolumn:name="Ready",type=integer,JSONPath=`.status.readyReplicas`
// +kubebuilder:printcolumn:name="Rendered",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
type SandboxPool struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	// +required
	Spec SandboxPoolSpec `json:"spec"`
	// +optional
	Status SandboxPoolStatus `json:"status,omitempty"`
}

// SandboxPoolSpec is the class and how many warm VMs of it to keep.
type SandboxPoolSpec struct {
	// ClassName names the SandboxClass the pool's warm VMs are made from.
	// The requester needs the verb use on that class in the pool's
	// namespace. It cannot be changed: a pool of another class is another
	// pool.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="a SandboxPool's className cannot be changed; create another pool"
	ClassName string `json:"className"`
	// Replicas is how many unclaimed warm VMs the pool keeps. A claim
	// takes one and the pool makes another. Each warm VM is a pod with
	// the class's default size, counted against the namespace's quota.
	// +required
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=32
	Replicas int32 `json:"replicas"`
}

// SandboxPool condition type and reasons. Ready is True when the pool's
// template is rendered from its class as it is now; its other reasons are
// the Sandbox's Claimed reasons that apply to a class (ClassNotFound,
// ClassNotAccepted, BackendNotOwned, BackendRefused).
const (
	ReasonRendered = "Rendered"
)

// SandboxPoolStatus is what boxe-controller last observed. It reports; it
// never decides.
type SandboxPoolStatus struct {
	// ObservedGeneration is the generation this status is for.
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
	// Class is the SandboxClass as boxe-controller last rendered it.
	// +optional
	Class *SandboxClassRef `json:"class,omitempty"`
	// WarmPool is the SandboxWarmPool boxe-controller rendered,
	// boxe-<SandboxPool UID>: the one a Sandbox's claim names when it
	// claims from this pool.
	// +optional
	WarmPool string `json:"warmPool,omitempty"`
	// Replicas is the number of warm VMs the SandboxWarmPool reports.
	// +optional
	Replicas int32 `json:"replicas,omitempty"`
	// ReadyReplicas is the number of those that are ready to be claimed.
	// +optional
	ReadyReplicas int32 `json:"readyReplicas,omitempty"`
	// +optional
	// +listType=map
	// +listMapKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// +kubebuilder:object:root=true

// SandboxPoolList is a list of SandboxPools.
type SandboxPoolList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []SandboxPool `json:"items"`
}

func init() {
	SchemeBuilder.Register(func(s *runtime.Scheme) error {
		s.AddKnownTypes(GroupVersion, &SandboxPool{}, &SandboxPoolList{})
		return nil
	})
}
