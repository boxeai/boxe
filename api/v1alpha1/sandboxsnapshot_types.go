package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

const (
	// SnapshotFinalizer is owned by boxe-controller so boxe-runner stays
	// strictly status-only on SandboxSnapshot.
	SnapshotFinalizer = "boxe.ai/runner-snapshot"
	// LabelSnapshotNode is stamped by boxe-controller with the node that
	// holds the snapshot files.
	LabelSnapshotNode = "boxe.ai/node"
	// ConditionCleanedUp is set True by boxe-runner via sandboxsnapshots/status
	// after deleting /var/lib/boxe-runner/snapshots/<snapshotUID>/.
	ConditionCleanedUp = "CleanedUp"
)

// SandboxSnapshot is a point-in-time Full Firecracker memory + XFS-reflinked
// disk snapshot of a running Sandbox in the same namespace, stored on the
// source Sandbox's node.
//
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Namespaced,shortName=boxsnap,categories=boxe
// +kubebuilder:validation:XValidation:rule="size(self.metadata.name) <= 63 && self.metadata.name.matches('^[a-z0-9]([-a-z0-9]*[a-z0-9])?$')",message="a SandboxSnapshot name must be a DNS label of at most 63 characters"
// +kubebuilder:printcolumn:name="Source",type=string,JSONPath=`.spec.sourceSandbox`
// +kubebuilder:printcolumn:name="Node",type=string,JSONPath=`.status.node`
// +kubebuilder:printcolumn:name="Phase",type=string,JSONPath=`.status.phase`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
type SandboxSnapshot struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	// +required
	Spec SandboxSnapshotSpec `json:"spec"`
	// +optional
	Status SandboxSnapshotStatus `json:"status,omitempty"`
}

// SandboxSnapshotSpec names the source Sandbox to snapshot. Immutable.
//
// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="a SandboxSnapshot spec is immutable"
type SandboxSnapshotSpec struct {
	// SourceSandbox names a running Sandbox in the same namespace.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
	SourceSandbox string `json:"sourceSandbox"`
}

// SandboxSnapshotPhase summarises the snapshot lifecycle.
// +kubebuilder:validation:Enum=Pending;Ready;Failed;Incompatible;Lost
type SandboxSnapshotPhase string

const (
	SnapshotPending      SandboxSnapshotPhase = "Pending"
	SnapshotReady        SandboxSnapshotPhase = "Ready"
	SnapshotFailed       SandboxSnapshotPhase = "Failed"
	SnapshotIncompatible SandboxSnapshotPhase = "Incompatible"
	SnapshotLost         SandboxSnapshotPhase = "Lost"
)

// SandboxSnapshotRuntime records the pinned VMM/kernel/arch tuple that wrote
// the snapshot. A node running a different tuple cannot restore it.
type SandboxSnapshotRuntime struct {
	Firecracker string `json:"firecracker"`
	GuestKernel string `json:"guestKernel"`
	Arch        string `json:"arch"`
}

// SandboxSnapshotStatus records controller-owned source metadata and
// runner-owned snapshot materialization state.
type SandboxSnapshotStatus struct {
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
	// Controller-owned fields (immutable once set by boxe-controller).
	// +optional
	Class *SandboxClassRef `json:"class,omitempty"`
	// +optional
	SourceSandboxUID string `json:"sourceSandboxUID,omitempty"`
	// +optional
	SourcePodUID string `json:"sourcePodUID,omitempty"`
	// +optional
	Node string `json:"node,omitempty"`
	// +optional
	Resources *Resources `json:"resources,omitempty"`

	// Runner-owned fields (written via sandboxsnapshots/status by boxe-runner
	// on the labelled node, guarded by boxe-runner-snapshot-status).
	// +optional
	Phase SandboxSnapshotPhase `json:"phase,omitempty"`
	// +optional
	Runtime *SandboxSnapshotRuntime `json:"runtime,omitempty"`
	// +optional
	SizeBytes int64 `json:"sizeBytes,omitempty"`
	// +optional
	// +listType=map
	// +listMapKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// +kubebuilder:object:root=true
type SandboxSnapshotList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []SandboxSnapshot `json:"items"`
}

func init() {
	SchemeBuilder.Register(func(s *runtime.Scheme) error {
		s.AddKnownTypes(GroupVersion, &SandboxSnapshot{}, &SandboxSnapshotList{})
		return nil
	})
}

var _ runtime.Object = (*SandboxSnapshot)(nil)
