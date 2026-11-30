// Package v1alpha1 is boxe's v1alpha1 API: the EgressPolicy a Team writes to
// allow its Sandboxes' outbound traffic.
//
// The group name is provisional (docs/dev/roadmap.md, open questions).
//
// +kubebuilder:object:generate=true
// +groupName=boxe.samueltorres.github.io
package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// GroupVersion is the group and version of every type in this package.
var GroupVersion = schema.GroupVersion{Group: "boxe.samueltorres.github.io", Version: "v1alpha1"}

var (
	// SchemeBuilder registers this package's types with a scheme.
	SchemeBuilder = runtime.NewSchemeBuilder(addKnownTypes)
	// AddToScheme adds this package's types to a scheme.
	AddToScheme = SchemeBuilder.AddToScheme
)

func addKnownTypes(scheme *runtime.Scheme) error {
	scheme.AddKnownTypes(GroupVersion, &EgressPolicy{}, &EgressPolicyList{})
	metav1.AddToGroupVersion(scheme, GroupVersion)
	return nil
}
