package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

// CredentialProvider registers one Credential Provider with the install:
// the service the Egress Gateway calls for every Credential URI whose host
// is the object's name. Cluster-scoped and admin-only: nothing in the
// install grants anyone else a write.
//
// The gateway dials spec.address over mTLS and accepts the server only as
// spiffe://<trust domain>/ns/boxe-system/sa/<spec.serviceAccount>, a
// component of the install namespace, where only cluster admins run pods.
// It calls the provider only with an RPC in spec.rpcs. A URI whose host has
// no valid CredentialProvider is refused without a call, and until the
// gateway's first LIST of CredentialProviders is in, every credential is
// refused.
//
// Every field is required, so a field's absence never allows more.
//
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Cluster,shortName=credprovider,categories=boxe
// +kubebuilder:printcolumn:name="Address",type=string,JSONPath=`.spec.address`
// +kubebuilder:printcolumn:name="ServiceAccount",type=string,JSONPath=`.spec.serviceAccount`
// +kubebuilder:printcolumn:name="RPCs",type=string,JSONPath=`.spec.rpcs`
// +kubebuilder:printcolumn:name="Accepted",type=string,JSONPath=`.status.conditions[?(@.type=="Accepted")].status`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
type CredentialProvider struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	// +required
	Spec CredentialProviderSpec `json:"spec"`
	// +optional
	Status CredentialStatus `json:"status,omitempty"`
}

// CredentialProviderSpec is where the provider listens, who it is and what
// it serves. The object's name is the URI host it serves.
type CredentialProviderSpec struct {
	// Address is <DNS name>:<port>, the address the gateway dials.
	// +required
	// +kubebuilder:validation:MinLength=3
	// +kubebuilder:validation:MaxLength=259
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*:([1-9][0-9]{0,3}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-5])$`
	Address string `json:"address"`
	// ServiceAccount is the provider's service account in the install
	// namespace. The gateway accepts the server only with the component
	// SPIFFE ID spiffe://<trust domain>/ns/boxe-system/sa/<serviceAccount>.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`
	ServiceAccount string `json:"serviceAccount"`
	// RPCs are the RPCs the provider serves. The gateway never calls it
	// with another.
	// +required
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=2
	// +listType=set
	RPCs []CredentialProviderRPC `json:"rpcs"`
}

// CredentialProviderRPC is an RPC of boxe.credprovider.v1.
// +kubebuilder:validation:Enum=FetchSecret;FetchAWSCredentials
type CredentialProviderRPC string

const (
	// RPCFetchSecret is FetchSecret: an opaque value for replaceHeaders.
	RPCFetchSecret CredentialProviderRPC = "FetchSecret"
	// RPCFetchAWSCredentials is FetchAWSCredentials: AWS keys for
	// resignAwsSigV4.
	RPCFetchAWSCredentials CredentialProviderRPC = "FetchAWSCredentials"
)

// +kubebuilder:object:root=true

// CredentialProviderList is a list of CredentialProviders.
type CredentialProviderList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []CredentialProvider `json:"items"`
}

// CredentialGrant lets the Sandboxes of one namespace read the labelled
// Secrets of named namespaces through the k8s Credential Provider
// (k8s.boxe.dev). Cluster-scoped and admin-only: nothing in the install
// grants anyone else a write.
//
// Grants add up: a Sandbox namespace may read a Secret namespace when any
// valid CredentialGrant says so. Nothing is granted by default, not even a
// namespace's own Secrets, and the Secret must still carry the label
// boxe.dev/credential: "true". Until the provider's first LIST of
// CredentialGrants is in, every fetch is refused.
//
// Every field is required, so a field's absence never allows more.
//
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Cluster,shortName=credgrant,categories=boxe
// +kubebuilder:printcolumn:name="Sandboxes",type=string,JSONPath=`.spec.sandboxNamespace`
// +kubebuilder:printcolumn:name="Secrets",type=string,JSONPath=`.spec.secretNamespaces`
// +kubebuilder:printcolumn:name="Accepted",type=string,JSONPath=`.status.conditions[?(@.type=="Accepted")].status`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
type CredentialGrant struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	// +required
	Spec CredentialGrantSpec `json:"spec"`
	// +optional
	Status CredentialStatus `json:"status,omitempty"`
}

// CredentialGrantSpec is who may read what.
type CredentialGrantSpec struct {
	// SandboxNamespace is the namespace whose Sandboxes are granted.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
	SandboxNamespace string `json:"sandboxNamespace"`
	// SecretNamespaces are the namespaces whose labelled Secrets they may
	// read. Name the Sandbox namespace itself to grant its own Secrets.
	// +required
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=64
	// +listType=set
	SecretNamespaces []NamespaceName `json:"secretNamespaces"`
}

// NamespaceName is a namespace's name: a DNS label.
// +kubebuilder:validation:MinLength=1
// +kubebuilder:validation:MaxLength=63
// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
type NamespaceName string

// A CredentialProvider's or CredentialGrant's condition is
// ConditionAccepted: True (ReasonAccepted) when every field is valid, so
// the gateway (for a provider) or the k8s provider (for a grant) uses it;
// False with ReasonInvalid otherwise, and then it is ignored. boxe-controller
// writes it; it reports and never decides: the gateway and the provider
// validate each object themselves.

// CredentialStatus is what boxe-controller last decided about the object.
type CredentialStatus struct {
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
	// +optional
	// +listType=map
	// +listMapKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// +kubebuilder:object:root=true

// CredentialGrantList is a list of CredentialGrants.
type CredentialGrantList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []CredentialGrant `json:"items"`
}

func init() {
	SchemeBuilder.Register(func(s *runtime.Scheme) error {
		s.AddKnownTypes(GroupVersion, &CredentialProvider{}, &CredentialProviderList{}, &CredentialGrant{}, &CredentialGrantList{})
		return nil
	})
}
