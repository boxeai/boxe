package egress

import (
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/boxeai/boxe/api/v1alpha1"
	"github.com/boxeai/boxe/internal/policy"
)

var policyGVR = v1alpha1.GroupVersion.WithResource("egresspolicies")

// decodePolicy is policy.Decode, the decoder every component shares:
// fields this build does not know (from a newer CRD, or misspelled)
// reject the policy as Invalid.
func decodePolicy(u *unstructured.Unstructured) (*v1alpha1.EgressPolicy, []string) {
	return policy.Decode(u)
}
