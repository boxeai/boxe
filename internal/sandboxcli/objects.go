package sandboxcli

import (
	"context"
	"fmt"
	"sort"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/boxeai/boxe/api/v1alpha1"
	"github.com/boxeai/boxe/internal/policy"
)

var egressGVR = v1alpha1.GroupVersion.WithResource("egresspolicies")

// ListKinds maps each resource to its list kind, for the fake dynamic
// client in tests.
var ListKinds = map[schema.GroupVersionResource]string{
	BoxeSandboxGVR:  "SandboxList",
	BoxeSnapshotGVR: "SandboxSnapshotList",
	ClassGVR:        "SandboxClassList",
	egressGVR:       "EgressPolicyList",
}

// listEgress lists the EgressPolicies in ns, decoded as the Egress Gateway
// decodes them (policy.Decode): bad holds the problems of each that
// holds a field this build does not know, which the gateway rejects as
// Invalid. A typed decode would drop the field and present the policy as
// valid, and, for a misspelled matchLabels, as selecting every Sandbox.
func (c *Clients) listEgress(ctx context.Context, ns string) ([]*v1alpha1.EgressPolicy, map[policy.PolicyRef][]string, error) {
	l, err := c.Dynamic.Resource(egressGVR).Namespace(ns).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, nil, shortErr(err)
	}
	objs := make([]*unstructured.Unstructured, len(l.Items))
	for i := range l.Items {
		objs[i] = &l.Items[i]
	}
	out, bad := policy.DecodeAll(objs)
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, bad, nil
}

// shortErr keeps the API server's reason for an error, without the
// request's details.
func shortErr(err error) error {
	if s, ok := err.(apierrors.APIStatus); ok {
		st := s.Status()
		if st.Reason != "" {
			return fmt.Errorf("%s: %s", st.Reason, st.Message)
		}
	}
	return err
}
