// Package ingressstatus writes the Accepted condition of every
// IngressPolicy, for boxe-controller. The verdict is the Ingress
// Gateway's own: ingresspolicy.Check, the strict decode and Validate the
// gateway applies before it uses a policy (internal/ingress.ConvertPolicy,
// ingresspolicy.Decide). A policy that fails it allows nothing.
//
// There are no conflicts between IngressPolicies (rules only allow, and a
// Sandbox's Ingress Rules are the union of its policies' rules), so the
// condition depends on the policy alone: True with reason Accepted, or
// False with reason Invalid and the gateway's error as the message.
//
// The status is reporting only. The gateway never reads it.
//
// Writes are guarded as EgressPolicy status writes are: a status write stores the
// whole object as the API server decodes it, so a write made from a pruned
// copy, or under a pruned schema, stores the policy pruned for good, and
// pruning a selector's matchLabels or matchExpressions selects more
// Sandboxes. So the controller writes only from an IngressPolicy LIST whose
// schema sentinel is intact (policyschema.Ingress, Watcher), never while it
// is missing or pruned, and every write is a JSON patch whose first op
// tests /spec against the spec as served in that LIST.
package ingressstatus

import (
	"encoding/json"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"

	"github.com/samueltorres/boxe/api/v1alpha1"
	"github.com/samueltorres/boxe/internal/ingresspolicy"
)

// Input is what the status depends on.
type Input struct {
	// SentinelErr is the LIST gate's verdict on the IngressPolicy schema
	// sentinel. While it is set the controller writes no status.
	SentinelErr error
	// Policies are every IngressPolicy as served in the trusted LIST (and
	// the watch events after it), the sentinel excluded.
	Policies []*unstructured.Unstructured
}

// Status is one policy's Accepted condition.
type Status struct {
	Accepted bool
	Reason   string
	Message  string
}

// maxMessage bounds a condition message (the API allows 32768 bytes).
const maxMessage = 8192

// Messages. Tests and the e2e match on them.
const (
	MessageAccepted = "The policy is valid: the Ingress Gateway applies its rules to the Sandboxes it selects."
	consequence     = " A refused policy allows nothing: no Caller reaches any port through it until it is fixed."
)

// Compute is the status of one IngressPolicy as served.
func Compute(u *unstructured.Unstructured) Status {
	if err := ingresspolicy.Check(u.Object); err != nil {
		msg := "invalid: " + err.Error() + "." + consequence
		if len(msg) > maxMessage {
			msg = msg[:maxMessage-3] + "..."
		}
		return Status{Reason: v1alpha1.ReasonInvalid, Message: msg}
	}
	return Status{Accepted: true, Reason: v1alpha1.ReasonAccepted, Message: MessageAccepted}
}

// servedSpec is the policy's spec exactly as served (unknown fields
// included), or nil when it has none.
func servedSpec(u *unstructured.Unstructured) json.RawMessage {
	spec, ok := u.Object["spec"]
	if !ok {
		return nil
	}
	b, err := json.Marshal(spec)
	if err != nil {
		return nil
	}
	return b
}

// currentStatus reads the served status leniently: what does not convert
// counts as absent, so it is rewritten.
func currentStatus(u *unstructured.Unstructured) (observedGeneration int64, conds []metav1.Condition) {
	st, ok := u.Object["status"].(map[string]any)
	if !ok {
		return 0, nil
	}
	var s v1alpha1.IngressPolicyStatus
	if runtime.DefaultUnstructuredConverter.FromUnstructured(st, &s) != nil {
		return 0, nil
	}
	return s.ObservedGeneration, s.Conditions
}
