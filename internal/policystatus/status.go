// Package policystatus computes the Accepted condition of every
// EgressPolicy, for boxe-controller (P2.5). The verdicts are the engine's
// own: a policy is rejected exactly when internal/policy rejects it in the
// compile of some Sandbox it selects (a conflict) or in a compile of its own
// (Invalid), so the condition says what the gateway does with it.
//
// The status is reporting only. The gateway never reads it: it rejects and
// denies by itself, from the same compile.
package policystatus

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/samueltorres/boxe/api/v1alpha1"
	"github.com/samueltorres/boxe/internal/policy"
)

// Selection is the namespace and selection labels of a live Sandbox.
type Selection struct {
	Namespace string
	Labels    map[string]string
}

// Input is what the status depends on.
type Input struct {
	// SchemaErr is the CRD skew guard's verdict (non-nil: the gateway
	// decides no policy).
	SchemaErr error
	// SentinelErr is the LIST gate's verdict on the schema sentinel
	// (non-nil: the gateway decides no policy, D80).
	//
	// While either is set the controller writes no status (D81): every
	// write stores the policy as the API server decodes it, which under an
	// older schema is pruned.
	SentinelErr error
	// Policies are every EgressPolicy but the schema sentinel, which gets
	// no status.
	Policies []*v1alpha1.EgressPolicy
	// Specs is each policy's spec exactly as served in the trusted LIST
	// (the unstructured object, unknown fields included). Every status
	// write is guarded by a JSON-patch test of /spec against it (D81); a
	// policy without one is not written.
	Specs map[policy.PolicyRef]json.RawMessage
	// Invalid holds problems found before compiling, such as fields this
	// build does not know.
	Invalid    map[policy.PolicyRef][]string
	Selections []Selection
	// Install is the install the policies are compiled for (P4.6); the
	// zero value is policy.DefaultInstall.
	Install policy.Install
}

// Status is one policy's Accepted condition.
type Status struct {
	Accepted bool
	Reason   string
	Message  string
	Mode     v1alpha1.EnforcementMode
}

// maxMessage bounds a condition message (the API allows 32768 bytes).
const maxMessage = 8192

// acceptedSentence opens every Accepted message. Conflicts are per Sandbox,
// so it speaks of the Sandboxes running now.
const acceptedSentence = "The policy is valid and conflicts with no other policy for the Sandboxes running now."

// consequence ends every rejection message.
const consequence = " A rejected policy allows nothing and keeps denying the hosts it names, in either mode, until it is fixed or deleted."

// Compute returns the status of every policy in in.Policies.
func Compute(in Input) map[policy.PolicyRef]Status {
	out := map[policy.PolicyRef]Status{}
	byNS := map[string][]*v1alpha1.EgressPolicy{}
	for _, p := range in.Policies {
		if p != nil {
			byNS[p.Namespace] = append(byNS[p.Namespace], p)
		}
	}

	// Conflicts, from the compile of each live Sandbox: messages per policy,
	// and how many Sandboxes reject it.
	conflicts := map[policy.PolicyRef][]string{}
	conflictSandboxes := map[policy.PolicyRef]int{}
	// Audit rules an enforcing rule decides instead (D41, amended), the
	// same way.
	shadows := map[policy.PolicyRef][]string{}
	shadowSandboxes := map[policy.PolicyRef]int{}
	// Sandboxes that select the same policies (most differ only in
	// boxe.dev/sandbox) share one compile; each still counts.
	compiledBy := map[string]*policy.Policy{}
	for _, sel := range in.Selections {
		selected, _ := policy.Select(byNS[sel.Namespace], sel.Namespace, sel.Labels)
		key := policy.SelectionKey(sel.Namespace, selected)
		compiled, ok := compiledBy[key]
		if !ok {
			compiled = policy.CompileInstall(in.Install.OrDefault(), selected, in.Invalid)
			compiledBy[key] = compiled
		}
		counted := map[policy.PolicyRef]bool{}
		for _, s := range compiled.ShadowedAudit() {
			r := s.Rule.Policy
			if !counted[r] {
				counted[r] = true
				shadowSandboxes[r]++
			}
			if m := s.String(); !slices.Contains(shadows[r], m) {
				shadows[r] = append(shadows[r], m)
			}
		}
		for _, r := range compiled.Rejections() {
			if r.Reason != v1alpha1.ReasonConflict {
				continue
			}
			conflictSandboxes[r.Policy]++
			for _, c := range r.Conflicts {
				if m := c.String(); !slices.Contains(conflicts[r.Policy], m) {
					conflicts[r.Policy] = append(conflicts[r.Policy], m)
				}
			}
		}
	}

	for _, p := range in.Policies {
		if p == nil {
			continue
		}
		ref := policy.PolicyRef{Namespace: p.Namespace, Name: p.Name}
		mode := p.Spec.EnforcementMode
		if mode == "" {
			mode = v1alpha1.EnforcementModeEnforce
		}
		st := Status{Accepted: true, Reason: v1alpha1.ReasonAccepted, Mode: mode}
		_, selErrs := policy.Select([]*v1alpha1.EgressPolicy{p}, p.Namespace, nil)
		var own []string
		for _, r := range policy.CompileInstall(in.Install.OrDefault(), []*v1alpha1.EgressPolicy{p}, in.Invalid).Rejections() {
			if r.Reason == v1alpha1.ReasonInvalid {
				own = append(own, r.Message)
			}
		}
		for _, e := range selErrs {
			own = append(own, e.Error()+" (it selects no Sandbox)")
		}
		switch {
		case len(own) > 0:
			st = Status{Reason: v1alpha1.ReasonInvalid, Mode: mode, Message: "invalid: " + strings.Join(own, "; ") + "." + consequence}
		case len(conflicts[ref]) > 0:
			n := conflictSandboxes[ref]
			st = Status{Reason: v1alpha1.ReasonConflict, Mode: mode, Message: fmt.Sprintf("rejected for %d Sandbox%s it selects: conflicting rules: %s.%s",
				n, map[bool]string{true: "", false: "es"}[n == 1], strings.Join(conflicts[ref], "; "), consequence)}
		case mode == v1alpha1.EnforcementModeAudit && len(shadows[ref]) > 0:
			n := shadowSandboxes[ref]
			st.Message = fmt.Sprintf("%s Audit: a request on its hosts that no route allows is allowed and logged as would-deny. "+
				"For %d Sandbox%s running now, these rules have no effect, because an enforcing rule decides instead: %s. "+
				"Switching this policy to Enforce can change those decisions.",
				acceptedSentence, n, map[bool]string{true: "", false: "es"}[n == 1], strings.Join(shadows[ref], "; "))
		case mode == v1alpha1.EnforcementModeAudit:
			st.Message = acceptedSentence + " Audit: a request on its hosts that no route allows is allowed and logged as would-deny. No Enforce or rejected rule decides any of its hosts for the Sandboxes running now."
		default:
			st.Message = acceptedSentence
		}
		if len(st.Message) > maxMessage {
			st.Message = st.Message[:maxMessage-3] + "..."
		}
		out[ref] = st
	}
	return out
}
