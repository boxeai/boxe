package ingresspolicy

import "github.com/samueltorres/boxe/api/v1alpha1"

// Select returns the IngressPolicies that Decide considers for a target in
// namespace with the given labels: those in the namespace whose selector
// matches the target's boxe.dev/ labels, and those whose selector cannot be
// parsed (Decide counts them as selecting and allowing nothing). invalid
// reports, for each selected policy, the engine's refusal (nil when the
// policy is in force). boxectl sandbox lists them with this, so what it
// prints is what the Ingress Gateway decides with.
func Select(policies []*v1alpha1.IngressPolicy, namespace string, sandboxLabels map[string]string) (selected []*v1alpha1.IngressPolicy, invalid []error) {
	target := selectionLabels(sandboxLabels)
	for _, p := range policies {
		if p == nil || p.Namespace != namespace {
			continue
		}
		sel, err := selector(&p.Spec.SandboxSelector)
		if err == nil && !sel.Matches(target) {
			continue
		}
		if err == nil {
			err = Validate(p)
		}
		selected = append(selected, p)
		invalid = append(invalid, err)
	}
	return selected, invalid
}
