package policy

import (
	"fmt"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"

	"github.com/samueltorres/boxe/api/v1alpha1"
)

// Select returns the policies that select a Sandbox in namespace with the
// given labels: those in the same namespace whose sandboxSelector matches.
// An empty selector matches every Sandbox in the namespace. A policy whose
// selector cannot be parsed selects nothing and is reported in errs.
func Select(policies []*v1alpha1.EgressPolicy, namespace string, sandboxLabels map[string]string) (selected []*v1alpha1.EgressPolicy, errs []error) {
	set := labels.Set(sandboxLabels)
	for _, p := range policies {
		if p == nil || p.Namespace != namespace {
			continue
		}
		sel, err := metav1.LabelSelectorAsSelector(&p.Spec.SandboxSelector)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: spec.sandboxSelector: %w", refOf(p), err))
			continue
		}
		if sel.Matches(set) {
			selected = append(selected, p)
		}
	}
	return selected, errs
}
