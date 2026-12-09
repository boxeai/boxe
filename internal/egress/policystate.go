package egress

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/boxeai/boxe/api/v1alpha1"
	"github.com/boxeai/boxe/internal/policy"
	"github.com/boxeai/boxe/internal/sandboxbinding"
)

// PolicyState is what boxe-controller reads from the same watch caches the
// gateway decides from, to write each EgressPolicy's Accepted condition.
type PolicyState struct {
	// Policies are every EgressPolicy, decoded as the gateway decodes them.
	Policies []*v1alpha1.EgressPolicy
	// Invalid holds, per policy, the fields this build does not know.
	Invalid map[policy.PolicyRef][]string
	// Selections are the distinct namespace and selection labels of every
	// Sandbox that could open a tunnel now (bound with an identity, pod not
	// deleting), as LiveTables finds them: one per Sandbox, since each has
	// its own boxe.dev/sandbox.
	Selections []Selection
}

// Selection is the namespace and selection labels of one Sandbox.
type Selection struct {
	Namespace string
	Labels    map[string]string
}

// PolicyState reads the caches. It fails while a cache cannot be trusted.
func (w *Watcher) PolicyState() (PolicyState, error) {
	if err := errors.Join(w.Ready(), w.PoliciesReady()); err != nil {
		return PolicyState{}, err
	}
	st := PolicyState{Invalid: map[policy.PolicyRef][]string{}}
	for _, o := range w.policies.GetIndexer().List() {
		u, ok := o.(*unstructured.Unstructured)
		if !ok {
			return PolicyState{}, fmt.Errorf("unexpected %T in the EgressPolicy cache", o)
		}
		p, problems := decodePolicy(u)
		if len(problems) > 0 {
			st.Invalid[policy.PolicyRef{Namespace: u.GetNamespace(), Name: u.GetName()}] = problems
		}
		st.Policies = append(st.Policies, p)
	}
	seen := map[string]bool{}
	for _, obj := range w.pods.GetStore().List() {
		pod, ok := podOf(obj)
		if !ok || pod.DeletionTimestamp != nil {
			continue
		}
		name := sandboxbinding.SandboxName(pod)
		if name == "" {
			continue
		}
		sbx, _ := w.Sandbox(pod.Namespace, name)
		b := sandboxbinding.Compute(pod, sbx, w.TrustDomain)
		if !b.State.HasIdentity() {
			continue
		}
		key := memoKey(b.Namespace, b.SelectionLabels)
		if seen[key] {
			continue
		}
		seen[key] = true
		st.Selections = append(st.Selections, Selection{Namespace: b.Namespace, Labels: maps.Clone(b.SelectionLabels)})
	}
	slices.SortFunc(st.Selections, func(a, b Selection) int {
		return strings.Compare(memoKey(a.Namespace, a.Labels), memoKey(b.Namespace, b.Labels))
	})
	return st, nil
}
