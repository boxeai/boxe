package egress

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/samueltorres/boxe/api/v1alpha1"
	"github.com/samueltorres/boxe/internal/policy"
	"github.com/samueltorres/boxe/internal/sandboxbinding"
)

// PolicyState is what boxe-controller reads from the same watch caches the
// gateway decides from, to write each EgressPolicy's Accepted condition
// (P2.5). It is read under the CRD skew guard's checks except the revision
// itself, which is reported in SchemaErr instead: the controller has to see
// the policies to say the gateway is deciding none of them.
type PolicyState struct {
	// SchemaErr is non-nil while the EgressPolicy CRD's schema revision is
	// missing, unreadable or older than v1alpha1.SchemaRevision: boxe-egress
	// then decides no policy (D25).
	SchemaErr error
	// Policies are every EgressPolicy, decoded as the gateway decodes them.
	Policies []*v1alpha1.EgressPolicy
	// Invalid holds, per policy, the fields this build does not know.
	Invalid map[policy.PolicyRef][]string
	// Selections are the distinct namespace and selection labels of every
	// Sandbox that could open a tunnel now (bound with an identity, pod not
	// deleting), as LiveTables finds them.
	Selections []Selection
}

// Selection is the namespace and selection labels of one Sandbox.
type Selection struct {
	Namespace string
	Labels    map[string]string
}

// PolicyState reads the caches. It fails while a cache cannot be trusted,
// which includes the settle time after a CRD change.
func (w *Watcher) PolicyState() (PolicyState, error) {
	if err := errors.Join(w.Ready(), w.crdH.ready()); err != nil {
		return PolicyState{}, err
	}
	crd, err := w.crdMeta()
	if err != nil {
		return PolicyState{}, err
	}
	if crd == nil {
		return PolicyState{}, fmt.Errorf("CRD %s not found", v1alpha1.EgressPolicyCRDName)
	}
	pw := w.policyWatch()
	switch {
	case pw == nil:
		return PolicyState{}, errors.New("EgressPolicy watch not open")
	case pw.crdGen != crd.Generation:
		return PolicyState{}, fmt.Errorf("EgressPolicy watch opened under CRD generation %d, CRD is at %d", pw.crdGen, crd.Generation)
	case time.Now().Before(pw.trustFrom):
		return PolicyState{}, errors.New("EgressPolicy CRD changed; settling")
	}
	if err := pw.h.ready(); err != nil {
		return PolicyState{}, err
	}
	st := PolicyState{SchemaErr: checkSchemaRevision(crd), Invalid: map[policy.PolicyRef][]string{}}
	for _, o := range pw.inf.GetStore().List() {
		u, ok := o.(*unstructured.Unstructured)
		if !ok {
			return PolicyState{}, fmt.Errorf("unexpected %T in the EgressPolicy cache", o)
		}
		p, problems := decodePolicy(u)
		if len(problems) > 0 {
			st.Invalid[policy.PolicyRef{Namespace: p.Namespace, Name: p.Name}] = problems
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
