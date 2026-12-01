package egress

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/samueltorres/boxe/api/v1alpha1"
	"github.com/samueltorres/boxe/internal/policy"
	"github.com/samueltorres/boxe/internal/policyschema"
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
	// SentinelErr is non-nil while the schema sentinel is missing or pruned
	// (D80): boxe-egress then decides no policy. Policies are then those of
	// the LIST the gate refused, when it refused one, for the report only.
	SentinelErr error
	// Policies are every EgressPolicy but the schema sentinel, decoded as
	// the gateway decodes them.
	Policies []*v1alpha1.EgressPolicy
	// Specs holds each policy's spec exactly as served, for the guard of
	// boxe-controller's status writes (D81).
	Specs map[policy.PolicyRef]json.RawMessage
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

// PolicyState reads the caches. It fails while a cache cannot be trusted,
// except for the schema sentinel: while the LIST gate refuses the LISTs, the
// policies are read from the last refused LIST, with SentinelErr set, so
// that boxe-controller can say the gateway decides none of them.
func (w *Watcher) PolicyState() (PolicyState, error) {
	if err := w.Ready(); err != nil {
		return PolicyState{}, err
	}
	crd, err := w.pol.CRD()
	if err != nil {
		return PolicyState{}, err
	}
	pw, err := w.pol.Current()
	if err != nil {
		return PolicyState{}, err
	}
	st := PolicyState{SchemaErr: checkSchemaRevision(crd), Invalid: map[policy.PolicyRef][]string{}, Specs: map[policy.PolicyRef]json.RawMessage{}}
	var objs []*unstructured.Unstructured
	if rj := pw.Refused(); rj != nil {
		st.SentinelErr = rj.Err
		for i := range rj.Items {
			objs = append(objs, &rj.Items[i])
		}
	} else {
		if err := pw.Healthy(); err != nil {
			return PolicyState{}, err
		}
		st.SentinelErr = pw.Sentinel()
		for _, o := range pw.Indexer().List() {
			u, ok := o.(*unstructured.Unstructured)
			if !ok {
				return PolicyState{}, fmt.Errorf("unexpected %T in the EgressPolicy cache", o)
			}
			objs = append(objs, u)
		}
	}
	for _, u := range objs {
		if policyschema.IsSentinel(u.GetNamespace(), u.GetName()) {
			continue
		}
		p, problems := decodePolicy(u)
		ref := policy.PolicyRef{Namespace: u.GetNamespace(), Name: u.GetName()}
		if len(problems) > 0 {
			st.Invalid[ref] = problems
		}
		if spec, ok := u.Object["spec"]; ok {
			if b, err := json.Marshal(spec); err == nil {
				st.Specs[ref] = b
			}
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
