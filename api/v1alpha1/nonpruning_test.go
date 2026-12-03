package v1alpha1_test

import (
	"errors"
	"os"
	"slices"
	"testing"

	"sigs.k8s.io/yaml"

	"github.com/samueltorres/boxe/api/v1alpha1"
	"github.com/samueltorres/boxe/internal/policyschema"
)

// fullNode is a schema node with what the D82 tests look at.
type fullNode struct {
	Type                 string              `json:"type"`
	Properties           map[string]fullNode `json:"properties"`
	Items                *fullNode           `json:"items"`
	AdditionalProperties *fullNode           `json:"additionalProperties"`
	Preserve             *bool               `json:"x-kubernetes-preserve-unknown-fields"`
}

// objectNodes reads a CRD and returns the object nodes of its spec schema,
// "spec" included, in the path syntax of v1alpha1.SchemaCanaryNodes, split
// by whether each carries x-kubernetes-preserve-unknown-fields: true.
func objectNodes(t *testing.T, file string) (marked, unmarked []string) {
	t.Helper()
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var crd struct {
		Spec struct {
			Versions []struct {
				Schema struct {
					OpenAPIV3Schema fullNode `json:"openAPIV3Schema"`
				} `json:"schema"`
			} `json:"versions"`
		} `json:"spec"`
	}
	if err := yaml.Unmarshal(b, &crd); err != nil {
		t.Fatal(err)
	}
	if len(crd.Spec.Versions) != 1 {
		t.Fatalf("%s: %d versions, want 1", file, len(crd.Spec.Versions))
	}
	root := crd.Spec.Versions[0].Schema.OpenAPIV3Schema
	if root.Preserve != nil {
		t.Errorf("%s: the root of the schema keeps unknown fields; only spec and below may", file)
	}
	var walk func(path string, n fullNode)
	walk = func(path string, n fullNode) {
		if n.Type == "object" && n.AdditionalProperties == nil {
			if n.Preserve != nil && *n.Preserve {
				marked = append(marked, path)
			} else {
				unmarked = append(unmarked, path)
			}
		}
		for k, c := range n.Properties {
			walk(path+"."+k, c)
		}
		if n.Items != nil {
			walk(path+"[]", *n.Items)
		}
		if n.AdditionalProperties != nil {
			walk(path+"{}", *n.AdditionalProperties)
		}
	}
	spec, ok := root.Properties["spec"]
	if !ok {
		t.Fatalf("%s: schema has no spec", file)
	}
	walk("spec", spec)
	if st, ok := root.Properties["status"]; ok {
		var sm, su []string
		marked, unmarked, sm, su = nil, nil, marked, unmarked
		walk("status", st)
		if len(marked) > 0 {
			t.Errorf("%s: status nodes keep unknown fields: %v", file, marked)
		}
		marked, unmarked = sm, su
	}
	slices.Sort(marked)
	slices.Sort(unmarked)
	return marked, unmarked
}

// TestCRDNonPruning (D82): every object node of the EgressPolicy spec schema
// carries x-kubernetes-preserve-unknown-fields (a node without it prunes
// again, TestNonPruningUnderSkew); the sentinel sets the canary at each of
// them it can reach; and the LIST gate refuses the sentinel with any one
// canary pruned.
func TestCRDNonPruning(t *testing.T) {
	marked, unmarked := objectNodes(t, "../../deploy/charts/boxe/crds/boxe.samueltorres.github.io_egresspolicies.yaml")
	if len(unmarked) > 0 {
		t.Errorf("EgressPolicy spec object nodes without the preserve marker: %v; run make generate", unmarked)
	}
	// The CRD refuses these on http rules (P2.G): no stored policy holds
	// them, and the sentinel cannot set them.
	unreachable := []string{
		"spec.rules[].http.effects.resignAwsSigV4",
		"spec.rules[].http.effects.resignAwsSigV4.endpoint",
		"spec.rules[].http.effects.sandboxToken",
	}
	want := slices.DeleteFunc(slices.Clone(marked), func(n string) bool { return slices.Contains(unreachable, n) })
	if got := slices.Sorted(slices.Values(v1alpha1.SchemaCanaryNodes)); !slices.Equal(got, want) {
		t.Errorf("v1alpha1.SchemaCanaryNodes = %v\nwant every marked node but the unreachable %v", got, want)
	}
	canariesChecked(t, policyschema.Egress, v1alpha1.SchemaCanaryNodes)
}

// TestIngressCRDNonPruning is TestCRDNonPruning for IngressPolicy: every
// object node is marked, and every one carries the canary.
func TestIngressCRDNonPruning(t *testing.T) {
	marked, unmarked := objectNodes(t, "../../deploy/charts/boxe/crds/boxe.samueltorres.github.io_ingresspolicies.yaml")
	if len(unmarked) > 0 {
		t.Errorf("IngressPolicy spec object nodes without the preserve marker: %v; run make generate", unmarked)
	}
	if got := slices.Sorted(slices.Values(v1alpha1.IngressSchemaCanaryNodes)); !slices.Equal(got, marked) {
		t.Errorf("v1alpha1.IngressSchemaCanaryNodes = %v\nwant every marked node %v", got, marked)
	}
	canariesChecked(t, policyschema.Ingress, v1alpha1.IngressSchemaCanaryNodes)
}

func canariesChecked(t *testing.T, s *policyschema.Schema, nodes []string) {
	t.Helper()
	if err := s.CheckSentinel(s.Sentinel()); err != nil {
		t.Fatalf("the %s sentinel fails its own check: %v", s.Kind, err)
	}
	for _, n := range nodes {
		u := s.Sentinel()
		policyschema.PruneField(u.Object, n+"."+v1alpha1.SchemaCanaryField)
		if !errors.Is(s.CheckSentinel(u), s.Err) {
			t.Errorf("%s: the sentinel's canary at %s pruned, and the check still passes", s.Kind, n)
		}
	}
	// A sentinel as an older install wrote it, with no canary at all, is
	// what a pruning API server serves: refused.
	u := s.Sentinel()
	for _, n := range nodes {
		policyschema.PruneField(u.Object, n+"."+v1alpha1.SchemaCanaryField)
	}
	if !errors.Is(s.CheckSentinel(u), s.Err) {
		t.Errorf("%s: a sentinel without canaries passes the check", s.Kind)
	}
}

// TestOtherCRDsPrune: D82 covers the two policy kinds only. Sandbox and
// SandboxClass are shaped so that a pruned field allows less
// (docs/dev/architecture.md section 7), and keep refusing unknown fields at
// the API server.
func TestOtherCRDsPrune(t *testing.T) {
	for _, f := range []string{
		"../../deploy/charts/boxe/crds/boxe.samueltorres.github.io_sandboxes.yaml",
		"../../deploy/charts/boxe/crds/boxe.samueltorres.github.io_sandboxclasses.yaml",
	} {
		if marked, _ := objectNodes(t, f); len(marked) > 0 {
			t.Errorf("%s: spec nodes keep unknown fields: %v", f, marked)
		}
	}
}
