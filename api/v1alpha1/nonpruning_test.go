package v1alpha1_test

import (
	"os"
	"slices"
	"testing"

	"sigs.k8s.io/yaml"
)

// fullNode is a schema node with what the non-pruning tests look at.
type fullNode struct {
	Type                 string              `json:"type"`
	Properties           map[string]fullNode `json:"properties"`
	Items                *fullNode           `json:"items"`
	AdditionalProperties *fullNode           `json:"additionalProperties"`
	Preserve             *bool               `json:"x-kubernetes-preserve-unknown-fields"`
}

// objectNodes reads a CRD and returns the object nodes of its spec schema,
// "spec" included, in the path syntax spec.rules[].https, split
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

// TestCRDNonPruning: every object node of the policy CRDs' spec schemas
// carries x-kubernetes-preserve-unknown-fields (hack/crd-preserve), so a
// field the schema does not know is kept and the components reject the
// policy as Invalid.
func TestCRDNonPruning(t *testing.T) {
	for _, f := range []string{
		"../../deploy/charts/boxe/crds/boxe.boxeai.github.io_egresspolicies.yaml",
		"../../deploy/charts/boxe/crds/boxe.boxeai.github.io_ingresspolicies.yaml",
	} {
		if _, unmarked := objectNodes(t, f); len(unmarked) > 0 {
			t.Errorf("%s: spec object nodes without the preserve marker: %v; run make generate", f, unmarked)
		}
	}
}

// TestOtherCRDsPrune: only the two policy kinds are non-pruning. Sandbox and
// SandboxClass are shaped so that a pruned field allows less
// (docs/dev/design-decisions.md), and keep refusing unknown fields at the
// API server.
func TestOtherCRDsPrune(t *testing.T) {
	for _, f := range []string{
		"../../deploy/charts/boxe/crds/boxe.boxeai.github.io_sandboxes.yaml",
		"../../deploy/charts/boxe/crds/boxe.boxeai.github.io_sandboxclasses.yaml",
	} {
		if marked, _ := objectNodes(t, f); len(marked) > 0 {
			t.Errorf("%s: spec nodes keep unknown fields: %v", f, marked)
		}
	}
}
