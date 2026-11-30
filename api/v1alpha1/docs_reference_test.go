package v1alpha1_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
)

// docsReferencePages maps each CRD to the reference page that documents it.
var docsReferencePages = []struct {
	crd, page string
}{
	{"../../deploy/crd/boxe.samueltorres.github.io_egresspolicies.yaml", "../../docs/reference/egresspolicy.md"},
	{"../../deploy/crd/boxe.samueltorres.github.io_ingresspolicies.yaml", "../../docs/reference/ingresspolicy.md"},
	{"../../deploy/crd/boxe.samueltorres.github.io_sandboxes.yaml", "../../docs/reference/sandbox.md"},
	{"../../deploy/crd/boxe.samueltorres.github.io_sandboxclasses.yaml", "../../docs/reference/sandboxclass.md"},
	{"../../deploy/crd/boxe.samueltorres.github.io_credentialproviders.yaml", "../../docs/reference/credential-providers.md"},
	{"../../deploy/crd/boxe.samueltorres.github.io_credentialgrants.yaml", "../../docs/reference/credential-providers.md"},
}

// TestDocsReference holds every API reference page to its CRD: each field
// under spec and status must appear in the page as its path in code font,
// written as the schema golden tests write it ("[]" is every item of a
// list), for example `spec.rules[].https.routes[].methods`. The fields of
// a metav1.Condition (under status.conditions[]) are not listed: the page
// documents status.conditions and its types and reasons. The schema
// sentinel's canary is not a field of the API and is not in the CRD.
func TestDocsReference(t *testing.T) {
	for _, p := range docsReferencePages {
		t.Run(filepath.Base(p.page), func(t *testing.T) {
			page, err := os.ReadFile(p.page)
			if err != nil {
				t.Fatalf("reading the reference page: %v", err)
			}
			for _, f := range crdFieldPaths(t, p.crd) {
				if !strings.Contains(string(page), "`"+f+"`") {
					t.Errorf("%s does not document field %s: add a row for `%s` to its field tables", p.page, f, f)
				}
			}
		})
	}
}

// crdFieldPaths returns the path of every field under spec and status in
// the CRD's only version, sorted.
func crdFieldPaths(t *testing.T, file string) []string {
	t.Helper()
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var crd struct {
		Spec struct {
			Versions []struct {
				Schema struct {
					OpenAPIV3Schema schemaNode `json:"openAPIV3Schema"`
				} `json:"schema"`
			} `json:"versions"`
		} `json:"spec"`
	}
	if err := yaml.Unmarshal(b, &crd); err != nil {
		t.Fatal(err)
	}
	if len(crd.Spec.Versions) != 1 {
		t.Fatalf("%s: want exactly one version, got %d", file, len(crd.Spec.Versions))
	}
	root := crd.Spec.Versions[0].Schema.OpenAPIV3Schema
	var fields []string
	var walk func(path string, n schemaNode)
	walk = func(path string, n schemaNode) {
		if path == "status.conditions[]" {
			return
		}
		if n.Items != nil {
			walk(path+"[]", *n.Items)
			return
		}
		for k, c := range n.Properties {
			fields = append(fields, path+"."+k)
			walk(path+"."+k, c)
		}
	}
	for _, top := range []string{"spec", "status"} {
		n, ok := root.Properties[top]
		if !ok {
			t.Fatalf("%s: schema has no %s", file, top)
		}
		fields = append(fields, top)
		walk(top, n)
	}
	slices.Sort(fields)
	return fields
}
