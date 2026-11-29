package v1alpha1_test

import (
	"errors"
	"os"
	"reflect"
	"slices"
	"testing"

	"sigs.k8s.io/yaml"

	"github.com/samueltorres/boxe/api/v1alpha1"
	"github.com/samueltorres/boxe/internal/ingresspolicy"
	"github.com/samueltorres/boxe/internal/policyschema"
)

// ingressCRDSpecFields is every field of the generated IngressPolicy spec
// schema.
func ingressCRDSpecFields(t *testing.T) []string {
	t.Helper()
	b, err := os.ReadFile("../../deploy/crd/boxe.samueltorres.github.io_ingresspolicies.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var crd struct {
		Metadata struct {
			Name string `json:"name"`
		} `json:"metadata"`
		Spec struct {
			Versions []struct {
				Name   string `json:"name"`
				Schema struct {
					OpenAPIV3Schema schemaNode `json:"openAPIV3Schema"`
				} `json:"schema"`
			} `json:"versions"`
		} `json:"spec"`
	}
	if err := yaml.Unmarshal(b, &crd); err != nil {
		t.Fatal(err)
	}
	if crd.Metadata.Name != v1alpha1.IngressPolicyCRDName {
		t.Fatalf("CRD name %q, want %q", crd.Metadata.Name, v1alpha1.IngressPolicyCRDName)
	}
	if len(crd.Spec.Versions) != 1 || crd.Spec.Versions[0].Name != "v1alpha1" {
		t.Fatalf("want exactly the v1alpha1 version, got %d", len(crd.Spec.Versions))
	}
	spec, ok := crd.Spec.Versions[0].Schema.OpenAPIV3Schema.Properties["spec"]
	if !ok {
		t.Fatal("schema has no spec")
	}
	var fields []string
	var walk func(path string, n schemaNode)
	walk = func(path string, n schemaNode) {
		if n.Items != nil {
			walk(path+"[]", *n.Items)
			return
		}
		for k, c := range n.Properties {
			fields = append(fields, path+"."+k)
			walk(path+"."+k, c)
		}
	}
	walk("spec", spec)
	slices.Sort(fields)
	return fields
}

// TestIngressSentinelFields (P5.6): the IngressPolicy sentinel checks every
// field of the CRD's spec schema, sets each, and its check refuses it with
// any one of them pruned. A field added to the API fails here until it is
// added to v1alpha1.IngressSentinelFields and to the sentinel.
func TestIngressSentinelFields(t *testing.T) {
	fields := ingressCRDSpecFields(t)
	if got := slices.Sorted(slices.Values(v1alpha1.IngressSentinelFields)); !slices.Equal(got, fields) {
		t.Errorf("v1alpha1.IngressSentinelFields = %v\nwant every CRD spec field %v", got, fields)
	}
	if err := policyschema.Ingress.CheckSentinel(policyschema.Ingress.Sentinel()); err != nil {
		t.Errorf("the sentinel fails its own check: %v", err)
	}
	for _, f := range fields {
		s := policyschema.Ingress.Sentinel()
		policyschema.PruneField(s.Object, f)
		if !errors.Is(policyschema.Ingress.CheckSentinel(s), policyschema.ErrIngressSentinel) {
			t.Errorf("IngressSchemaSentinel does not set %s: the LIST gate would not see it pruned", f)
		}
	}
	if err := policyschema.Ingress.CheckSentinel(nil); !errors.Is(err, policyschema.ErrIngressSentinel) {
		t.Errorf("a missing sentinel: %v", err)
	}
}

// TestIngressSentinelIsNoPolicy: the sentinel is a valid IngressPolicy (the
// gateway would not mark its namespace's denials PolicyInvalid) that
// selects no Sandbox, whatever its labels.
func TestIngressSentinelIsNoPolicy(t *testing.T) {
	p := v1alpha1.IngressSchemaSentinel()
	if err := ingresspolicy.Validate(p); err != nil {
		t.Fatalf("the sentinel is not a valid IngressPolicy: %v", err)
	}
	for _, l := range []map[string]string{nil, {v1alpha1.IngressSchemaSentinelLabel: "never"}, {v1alpha1.IngressSchemaSentinelLabel: ""}, {"boxe.dev/profile": "x"}} {
		if sel, _ := ingresspolicy.Select([]*v1alpha1.IngressPolicy{p}, p.Namespace, l); len(sel) != 0 {
			t.Errorf("the sentinel selects a Sandbox labelled %v", l)
		}
	}
}

// TestIngressSentinelManifest holds the install manifest of the sentinel to
// v1alpha1.IngressSchemaSentinel (make generate writes it).
func TestIngressSentinelManifest(t *testing.T) {
	b, err := os.ReadFile("../../deploy/boxe/ingress-schema-sentinel.yaml")
	if err != nil {
		t.Fatal(err)
	}
	got := &v1alpha1.IngressPolicy{}
	if err := yaml.UnmarshalStrict(b, got); err != nil {
		t.Fatal(err)
	}
	if want := v1alpha1.IngressSchemaSentinel(); !reflect.DeepEqual(got, want) {
		t.Errorf("deploy/boxe/ingress-schema-sentinel.yaml differs from v1alpha1.IngressSchemaSentinel: run make generate\ngot  %+v\nwant %+v", got, want)
	}
}
