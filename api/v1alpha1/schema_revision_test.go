package v1alpha1_test

import (
	"errors"
	"os"
	"reflect"
	"slices"
	"strconv"
	"testing"

	"sigs.k8s.io/yaml"

	"github.com/samueltorres/boxe/api/v1alpha1"
	"github.com/samueltorres/boxe/internal/policyschema"
)

// specField is one field of the EgressPolicy spec schema: the revision that
// added it, and whether its absence allows more (an API server with an older
// CRD prunes it, and the policy then allows more than was written).
type specField struct {
	rev    int
	widens bool
}

// specFields lists every field of the generated EgressPolicy spec schema.
// Adding a field to the API fails TestSchemaRevision until it is listed
// here. If its absence allows more, set widens and give it a new revision,
// SchemaRevision bumped to match; and see docs/dev/architecture.md section 7: such
// a field belongs in a new API version, never in a released one.
var specFields = map[string]specField{
	"spec.enforcementMode":                             {1, false}, // absent: Enforce
	"spec.rules":                                       {1, false}, // required
	"spec.rules[].http":                                {1, false}, // exactly one kind
	"spec.rules[].http.hosts":                          {1, false},
	"spec.rules[].http.ports":                          {1, false}, // absent: 80
	"spec.rules[].https":                               {1, false},
	"spec.rules[].https.hosts":                         {1, false},
	"spec.rules[].https.ports":                         {1, false}, // absent: 443
	"spec.rules[].tlsPassthrough":                      {1, false},
	"spec.rules[].tlsPassthrough.hosts":                {1, false},
	"spec.rules[].tlsPassthrough.ports":                {1, false}, // required
	"spec.sandboxSelector":                             {1, false}, // required
	"spec.sandboxSelector.matchExpressions":            {1, true},  // absent: selects more Sandboxes
	"spec.sandboxSelector.matchExpressions[].key":      {1, false},
	"spec.sandboxSelector.matchExpressions[].operator": {1, false},
	"spec.sandboxSelector.matchExpressions[].values":   {1, false},
	"spec.sandboxSelector.matchLabels":                 {1, true}, // absent: selects more Sandboxes
	"spec.rules[].http.routes":                         {2, true}, // absent: any request
	"spec.rules[].http.routes[].methods":               {2, false},
	"spec.rules[].http.routes[].paths":                 {2, true}, // absent: any path
	"spec.rules[].http.routes[].caseInsensitive":       {2, false},
	"spec.rules[].https.routes":                        {2, true},
	"spec.rules[].https.routes[].methods":              {2, false},
	"spec.rules[].https.routes[].paths":                {2, true},
	"spec.rules[].https.routes[].caseInsensitive":      {2, false},
	"spec.rules[].http.allowCleartextCredential":       {3, false}, // absent: effects are refused
	// Revision 6 (P5.9, D95): effects replaced credential in place. effects
	// is widening as credential was (D51: pruned, rules that disagree on
	// effects stop conflicting). Each union member is counted widening as
	// P3.4 counted awsSigV4: pruned, it leaves an empty union, which the
	// compiler rejects, and a gateway built for it must not decide on a CRD
	// that cannot hold it. resignAwsSigV4 and sandboxToken on http rules are
	// not (P2.G): the CRD refuses them there and the compiler rejects them,
	// so no stored http rule carries one, and the sentinel cannot set them.
	"spec.rules[].http.effects":                                                {6, true},
	"spec.rules[].http.effects.replaceHeaders":                                 {6, true},
	"spec.rules[].http.effects.replaceHeaders[].header":                        {6, false},
	"spec.rules[].http.effects.replaceHeaders[].prefix":                        {6, false},
	"spec.rules[].http.effects.replaceHeaders[].credentialUri":                 {6, true},
	"spec.rules[].http.effects.replaceHeaders[].sandboxJwt":                    {6, true},
	"spec.rules[].http.effects.replaceHeaders[].sandboxJwt.audiences":          {6, false}, // required
	"spec.rules[].http.effects.replaceHeaders[].sandboxJwt.expirationSeconds":  {6, false}, // required
	"spec.rules[].http.effects.resignAwsSigV4":                                 {6, false},
	"spec.rules[].http.effects.resignAwsSigV4.credentialUri":                   {6, false},
	"spec.rules[].http.effects.resignAwsSigV4.endpoint":                        {6, false}, // absent: the hostname is checked, which allows less
	"spec.rules[].http.effects.resignAwsSigV4.endpoint.region":                 {6, false},
	"spec.rules[].http.effects.resignAwsSigV4.endpoint.service":                {6, false},
	"spec.rules[].http.effects.sandboxToken":                                   {6, false},
	"spec.rules[].http.effects.sandboxToken.audience":                          {6, false},
	"spec.rules[].https.effects":                                               {6, true},
	"spec.rules[].https.effects.replaceHeaders":                                {6, true},
	"spec.rules[].https.effects.replaceHeaders[].header":                       {6, false},
	"spec.rules[].https.effects.replaceHeaders[].prefix":                       {6, false},
	"spec.rules[].https.effects.replaceHeaders[].credentialUri":                {6, true},
	"spec.rules[].https.effects.replaceHeaders[].sandboxJwt":                   {6, true},
	"spec.rules[].https.effects.replaceHeaders[].sandboxJwt.audiences":         {6, false},
	"spec.rules[].https.effects.replaceHeaders[].sandboxJwt.expirationSeconds": {6, false},
	"spec.rules[].https.effects.resignAwsSigV4":                                {6, true},
	"spec.rules[].https.effects.resignAwsSigV4.credentialUri":                  {6, false}, // required
	"spec.rules[].https.effects.resignAwsSigV4.endpoint":                       {6, false},
	"spec.rules[].https.effects.resignAwsSigV4.endpoint.region":                {6, false},
	"spec.rules[].https.effects.resignAwsSigV4.endpoint.service":               {6, false},
	"spec.rules[].https.effects.sandboxToken":                                  {6, true},
	"spec.rules[].https.effects.sandboxToken.audience":                         {6, false},
}

func crdSpecFields(t *testing.T) (fields []string, annotation string) {
	t.Helper()
	b, err := os.ReadFile("../../deploy/charts/boxe/crds/boxe.samueltorres.github.io_egresspolicies.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var crd struct {
		Metadata struct {
			Name        string            `json:"name"`
			Annotations map[string]string `json:"annotations"`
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
	if crd.Metadata.Name != v1alpha1.EgressPolicyCRDName {
		t.Fatalf("CRD name %q, want %q", crd.Metadata.Name, v1alpha1.EgressPolicyCRDName)
	}
	if len(crd.Spec.Versions) != 1 || crd.Spec.Versions[0].Name != "v1alpha1" {
		t.Fatalf("want exactly the v1alpha1 version, got %d", len(crd.Spec.Versions))
	}
	spec, ok := crd.Spec.Versions[0].Schema.OpenAPIV3Schema.Properties["spec"]
	if !ok {
		t.Fatal("schema has no spec")
	}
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
	return fields, crd.Metadata.Annotations[v1alpha1.SchemaRevisionAnnotation]
}

type schemaNode struct {
	Properties map[string]schemaNode `json:"properties"`
	Items      *schemaNode           `json:"items"`
}

// TestSchemaRevision holds the CRD's schema-revision annotation to
// SchemaRevision, and SchemaRevision to the newest field whose absence
// allows more.
func TestSchemaRevision(t *testing.T) {
	fields, annotation := crdSpecFields(t)
	if annotation != strconv.Itoa(v1alpha1.SchemaRevision) {
		t.Errorf("CRD annotation %s = %q, want %d; run make generate", v1alpha1.SchemaRevisionAnnotation, annotation, v1alpha1.SchemaRevision)
	}
	newestWidening := 0
	for _, f := range fields {
		sf, ok := specFields[f]
		if !ok {
			t.Errorf("CRD field %s is not in specFields: list it with the revision that adds it; if its absence allows more, mark it widens and bump SchemaRevision", f)
			continue
		}
		if sf.rev < 1 || sf.rev > v1alpha1.SchemaRevision {
			t.Errorf("%s: revision %d outside 1..%d", f, sf.rev, v1alpha1.SchemaRevision)
		}
		if sf.widens {
			newestWidening = max(newestWidening, sf.rev)
		}
	}
	for f := range specFields {
		if !slices.Contains(fields, f) {
			t.Errorf("specFields lists %s, which the CRD does not have", f)
		}
	}
	// Revision 7 (D82) added no field: it made the schema non-pruning.
	if want := max(newestWidening, v1alpha1.NonPruningSchemaRevision); v1alpha1.SchemaRevision != want {
		t.Errorf("SchemaRevision is %d but the newest field whose absence allows more is revision %d, and the non-pruning schema %d: a revision is bumped only for such a field",
			v1alpha1.SchemaRevision, newestWidening, v1alpha1.NonPruningSchemaRevision)
	}

	// The schema sentinel (D80) checks exactly the widening fields, and
	// sets each: the LIST gate refuses it with any one of them pruned.
	var widening []string
	for f, sf := range specFields {
		if sf.widens {
			widening = append(widening, f)
		}
	}
	slices.Sort(widening)
	if got := slices.Sorted(slices.Values(v1alpha1.WideningFields)); !slices.Equal(got, widening) {
		t.Errorf("v1alpha1.WideningFields = %v, want the golden widening fields %v", got, widening)
	}
	if err := policyschema.CheckSentinel(policyschema.Sentinel()); err != nil {
		t.Errorf("the sentinel fails its own check: %v", err)
	}
	for _, f := range widening {
		s := policyschema.Sentinel()
		policyschema.PruneField(s.Object, f)
		if !errors.Is(policyschema.CheckSentinel(s), policyschema.ErrSentinel) {
			t.Errorf("SchemaSentinel does not set %s: the LIST gate would not see it pruned", f)
		}
	}
}

// TestSentinelManifest holds the install manifest of the sentinel to
// policyschema.Egress.Sentinel, v1alpha1.SchemaSentinel with its canaries
// (make generate writes it).
func TestSentinelManifest(t *testing.T) {
	sentinelManifestMatches(t, "../../deploy/charts/boxe/templates/schema-sentinel.yaml", policyschema.Egress)
}

// sentinelManifestMatches holds an install manifest to s's sentinel, as
// hack/schema-sentinel writes it.
func sentinelManifestMatches(t *testing.T, file string, s *policyschema.Schema) {
	t.Helper()
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := yaml.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	want := s.Sentinel().Object
	delete(want, "status")
	delete(want["metadata"].(map[string]any), "creationTimestamp")
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%s differs from the %s sentinel: run make generate\ngot  %v\nwant %v", file, s.Kind, got, want)
	}
}
