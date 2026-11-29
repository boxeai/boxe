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
// SchemaRevision bumped to match; and see docs/architecture.md section 5: such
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
	// absent: rules that disagree on a credential stop conflicting (D51)
	"spec.rules[].http.credential":                        {3, true},
	"spec.rules[].http.credential.header":                 {3, false},
	"spec.rules[].http.credential.header.name":            {3, false},
	"spec.rules[].http.credential.header.prefix":          {3, false},
	"spec.rules[].http.credential.header.secretRef":       {3, false},
	"spec.rules[].http.credential.header.secretRef.name":  {3, false},
	"spec.rules[].http.credential.header.secretRef.key":   {3, false},
	"spec.rules[].http.allowCleartextCredential":          {3, false}, // absent: a credential is refused
	"spec.rules[].https.credential":                       {3, true},
	"spec.rules[].https.credential.header":                {3, false},
	"spec.rules[].https.credential.header.name":           {3, false},
	"spec.rules[].https.credential.header.prefix":         {3, false},
	"spec.rules[].https.credential.header.secretRef":      {3, false},
	"spec.rules[].https.credential.header.secretRef.name": {3, false},
	"spec.rules[].https.credential.header.secretRef.key":  {3, false},
	// DECISION(P3.4): counted as widening (see SchemaRevision), so the
	// gateway decides nothing on a CRD that would prune it. On http rules
	// it is not (P2.G): the CRD refuses awsSigV4 there ("awsSigV4 is for
	// https rules only") and the compiler rejects it, so no stored http rule
	// carries one, and pruned it leaves an empty credential, which is
	// rejected too. The sentinel cannot set it there either.
	"spec.rules[].http.credential.awsSigV4":                   {4, false},
	"spec.rules[].http.credential.awsSigV4.roleArn":           {4, false},
	"spec.rules[].http.credential.awsSigV4.secretRef":         {4, false},
	"spec.rules[].http.credential.awsSigV4.secretRef.name":    {4, false},
	"spec.rules[].http.credential.awsSigV4.endpoint":          {4, false}, // absent: the hostname is checked, which allows less
	"spec.rules[].http.credential.awsSigV4.endpoint.region":   {4, false},
	"spec.rules[].http.credential.awsSigV4.endpoint.service":  {4, false},
	"spec.rules[].https.credential.awsSigV4":                  {4, true},
	"spec.rules[].https.credential.awsSigV4.roleArn":          {4, false},
	"spec.rules[].https.credential.awsSigV4.secretRef":        {4, false},
	"spec.rules[].https.credential.awsSigV4.secretRef.name":   {4, false},
	"spec.rules[].https.credential.awsSigV4.endpoint":         {4, false},
	"spec.rules[].https.credential.awsSigV4.endpoint.region":  {4, false},
	"spec.rules[].https.credential.awsSigV4.endpoint.service": {4, false},
	// P4.6, widening as revision 4 (pruned, a sandboxToken rule arrives as
	// an empty credential). Not on http rules, as awsSigV4 above: the CRD
	// refuses it there ("sandboxToken is for https rules only"), so no
	// stored http rule carries one and the sentinel cannot set it.
	"spec.rules[].http.credential.sandboxToken":           {5, false},
	"spec.rules[].http.credential.sandboxToken.audience":  {5, false},
	"spec.rules[].https.credential.sandboxToken":          {5, true},
	"spec.rules[].https.credential.sandboxToken.audience": {5, false},
}

func crdSpecFields(t *testing.T) (fields []string, annotation string) {
	t.Helper()
	b, err := os.ReadFile("../../deploy/crd/boxe.samueltorres.github.io_egresspolicies.yaml")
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
	if newestWidening != v1alpha1.SchemaRevision {
		t.Errorf("SchemaRevision is %d but the newest field whose absence allows more is revision %d: a revision is bumped only for such a field", v1alpha1.SchemaRevision, newestWidening)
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
// v1alpha1.SchemaSentinel (make generate writes it).
func TestSentinelManifest(t *testing.T) {
	b, err := os.ReadFile("../../deploy/boxe/schema-sentinel.yaml")
	if err != nil {
		t.Fatal(err)
	}
	got := &v1alpha1.EgressPolicy{}
	if err := yaml.UnmarshalStrict(b, got); err != nil {
		t.Fatal(err)
	}
	if want := v1alpha1.SchemaSentinel(); !reflect.DeepEqual(got, want) {
		t.Errorf("deploy/boxe/schema-sentinel.yaml differs from v1alpha1.SchemaSentinel: run make generate\ngot  %+v\nwant %+v", got, want)
	}
}
