package v1alpha1_test

import (
	"bytes"
	"context"
	"os"
	"slices"
	"sort"
	"strings"
	"testing"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	utilyaml "k8s.io/apimachinery/pkg/util/yaml"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/yaml"

	"github.com/samueltorres/boxe/api/v1alpha1"
	"github.com/samueltorres/boxe/deploy/crd"
)

func sandboxCRD(t *testing.T) *apiextensionsv1.CustomResourceDefinition {
	t.Helper()
	var c apiextensionsv1.CustomResourceDefinition
	if err := yaml.UnmarshalStrict(crd.Sandboxes, &c); err != nil {
		t.Fatal(err)
	}
	if c.Name != "sandboxes."+v1alpha1.GroupVersion.Group || len(c.Spec.Versions) != 1 || c.Spec.Versions[0].Name != v1alpha1.GroupVersion.Version {
		t.Fatalf("unexpected CRD %s with %d versions", c.Name, len(c.Spec.Versions))
	}
	return &c
}

// TestSandboxCRDNames holds the kind's names to D106: kind Sandbox, plural
// sandboxes, shortName box, category boxe, and no short name or category
// that agent-sandbox's kinds use (read from the manifest this repo
// installs, plus the names D106 lists).
func TestSandboxCRDNames(t *testing.T) {
	c := sandboxCRD(t)
	n := c.Spec.Names
	if n.Kind != "Sandbox" || n.Plural != "sandboxes" || n.Singular != "sandbox" || n.ListKind != "SandboxList" {
		t.Fatalf("names %+v", n)
	}
	if !slices.Equal(n.ShortNames, []string{"box"}) || !slices.Equal(n.Categories, []string{"boxe"}) {
		t.Fatalf("shortNames %v, categories %v; want [box] and [boxe] (D106)", n.ShortNames, n.Categories)
	}
	if c.Spec.Scope != apiextensionsv1.NamespaceScoped {
		t.Fatalf("scope %s", c.Spec.Scope)
	}
	taken := map[string]string{"sandbox": "D106", "sandboxclaim": "D106", "sandboxtemplate": "D106", "swp": "D106"}
	b, err := os.ReadFile("../../deploy/agent-sandbox/sandbox-with-extensions.yaml")
	if err != nil {
		t.Fatal(err)
	}
	dec := utilyaml.NewYAMLOrJSONDecoder(bytes.NewReader(b), 4096)
	found := 0
	for {
		var u unstructured.Unstructured
		if err := dec.Decode(&u.Object); err != nil {
			break
		}
		if u.GetKind() != "CustomResourceDefinition" {
			continue
		}
		var other apiextensionsv1.CustomResourceDefinition
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(u.Object, &other); err != nil {
			t.Fatal(err)
		}
		found++
		for _, s := range other.Spec.Names.ShortNames {
			taken[s] = other.Name
		}
		for _, s := range other.Spec.Names.Categories {
			taken["category "+s] = other.Name
		}
	}
	if found < 4 {
		t.Fatalf("read %d agent-sandbox CRDs, want at least 4", found)
	}
	for _, s := range n.ShortNames {
		if by, ok := taken[s]; ok {
			t.Errorf("shortName %q is agent-sandbox's (%s)", s, by)
		}
	}
	for _, s := range n.Categories {
		if by, ok := taken["category "+s]; ok {
			t.Errorf("category %q is agent-sandbox's (%s)", s, by)
		}
	}
}

// sandboxSpecFields is every field of the Sandbox's spec, with why its absence
// allows less (ADR 0008's rule). A field added to the spec fails
// TestSandboxSchemaNoWidening until it is listed here, with a reason, and is
// required.
var sandboxSpecFields = map[string]string{
	"spec.template": "required: without a template there is no claim",
}

// TestSandboxSchemaNoWidening holds the whole Sandbox schema to ADR 0008's
// rule that no field's absence allows more:
//
//   - the top level is apiVersion, kind, metadata, spec and status, and spec
//     is required;
//   - every spec field is listed in sandboxSpecFields and required, and nothing in
//     spec keeps unknown fields or takes free-form maps, so a spec cannot
//     carry labels, annotations, a policy or anything that is not listed;
//   - status is a subresource, so the writer of a Sandbox cannot set it, and
//     it is reporting only: nothing in boxe enforces on it (the gateways and
//     boxe-node never read the boxe Sandbox at all).
func TestSandboxSchemaNoWidening(t *testing.T) {
	c := sandboxCRD(t)
	v := c.Spec.Versions[0]
	if v.Subresources == nil || v.Subresources.Status == nil {
		t.Fatal("status is not a subresource")
	}
	root := v.Schema.OpenAPIV3Schema
	var top []string
	for k := range root.Properties {
		top = append(top, k)
	}
	sort.Strings(top)
	if !slices.Equal(top, []string{"apiVersion", "kind", "metadata", "spec", "status"}) {
		t.Fatalf("top-level fields %v", top)
	}
	if !slices.Contains(root.Required, "spec") {
		t.Fatal("spec is not required")
	}
	if root.XPreserveUnknownFields != nil && *root.XPreserveUnknownFields {
		t.Fatal("the top level keeps unknown fields")
	}
	var seen []string
	var walk func(path string, s apiextensionsv1.JSONSchemaProps)
	walk = func(path string, s apiextensionsv1.JSONSchemaProps) {
		if s.XPreserveUnknownFields != nil && *s.XPreserveUnknownFields {
			t.Errorf("%s keeps unknown fields", path)
		}
		if s.AdditionalProperties != nil {
			t.Errorf("%s is a free-form map", path)
		}
		if s.XEmbeddedResource || s.XIntOrString || len(s.AnyOf) > 0 || len(s.OneOf) > 0 || len(s.AllOf) > 0 {
			t.Errorf("%s is not a plain typed field", path)
		}
		if s.Items != nil {
			t.Errorf("%s is a list; lists need a decision on what an empty one allows", path)
		}
		if s.Default != nil {
			t.Errorf("%s has a default", path)
		}
		for name, p := range s.Properties {
			fp := path + "." + name
			seen = append(seen, fp)
			if _, ok := sandboxSpecFields[fp]; !ok {
				t.Errorf("%s is not in sandboxSpecFields: say why its absence allows less, and require it", fp)
			}
			if !slices.Contains(s.Required, name) {
				t.Errorf("%s is optional: its absence must not allow more, so every spec field is required", fp)
			}
			walk(fp, p)
		}
	}
	spec := root.Properties["spec"]
	if spec.Type != "object" {
		t.Fatalf("spec type %q", spec.Type)
	}
	walk("spec", spec)
	for fp := range sandboxSpecFields {
		if !slices.Contains(seen, fp) {
			t.Errorf("sandboxSpecFields lists %s, which the schema does not have", fp)
		}
	}
	for _, forbidden := range []string{"labels", "annotations", "policy", "policies", "sandboxSelector", "podTemplate", "additionalPodMetadata", "env", "lifecycle"} {
		for _, fp := range seen {
			if strings.EqualFold(fp[strings.LastIndexByte(fp, '.')+1:], forbidden) {
				t.Errorf("spec field %s could set %s", fp, forbidden)
			}
		}
	}
	// Status: types only, never a free-form map except the reported labels.
	var statusWalk func(path string, s apiextensionsv1.JSONSchemaProps)
	statusWalk = func(path string, s apiextensionsv1.JSONSchemaProps) {
		if s.XPreserveUnknownFields != nil && *s.XPreserveUnknownFields {
			t.Errorf("%s keeps unknown fields", path)
		}
		for name, p := range s.Properties {
			statusWalk(path+"."+name, p)
		}
		if s.Items != nil && s.Items.Schema != nil {
			statusWalk(path+"[]", *s.Items.Schema)
		}
	}
	statusWalk("status", root.Properties["status"])
}

// TestSandboxCRDSchema applies the CRD to a real kube-apiserver: the name is
// a DNS label of at most 63 characters, the template is required and
// well-formed, the spec has no field for labels, annotations or a policy
// (strict field validation refuses them as unknown), and it cannot change.
func TestSandboxCRDSchema(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a kube-apiserver")
	}
	env := &envtest.Environment{CRDDirectoryPaths: []string{"../../deploy/crd"}, ErrorIfCRDPathMissing: true}
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		dir, err := envtest.SetupEnvtestDefaultBinaryAssetsDirectory()
		if err != nil {
			t.Fatal(err)
		}
		env.BinaryAssetsDirectory, env.DownloadBinaryAssets, env.DownloadBinaryAssetsVersion = dir, true, "v"+envtestVersion
	}
	cfg, err := env.Start()
	if err != nil {
		t.Fatalf("starting envtest: %v", err)
	}
	t.Cleanup(func() { _ = env.Stop() })
	c, err := client.New(cfg, client.Options{})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	create := func(name, spec string) error {
		u := &unstructured.Unstructured{}
		if err := yaml.Unmarshal([]byte("apiVersion: boxe.samueltorres.github.io/v1alpha1\nkind: Sandbox\nmetadata: {name: \""+name+"\", namespace: default}\nspec: "+spec), &u.Object); err != nil {
			t.Fatal(err)
		}
		return c.Create(ctx, u, client.FieldValidation("Strict"))
	}
	long := strings.Repeat("a", 64)
	cases := []struct {
		name, obj, spec, reject string
	}{
		{name: "ok", obj: "ok", spec: "{template: coding}"},
		{name: "63 characters", obj: strings.Repeat("b", 63), spec: "{template: coding}"},
		{name: "64 characters", obj: long, spec: "{template: coding}", reject: "at most 63 characters"},
		{name: "dotted name", obj: "a.b", spec: "{template: coding}", reject: "a DNS label"},
		{name: "no template", obj: "nt", spec: "{}", reject: "spec.template: Required value"},
		{name: "empty template", obj: "et", spec: "{template: ''}", reject: "spec.template"},
		{name: "bad template", obj: "bt", spec: "{template: 'A B'}", reject: "spec.template"},
		{name: "labels", obj: "l", spec: "{template: coding, labels: {boxe.dev/profile: x}}", reject: `unknown field "spec.labels"`},
		{name: "annotations", obj: "a", spec: "{template: coding, annotations: {boxe.dev/creator: x}}", reject: `unknown field "spec.annotations"`},
		{name: "policy", obj: "p", spec: "{template: coding, policy: x}", reject: `unknown field "spec.policy"`},
		{name: "pod metadata", obj: "pm", spec: "{template: coding, additionalPodMetadata: {labels: {boxe.dev/profile: x}}}", reject: `unknown field "spec.additionalPodMetadata"`},
		{name: "lifetime", obj: "lt", spec: "{template: coding, lifecycle: {shutdownTime: '2030-01-01T00:00:00Z'}}", reject: `unknown field "spec.lifecycle"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := create(tc.obj, tc.spec)
			switch {
			case tc.reject == "" && err != nil:
				t.Fatalf("refused: %v", err)
			case tc.reject != "" && err == nil:
				t.Fatalf("accepted, want %q", tc.reject)
			case tc.reject != "" && !strings.Contains(err.Error(), tc.reject):
				t.Fatalf("refused with %v, want %q", err, tc.reject)
			}
		})
	}
	t.Run("spec is immutable", func(t *testing.T) {
		u := &unstructured.Unstructured{}
		u.SetAPIVersion(v1alpha1.GroupVersion.String())
		u.SetKind("Sandbox")
		if err := c.Get(ctx, client.ObjectKey{Namespace: "default", Name: "ok"}, u); err != nil {
			t.Fatal(err)
		}
		_ = unstructured.SetNestedField(u.Object, "other", "spec", "template")
		err := c.Update(ctx, u)
		if err == nil || !strings.Contains(err.Error(), "spec cannot be changed") {
			t.Fatalf("template changed: %v", err)
		}
	})
}
