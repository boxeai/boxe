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

	"github.com/boxeai/boxe/api/v1alpha1"
	crd "github.com/boxeai/boxe/deploy/charts/boxe/crds"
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

// TestSandboxCRDNames holds the kind's names: kind Sandbox, plural
// sandboxes, shortName box, category boxe, and no short name or category
// that agent-sandbox's kinds use (read from the manifest this repo
// installs, plus agent-sandbox's own kind names).
func TestSandboxCRDNames(t *testing.T) {
	c := sandboxCRD(t)
	n := c.Spec.Names
	if n.Kind != "Sandbox" || n.Plural != "sandboxes" || n.Singular != "sandbox" || n.ListKind != "SandboxList" {
		t.Fatalf("names %+v", n)
	}
	if !slices.Equal(n.ShortNames, []string{"box"}) || !slices.Equal(n.Categories, []string{"boxe"}) {
		t.Fatalf("shortNames %v, categories %v; want [box] and [boxe]", n.ShortNames, n.Categories)
	}
	if c.Spec.Scope != apiextensionsv1.NamespaceScoped {
		t.Fatalf("scope %s", c.Spec.Scope)
	}
	taken := map[string]string{"sandbox": "a kind name", "sandboxclaim": "a kind name", "sandboxtemplate": "a kind name", "swp": "a kind name"}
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

// noWidenField is one schema field and why its absence allows less
// (docs/dev/design-decisions.md, "A field whose absence allows more ships in a new API version").
type noWidenField struct {
	required bool
	absent   string
}

// sandboxSpecFields is every field of the Sandbox's spec, with whether it is
// required and, if not, what its absence means. A field added to the
// spec fails TestSandboxSchemaNoWidening until it is listed here.
var sandboxSpecFields = map[string]noWidenField{
	"spec.className":        {required: true},
	"spec.image":            {absent: "the class's default image, which is inside every bound"},
	"spec.command":          {absent: "the image's ENTRYPOINT: grants nothing (the Guest is hostile and already chooses what runs)"},
	"spec.args":             {absent: "the image's CMD: grants nothing"},
	"spec.env":              {absent: "the class's env and boxe's only: grants nothing"},
	"spec.env[].name":       {required: true},
	"spec.env[].value":      {absent: "the empty string"},
	"spec.resources":        {absent: "the class's default size"},
	"spec.resources.cpu":    {absent: "the class's default CPU"},
	"spec.resources.memory": {absent: "the class's default memory"},
	"spec.ports":            {absent: "no port is declared, so ingress delivers to none"},
}

// walkSpec holds a schema to the no-widening rule (docs/dev/design-decisions.md,
// "A field whose absence allows more ships in a new API version"): every
// field is listed in fields, required exactly when listed so, with no default, no unknown
// fields, no free-form map and nothing but plain typed fields; lists only
// where listed.
func walkSpec(t *testing.T, fields map[string]noWidenField, path string, s apiextensionsv1.JSONSchemaProps, seen *[]string) {
	t.Helper()
	if s.XPreserveUnknownFields != nil && *s.XPreserveUnknownFields {
		t.Errorf("%s keeps unknown fields", path)
	}
	if s.AdditionalProperties != nil && path != "spec.labels" && path != "spec.placement.nodeSelector" {
		t.Errorf("%s is a free-form map", path)
	}
	if s.XEmbeddedResource || s.XIntOrString || len(s.AnyOf) > 0 || len(s.OneOf) > 0 || len(s.AllOf) > 0 {
		t.Errorf("%s is not a plain typed field", path)
	}
	if s.Default != nil {
		t.Errorf("%s has a default", path)
	}
	if s.Items != nil && s.Items.Schema != nil {
		walkSpec(t, fields, path+"[]", *s.Items.Schema, seen)
	}
	for name, p := range s.Properties {
		fp := path + "." + name
		*seen = append(*seen, fp)
		f, ok := fields[fp]
		if !ok {
			t.Errorf("%s is not listed: say what its absence means, and that it allows less", fp)
			continue
		}
		if req := slices.Contains(s.Required, name); req != f.required {
			t.Errorf("%s: required %v, listed %v", fp, req, f.required)
		}
		if !f.required && f.absent == "" {
			t.Errorf("%s is optional with no absent meaning", fp)
		}
		walkSpec(t, fields, fp, p, seen)
	}
}

// TestSandboxSchemaNoWidening holds the whole Sandbox schema to the rule
// that no field's absence allows more (docs/dev/design-decisions.md, "A field whose absence allows more ships in a new API version"):
//
//   - the top level is apiVersion, kind, metadata, spec and status, and spec
//     is required;
//   - every spec field is listed in sandboxSpecFields, required as listed
//     and, if optional, with its absent meaning; nothing in spec keeps
//     unknown fields or takes free-form maps, so a spec cannot carry labels,
//     annotations, security, a policy or anything that is not listed (the
//     ports a Sandbox declares are its own);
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
	spec := root.Properties["spec"]
	if spec.Type != "object" {
		t.Fatalf("spec type %q", spec.Type)
	}
	var seen []string
	walkSpec(t, sandboxSpecFields, "spec", spec, &seen)
	for fp := range sandboxSpecFields {
		if !slices.Contains(seen, fp) {
			t.Errorf("sandboxSpecFields lists %s, which the schema does not have", fp)
		}
	}
	for _, forbidden := range []string{"labels", "annotations", "policy", "policies", "sandboxSelector", "podTemplate", "additionalPodMetadata",
		"lifecycle", "security", "securityContext", "volumes", "template", "runtimeClassName", "nodeSelector", "tolerations", "valueFrom"} {
		for _, fp := range seen {
			if strings.EqualFold(fp[strings.LastIndexByte(fp, '.')+1:], forbidden) {
				t.Errorf("spec field %s could set %s", fp, forbidden)
			}
		}
	}
	// Status: types only, never a field that keeps unknown fields.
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
// a DNS label of at most 63 characters, the class is required and
// well-formed, the spec has no field for labels, annotations, security or
// a policy, its ports are TCP ports, at most 16 and each once, (strict field validation refuses them as unknown),
// and it cannot change.
func TestSandboxCRDSchema(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a kube-apiserver")
	}
	env := &envtest.Environment{CRDDirectoryPaths: []string{"../../deploy/charts/boxe/crds"}, ErrorIfCRDPathMissing: true}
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
		if err := yaml.Unmarshal([]byte("apiVersion: boxe.boxeai.github.io/v1alpha1\nkind: Sandbox\nmetadata: {name: \""+name+"\", namespace: default}\nspec: "+spec), &u.Object); err != nil {
			t.Fatal(err)
		}
		return c.Create(ctx, u, client.FieldValidation("Strict"))
	}
	long := strings.Repeat("a", 64)
	cases := []struct {
		name, obj, spec, reject string
	}{
		{name: "ok", obj: "ok", spec: "{className: agent}"},
		{name: "63 characters", obj: strings.Repeat("b", 63), spec: "{className: agent}"},
		{name: "64 characters", obj: long, spec: "{className: agent}", reject: "at most 63 characters"},
		{name: "dotted name", obj: "a.b", spec: "{className: agent}", reject: "a DNS label"},
		{name: "every field", obj: "all", spec: "{className: agent, image: 'ghcr.io/acme/opencode:1.4', command: [sh, -c], args: ['echo $(HOME)'], env: [{name: MODEL, value: sonnet}, {name: EMPTY}], resources: {cpu: 500m, memory: 2Gi}}"},
		{name: "no class", obj: "nc", spec: "{}", reject: "spec.className: Required value"},
		{name: "empty class", obj: "ec", spec: "{className: ''}", reject: "spec.className"},
		{name: "dotted class", obj: "dc", spec: "{className: a.b}", reject: "spec.className"},
		{name: "image with a space", obj: "is", spec: "{className: agent, image: 'a b'}", reject: "spec.image"},
		{name: "empty image", obj: "ie", spec: "{className: agent, image: ''}", reject: "spec.image"},
		{name: "env name with =", obj: "en", spec: "{className: agent, env: [{name: 'A=B'}]}", reject: "spec.env[0].name"},
		{name: "env repeated", obj: "er", spec: "{className: agent, env: [{name: A}, {name: A}]}", reject: "Duplicate value"},
		{name: "env from a secret", obj: "es", spec: "{className: agent, env: [{name: A, valueFrom: {secretKeyRef: {name: s, key: k}}}]}", reject: `unknown field "spec.env[0].valueFrom"`},
		{name: "zero memory", obj: "zm", spec: "{className: agent, resources: {memory: '0'}}", reject: "memory must be above zero"},
		{name: "not a quantity", obj: "nq", spec: "{className: agent, resources: {cpu: lots}}", reject: "not a resource quantity"},
		{name: "template", obj: "t", spec: "{className: agent, template: coding}", reject: `unknown field "spec.template"`},
		{name: "labels", obj: "l", spec: "{className: agent, labels: {boxe.dev/profile: x}}", reject: `unknown field "spec.labels"`},
		{name: "annotations", obj: "a", spec: "{className: agent, annotations: {boxe.dev/creator: x}}", reject: `unknown field "spec.annotations"`},
		{name: "policy", obj: "p", spec: "{className: agent, policy: x}", reject: `unknown field "spec.policy"`},
		{name: "ports", obj: "po", spec: "{className: agent, ports: [22, 8080, 65535]}"},
		{name: "port zero", obj: "p0", spec: "{className: agent, ports: [0]}", reject: "spec.ports[0]"},
		{name: "port too large", obj: "p6", spec: "{className: agent, ports: [65536]}", reject: "spec.ports[0]"},
		{name: "port repeated", obj: "pr", spec: "{className: agent, ports: [80, 80]}", reject: "Duplicate value"},
		{name: "seventeen ports", obj: "p17", spec: "{className: agent, ports: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17]}", reject: "spec.ports"},
		{name: "a port with a name", obj: "pn", spec: "{className: agent, ports: [{containerPort: 22}]}", reject: "spec.ports[0]"},
		{name: "security", obj: "se", spec: "{className: agent, security: {level: Privileged}}", reject: `unknown field "spec.security"`},
		{name: "pod metadata", obj: "pm", spec: "{className: agent, additionalPodMetadata: {labels: {boxe.dev/profile: x}}}", reject: `unknown field "spec.additionalPodMetadata"`},
		{name: "lifetime", obj: "lt", spec: "{className: agent, lifecycle: {shutdownTime: '2030-01-01T00:00:00Z'}}", reject: `unknown field "spec.lifecycle"`},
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
		_ = unstructured.SetNestedField(u.Object, "other", "spec", "className")
		err := c.Update(ctx, u)
		if err == nil || !strings.Contains(err.Error(), "spec cannot be changed") {
			t.Fatalf("class changed: %v", err)
		}
	})
}
