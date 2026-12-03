package v1alpha1_test

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/yaml"

	"github.com/samueltorres/boxe/api/v1alpha1"
	"github.com/samueltorres/boxe/internal/policyschema"
)

// TestIngressPolicyCRDSchema applies the generated CRDs to a real
// kube-apiserver and checks that the IngressPolicy schema accepts the
// architecture's shape (with boxe.dev/ labels) and rejects selectors on other
// labels, from entries naming zero or two Caller kinds, malformed SPIFFE IDs
// and emails, and empty lists.
func TestIngressPolicyCRDSchema(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a kube-apiserver")
	}
	env := &envtest.Environment{
		CRDDirectoryPaths:     []string{"../../deploy/charts/boxe/crds"},
		ErrorIfCRDPathMissing: true,
	}
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		dir, err := envtest.SetupEnvtestDefaultBinaryAssetsDirectory()
		if err != nil {
			t.Fatal(err)
		}
		env.BinaryAssetsDirectory = dir
		env.DownloadBinaryAssets = true
		env.DownloadBinaryAssetsVersion = "v" + envtestVersion
	}
	cfg, err := env.Start()
	if err != nil {
		t.Fatalf("starting envtest: %v", err)
	}
	t.Cleanup(func() {
		if err := env.Stop(); err != nil {
			t.Errorf("stopping envtest: %v", err)
		}
	})
	c, err := client.New(cfg, client.Options{})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	const oneOf = "exactly one of the fields in [creator groups emails spiffeIDs sandboxes] must be set"
	type tcase struct {
		name string
		spec string
		// reject is a substring of the expected error; empty means accepted.
		reject string
	}
	cases := []tcase{
		{name: "architecture example", spec: `
sandboxSelector:
  matchLabels: {boxe.dev/profile: coding}
rules:
- ports: [8080]
  from:
  - creator: {}
  - groups: [research-team]
  - sandboxes: {matchLabels: {boxe.dev/profile: coding}}
- ports: [9000]
  from:
  - spiffeIDs: ["spiffe://boxe.local/ns/ci/sa/runner"]`},
		{name: "emails and expressions", spec: `
sandboxSelector: {matchExpressions: [{key: boxe.dev/profile, operator: In, values: [coding, review]}]}
rules:
- ports: [8080, 8443]
  from:
  - emails: [alice@example.com, bob@example.org]
  - sandboxes: {matchExpressions: [{key: boxe.dev/tier, operator: Exists}]}`},
		{name: "empty selectors", spec: `{sandboxSelector: {}, rules: [{ports: [80], from: [{sandboxes: {}}]}]}`},
		{name: "missing selector", spec: `rules: [{ports: [80], from: [{creator: {}}]}]`, reject: "spec.sandboxSelector: Required value"},
		{name: "missing rules", spec: `sandboxSelector: {}`, reject: "spec.rules: Required value"},
		{name: "empty rules", spec: `{sandboxSelector: {}, rules: []}`, reject: "spec.rules: Invalid value"},
		{name: "selector on a claim label", spec: `{sandboxSelector: {matchLabels: {sandbox.users.io/x: "y"}}, rules: [{ports: [80], from: [{creator: {}}]}]}`, reject: "spec.sandboxSelector.matchLabels: Invalid value: only labels with the prefix boxe.dev/ may be selected on"},
		{name: "selector on the architecture's boxe/ label", spec: `{sandboxSelector: {matchLabels: {boxe/profile: coding}}, rules: [{ports: [80], from: [{creator: {}}]}]}`, reject: "spec.sandboxSelector.matchLabels: Invalid value: only labels"},
		{name: "selector on a lookalike prefix", spec: `{sandboxSelector: {matchLabels: {x.boxe.dev/p: c}}, rules: [{ports: [80], from: [{creator: {}}]}]}`, reject: "spec.sandboxSelector.matchLabels: Invalid value: only labels"},
		{name: "selector expression on another label", spec: `{sandboxSelector: {matchExpressions: [{key: app, operator: Exists}]}, rules: [{ports: [80], from: [{creator: {}}]}]}`, reject: "spec.sandboxSelector.matchExpressions[0].key"},
		{name: "sandboxes on another label", spec: `{sandboxSelector: {}, rules: [{ports: [80], from: [{sandboxes: {matchLabels: {app: x}}}]}]}`, reject: "spec.rules[0].from[0].sandboxes.matchLabels: Invalid value: only labels"},
		{name: "sandboxes expression on another label", spec: `{sandboxSelector: {}, rules: [{ports: [80], from: [{sandboxes: {matchExpressions: [{key: agents.x-k8s.io/claim-uid, operator: Exists}]}}]}]}`, reject: "spec.rules[0].from[0].sandboxes.matchExpressions[0].key"},
		{name: "selector on a label with an empty name", spec: `{sandboxSelector: {matchLabels: {"boxe.dev/": x}}, rules: [{ports: [80], from: [{creator: {}}]}]}`, reject: "only labels"},
		{name: "unknown operator", spec: `{sandboxSelector: {matchExpressions: [{key: boxe.dev/a, operator: Gt, values: ["1"]}]}, rules: [{ports: [80], from: [{creator: {}}]}]}`, reject: "Unsupported value"},
		{name: "In without values", spec: `{sandboxSelector: {matchExpressions: [{key: boxe.dev/a, operator: In}]}, rules: [{ports: [80], from: [{creator: {}}]}]}`, reject: "values must be non-empty for In and NotIn"},
		{name: "Exists with values", spec: `{sandboxSelector: {}, rules: [{ports: [80], from: [{sandboxes: {matchExpressions: [{key: boxe.dev/a, operator: Exists, values: [x]}]}}]}]}`, reject: "values must be non-empty for In and NotIn"},
		{name: "missing ports", spec: `{sandboxSelector: {}, rules: [{from: [{creator: {}}]}]}`, reject: "spec.rules[0].ports: Required value"},
		{name: "empty ports", spec: `{sandboxSelector: {}, rules: [{ports: [], from: [{creator: {}}]}]}`, reject: "spec.rules[0].ports: Invalid value"},
		{name: "port zero", spec: `{sandboxSelector: {}, rules: [{ports: [0], from: [{creator: {}}]}]}`, reject: "should be greater than or equal to 1"},
		{name: "port too large", spec: `{sandboxSelector: {}, rules: [{ports: [65536], from: [{creator: {}}]}]}`, reject: "should be less than or equal to 65535"},
		{name: "duplicate port", spec: `{sandboxSelector: {}, rules: [{ports: [80, 80], from: [{creator: {}}]}]}`, reject: "Duplicate value"},
		{name: "missing from", spec: `{sandboxSelector: {}, rules: [{ports: [80]}]}`, reject: "spec.rules[0].from: Required value"},
		{name: "empty from", spec: `{sandboxSelector: {}, rules: [{ports: [80], from: []}]}`, reject: "spec.rules[0].from: Invalid value"},
		{name: "empty from entry", spec: `{sandboxSelector: {}, rules: [{ports: [80], from: [{}]}]}`, reject: oneOf},
		{name: "two kinds in one from entry", spec: `{sandboxSelector: {}, rules: [{ports: [80], from: [{groups: [a], emails: [a@b]}]}]}`, reject: oneOf},
		{name: "creator and sandboxes in one entry", spec: `{sandboxSelector: {}, rules: [{ports: [80], from: [{creator: {}, sandboxes: {}}]}]}`, reject: oneOf},
		{name: "empty groups", spec: `{sandboxSelector: {}, rules: [{ports: [80], from: [{groups: []}]}]}`, reject: "spec.rules[0].from[0].groups: Invalid value"},
		{name: "empty group name", spec: `{sandboxSelector: {}, rules: [{ports: [80], from: [{groups: [""]}]}]}`, reject: "spec.rules[0].from[0].groups[0]"},
		{name: "duplicate group", spec: `{sandboxSelector: {}, rules: [{ports: [80], from: [{groups: [a, a]}]}]}`, reject: "Duplicate value"},
		{name: "empty emails", spec: `{sandboxSelector: {}, rules: [{ports: [80], from: [{emails: []}]}]}`, reject: "spec.rules[0].from[0].emails: Invalid value"},
		{name: "empty spiffeIDs", spec: `{sandboxSelector: {}, rules: [{ports: [80], from: [{spiffeIDs: []}]}]}`, reject: "spec.rules[0].from[0].spiffeIDs: Invalid value"},
	}
	for _, email := range []string{"", "alice", "@example.com", "alice@", "a@b@c", "alice @example.com", "alice@exa mple.com"} {
		cases = append(cases, tcase{
			name:   fmt.Sprintf("malformed email %q", email),
			spec:   fmt.Sprintf(`{sandboxSelector: {}, rules: [{ports: [80], from: [{emails: [%q]}]}]}`, email),
			reject: "spec.rules[0].from[0].emails[0]",
		})
	}
	for _, id := range []string{
		"", "spiffe://boxe.local", "spiffe://boxe.local/", "https://boxe.local/ns/ci/sa/runner",
		"spiffe://Boxe.local/ns/ci/sa/runner", "spiffe://boxe.local/ns/ci/sa/runner/", "spiffe://boxe.local/ns/ci",
		"spiffe://boxe.local/ns/research/sandbox/b", "spiffe://boxe.local/ns/research/direct/b",
		"spiffe://boxe.local/ns/../sa/runner", "spiffe://boxe.local/ns/ci/sa/..", "spiffe://boxe.local/ns/CI/sa/runner",
		"spiffe://boxe.local:8443/ns/ci/sa/runner", "spiffe://boxe.local/ns/ci/sa/runner?x", "spiffe://boxe.local/x/ns/ci/sa/runner",
	} {
		cases = append(cases, tcase{
			name:   fmt.Sprintf("malformed spiffe ID %q", id),
			spec:   fmt.Sprintf(`{sandboxSelector: {}, rules: [{ports: [80], from: [{spiffeIDs: [%q]}]}]}`, id),
			reject: "spec.rules[0].from[0].spiffeIDs[0]",
		})
	}
	for _, id := range []string{"spiffe://boxe.local/ns/ci/sa/runner", "spiffe://other.example/ns/a-b/sa/x.y-z"} {
		cases = append(cases, tcase{
			name: fmt.Sprintf("valid spiffe ID %q", id),
			spec: fmt.Sprintf(`{sandboxSelector: {}, rules: [{ports: [80], from: [{spiffeIDs: [%q]}]}]}`, id),
		})
	}

	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var spec map[string]any
			if err := yaml.Unmarshal([]byte(tc.spec), &spec); err != nil {
				t.Fatal(err)
			}
			obj := &unstructured.Unstructured{Object: map[string]any{"spec": spec}}
			obj.SetAPIVersion(v1alpha1.GroupVersion.String())
			obj.SetKind("IngressPolicy")
			obj.SetNamespace("default")
			obj.SetName(fmt.Sprintf("case-%d", i))
			err := c.Create(ctx, obj)
			switch {
			case tc.reject == "" && err != nil:
				t.Fatalf("rejected: %v", err)
			case tc.reject != "" && err == nil:
				t.Fatalf("accepted, want rejection containing %q", tc.reject)
			case tc.reject != "" && (!apierrors.IsInvalid(err) || !strings.Contains(err.Error(), tc.reject)):
				t.Fatalf("error = %v, want Invalid containing %q", err, tc.reject)
			}
		})
	}

	t.Run("typed round trip", func(t *testing.T) {
		p := &v1alpha1.IngressPolicy{}
		p.Namespace, p.Name = "default", "typed"
		p.Spec.Rules = []v1alpha1.IngressRule{{
			Ports: []v1alpha1.Port{8080},
			From:  []v1alpha1.CallerSelector{{Creator: &v1alpha1.CreatorSelector{}}, {Groups: []v1alpha1.Group{"g"}}},
		}}
		obj, err := runtime.DefaultUnstructuredConverter.ToUnstructured(p)
		if err != nil {
			t.Fatal(err)
		}
		u := &unstructured.Unstructured{Object: obj}
		u.SetAPIVersion(v1alpha1.GroupVersion.String())
		u.SetKind("IngressPolicy")
		if err := c.Create(ctx, u); err != nil {
			t.Fatal(err)
		}
		got := &v1alpha1.IngressPolicy{}
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(u.Object, got); err != nil {
			t.Fatal(err)
		}
		if f := got.Spec.Rules[0].From; len(f) != 2 || f[0].Creator == nil || len(f[1].Groups) != 1 {
			t.Fatalf("round trip lost from entries: %+v", f)
		}
	})

	// The IngressPolicy schema sentinel (P5.6) is accepted under strict
	// validation and stored as written: the LIST gate finds it intact when
	// read back.
	t.Run("ingress schema sentinel", func(t *testing.T) {
		ns := &unstructured.Unstructured{}
		ns.SetAPIVersion("v1")
		ns.SetKind("Namespace")
		ns.SetName(v1alpha1.IngressSchemaSentinelNamespace)
		if err := c.Create(ctx, ns); err != nil && !apierrors.IsAlreadyExists(err) {
			t.Fatal(err)
		}
		s := policyschema.Ingress.Sentinel()
		delete(s.Object, "status")
		if err := c.Create(ctx, s, client.FieldValidation("Strict")); err != nil {
			t.Fatalf("the sentinel is rejected: %v", err)
		}
		got := &unstructured.Unstructured{}
		got.SetGroupVersionKind(s.GroupVersionKind())
		if err := c.Get(ctx, client.ObjectKeyFromObject(s), got); err != nil {
			t.Fatal(err)
		}
		if err := policyschema.Ingress.CheckSentinel(got); err != nil {
			t.Fatalf("the sentinel as stored: %v", err)
		}
	})

	t.Run("scheme registers IngressPolicy", func(t *testing.T) {
		s := runtime.NewScheme()
		if err := v1alpha1.AddToScheme(s); err != nil {
			t.Fatal(err)
		}
		for _, kind := range []string{"IngressPolicy", "IngressPolicyList", "EgressPolicy"} {
			if !s.Recognizes(v1alpha1.GroupVersion.WithKind(kind)) {
				t.Errorf("scheme does not recognise %s", kind)
			}
		}
	})
}
