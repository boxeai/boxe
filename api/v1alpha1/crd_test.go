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
)

// envtestVersion is the kube-apiserver the CRD is checked against. The
// binaries are downloaded once into setup-envtest's cache, unless
// KUBEBUILDER_ASSETS points at them already.
const envtestVersion = "1.37.0"

// TestCRDSchema applies the generated CRD to a real kube-apiserver and checks
// that the schema accepts the architecture's shape and rejects malformed
// hosts, empty rule lists and the other mistakes the markers guard against.
func TestCRDSchema(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a kube-apiserver")
	}
	env := &envtest.Environment{
		CRDDirectoryPaths:     []string{"../../deploy/crd"},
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

	cases := []struct {
		name string
		spec string
		// reject is a substring of the expected error; empty means accepted.
		reject string
	}{
		{name: "architecture example, hosts and ports only", spec: `
sandboxSelector: {matchLabels: {boxe.dev/profile: coding}}
enforcementMode: Enforce
rules:
- https: {hosts: [api.anthropic.com]}
- https: {hosts: ["*.s3.eu-west-1.amazonaws.com", sts.eu-west-1.amazonaws.com]}
- https: {hosts: [pypi.org, files.pythonhosted.org], ports: [443, 8443]}
- http: {hosts: [deb.debian.org]}
- tlsPassthrough: {hosts: [pinned.example.com], ports: [443]}
- tlsPassthrough: {hosts: ["*"], ports: [8443]}`},
		{name: "audit mode", spec: `
sandboxSelector: {}
enforcementMode: Audit
rules: [{https: {hosts: [a.example.com]}}]`},
		{name: "missing rules", spec: `sandboxSelector: {}`, reject: "spec.rules: Required value"},
		{name: "empty rules", spec: `{sandboxSelector: {}, rules: []}`, reject: "spec.rules: Invalid value"},
		{name: "missing selector", spec: `rules: [{https: {hosts: [a.example.com]}}]`, reject: "spec.sandboxSelector: Required value"},
		{name: "bad enforcement mode", spec: `{sandboxSelector: {}, enforcementMode: Monitor, rules: [{https: {hosts: [a.example.com]}}]}`, reject: "spec.enforcementMode: Unsupported value"},
		{name: "empty rule", spec: `{sandboxSelector: {}, rules: [{}]}`, reject: "exactly one of the fields in [http https tlsPassthrough] must be set"},
		{name: "two kinds in one rule", spec: `{sandboxSelector: {}, rules: [{http: {hosts: [a.b]}, https: {hosts: [a.b]}}]}`, reject: "exactly one of the fields"},
		{name: "empty hosts", spec: `{sandboxSelector: {}, rules: [{https: {hosts: []}}]}`, reject: "spec.rules[0].https.hosts: Invalid value"},
		{name: "missing hosts", spec: `{sandboxSelector: {}, rules: [{http: {}}]}`, reject: "spec.rules[0].http.hosts: Required value"},
		{name: "passthrough without ports", spec: `{sandboxSelector: {}, rules: [{tlsPassthrough: {hosts: [a.b]}}]}`, reject: "spec.rules[0].tlsPassthrough.ports: Required value"},
		{name: "empty ports", spec: `{sandboxSelector: {}, rules: [{https: {hosts: [a.b], ports: []}}]}`, reject: "spec.rules[0].https.ports: Invalid value"},
		{name: "port zero", spec: `{sandboxSelector: {}, rules: [{https: {hosts: [a.b], ports: [0]}}]}`, reject: "should be greater than or equal to 1"},
		{name: "port too large", spec: `{sandboxSelector: {}, rules: [{https: {hosts: [a.b], ports: [65536]}}]}`, reject: "should be less than or equal to 65535"},
		{name: "duplicate host", spec: `{sandboxSelector: {}, rules: [{https: {hosts: [a.b, a.b]}}]}`, reject: "Duplicate value"},
	}
	for _, host := range []string{
		"", "Api.example.com", "example.com.", ".example.com", "example..com", "-a.example.com", "a-.example.com",
		"under_score.example.com", "*example.com", "a.*.example.com", "*.*.example.com", "**", "*.",
		"10.0.0.1", "example.123", "::1", "[::1]", "example.com:443", "https://example.com", "example.com/x",
		strings.Repeat("a", 64) + ".com", strings.Repeat("a.", 126) + "ab",
	} {
		cases = append(cases, struct {
			name, spec, reject string
		}{
			name:   fmt.Sprintf("malformed host %q", host),
			spec:   fmt.Sprintf(`{sandboxSelector: {}, rules: [{https: {hosts: [%q]}}]}`, host),
			reject: "spec.rules[0].https.hosts[0]",
		})
	}
	for _, host := range []string{"*", "*.example.com", "*.com", "localhost", "123.example.com", strings.Repeat("a", 63) + ".com"} {
		cases = append(cases, struct {
			name, spec, reject string
		}{
			name: fmt.Sprintf("valid host %q", host),
			spec: fmt.Sprintf(`{sandboxSelector: {}, rules: [{https: {hosts: [%q]}}]}`, host),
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
			obj.SetKind("EgressPolicy")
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

	t.Run("typed round trip and defaults", func(t *testing.T) {
		p := &v1alpha1.EgressPolicy{}
		p.Namespace, p.Name = "default", "typed"
		p.Spec.Rules = []v1alpha1.EgressRule{{HTTPS: &v1alpha1.HTTPSRule{Hosts: []v1alpha1.HostPattern{"a.example.com"}}}}
		obj, err := runtime.DefaultUnstructuredConverter.ToUnstructured(p)
		if err != nil {
			t.Fatal(err)
		}
		u := &unstructured.Unstructured{Object: obj}
		u.SetAPIVersion(v1alpha1.GroupVersion.String())
		u.SetKind("EgressPolicy")
		if err := c.Create(ctx, u); err != nil {
			t.Fatal(err)
		}
		if mode, _, _ := unstructured.NestedString(u.Object, "spec", "enforcementMode"); mode != string(v1alpha1.EnforcementModeEnforce) {
			t.Fatalf("enforcementMode defaulted to %q", mode)
		}
	})
}
