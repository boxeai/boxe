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

		// Credentials (P2.4).
		{name: "header credential", spec: `
sandboxSelector: {}
rules:
- https:
    hosts: [api.github.com]
    credential: {header: {name: Authorization, prefix: "Bearer ", secretRef: {name: github-readonly, key: token}}}
- https:
    hosts: [api.anthropic.com]
    credential: {header: {name: x-api-key, secretRef: {name: anthropic, key: api-key}}}`},
		{name: "http credential with opt-in", spec: `
sandboxSelector: {}
rules:
- http:
    hosts: [plain.example.com]
    allowCleartextCredential: true
    credential: {header: {name: x-api-key, secretRef: {name: s, key: k}}}`},
		{name: "http credential without opt-in", spec: `{sandboxSelector: {}, rules: [{http: {hosts: [a.b], credential: {header: {name: x-api-key, secretRef: {name: s, key: k}}}}}]}`,
			reject: "set allowCleartextCredential: true"},
		{name: "http credential with opt-in false", spec: `{sandboxSelector: {}, rules: [{http: {hosts: [a.b], allowCleartextCredential: false, credential: {header: {name: x-api-key, secretRef: {name: s, key: k}}}}}]}`,
			reject: "set allowCleartextCredential: true"},
		{name: "empty credential", spec: `{sandboxSelector: {}, rules: [{https: {hosts: [a.b], credential: {}}}]}`, reject: "exactly one of the fields in [header awsSigV4 sandboxToken] must be set"},
		{name: "credential on passthrough", spec: `{sandboxSelector: {}, rules: [{tlsPassthrough: {hosts: [a.b], ports: [443], credential: {header: {name: x, secretRef: {name: s, key: k}}}}}]}`,
			reject: "unknown field"},
		{name: "secretRef namespace", spec: `{sandboxSelector: {}, rules: [{https: {hosts: [a.b], credential: {header: {name: x, secretRef: {name: s, key: k, namespace: other}}}}}]}`,
			reject: "unknown field"},
		{name: "missing secretRef", spec: `{sandboxSelector: {}, rules: [{https: {hosts: [a.b], credential: {header: {name: x}}}}]}`, reject: "secretRef: Required value"},
		{name: "missing header name", spec: `{sandboxSelector: {}, rules: [{https: {hosts: [a.b], credential: {header: {secretRef: {name: s, key: k}}}}}]}`, reject: "name: Required value"},
		{name: "header name with colon", spec: `{sandboxSelector: {}, rules: [{https: {hosts: [a.b], credential: {header: {name: ":authority", secretRef: {name: s, key: k}}}}}]}`, reject: "header.name"},
		{name: "header name with space", spec: `{sandboxSelector: {}, rules: [{https: {hosts: [a.b], credential: {header: {name: "x key", secretRef: {name: s, key: k}}}}}]}`, reject: "header.name"},
		{name: "prefix with LF", spec: "{sandboxSelector: {}, rules: [{https: {hosts: [a.b], credential: {header: {name: x, prefix: \"Bearer\\n\", secretRef: {name: s, key: k}}}}}]}", reject: "header.prefix"},
		{name: "prefix with CR", spec: "{sandboxSelector: {}, rules: [{https: {hosts: [a.b], credential: {header: {name: x, prefix: \"a\\rb\", secretRef: {name: s, key: k}}}}}]}", reject: "header.prefix"},
		{name: "prefix with tab", spec: "{sandboxSelector: {}, rules: [{https: {hosts: [a.b], credential: {header: {name: x, prefix: \"a\\tb\", secretRef: {name: s, key: k}}}}}]}", reject: "header.prefix"},
		{name: "prefix non-ASCII", spec: `{sandboxSelector: {}, rules: [{https: {hosts: [a.b], credential: {header: {name: x, prefix: "Bé ", secretRef: {name: s, key: k}}}}}]}`, reject: "header.prefix"},
		{name: "prefix leading space", spec: `{sandboxSelector: {}, rules: [{https: {hosts: [a.b], credential: {header: {name: x, prefix: " Bearer", secretRef: {name: s, key: k}}}}}]}`, reject: "header.prefix"},
		{name: "prefix too long", spec: fmt.Sprintf(`{sandboxSelector: {}, rules: [{https: {hosts: [a.b], credential: {header: {name: x, prefix: %q, secretRef: {name: s, key: k}}}}}]}`, strings.Repeat("a", 1025)), reject: "header.prefix"},
		{name: "reserved header host", spec: `{sandboxSelector: {}, rules: [{https: {hosts: [a.b], credential: {header: {name: Host, secretRef: {name: s, key: k}}}}}]}`, reject: "cannot carry a credential"},
		{name: "reserved header content-length", spec: `{sandboxSelector: {}, rules: [{https: {hosts: [a.b], credential: {header: {name: content-length, secretRef: {name: s, key: k}}}}}]}`, reject: "cannot carry a credential"},
		{name: "reserved header boxe-", spec: `{sandboxSelector: {}, rules: [{https: {hosts: [a.b], credential: {header: {name: Boxe-Deny-Reason, secretRef: {name: s, key: k}}}}}]}`, reject: "cannot carry a credential"},
		{name: "bad secret name", spec: `{sandboxSelector: {}, rules: [{https: {hosts: [a.b], credential: {header: {name: x, secretRef: {name: Bad_Name, key: k}}}}}]}`, reject: "secretRef.name"},
		{name: "awsSigV4 role", spec: `
sandboxSelector: {}
rules:
- https:
    hosts: ["*.s3.eu-west-1.amazonaws.com", sts.eu-west-1.amazonaws.com]
    credential: {awsSigV4: {roleArn: "arn:aws:iam::123456789012:role/research-sandbox"}}
- https:
    hosts: [store.example.com]
    credential: {awsSigV4: {secretRef: {name: minio-keys}, endpoint: {region: us-east-1, service: s3}}}`},
		{name: "awsSigV4 on http", spec: `{sandboxSelector: {}, rules: [{http: {hosts: [a.b], allowCleartextCredential: true, credential: {awsSigV4: {roleArn: "arn:aws:iam::123456789012:role/r"}}}}]}`,
			reject: "awsSigV4 is for https rules only"},
		{name: "header and awsSigV4", spec: `{sandboxSelector: {}, rules: [{https: {hosts: [a.b], credential: {header: {name: x, secretRef: {name: s, key: k}}, awsSigV4: {roleArn: "arn:aws:iam::123456789012:role/r"}}}}]}`,
			reject: "exactly one of the fields in [header awsSigV4 sandboxToken] must be set"},
		{name: "awsSigV4 role and secretRef", spec: `{sandboxSelector: {}, rules: [{https: {hosts: [a.b], credential: {awsSigV4: {roleArn: "arn:aws:iam::123456789012:role/r", secretRef: {name: s}}}}}]}`,
			reject: "exactly one of the fields in [roleArn secretRef] must be set"},
		{name: "awsSigV4 empty", spec: `{sandboxSelector: {}, rules: [{https: {hosts: [a.b], credential: {awsSigV4: {}}}}]}`,
			reject: "exactly one of the fields in [roleArn secretRef] must be set"},
		{name: "awsSigV4 user ARN", spec: `{sandboxSelector: {}, rules: [{https: {hosts: [a.b], credential: {awsSigV4: {roleArn: "arn:aws:iam::123456789012:user/bob"}}}}]}`,
			reject: "roleArn"},
		{name: "awsSigV4 secretRef key", spec: `{sandboxSelector: {}, rules: [{https: {hosts: [a.b], credential: {awsSigV4: {secretRef: {name: s, key: k}}}}}]}`,
			reject: "unknown field"},
		{name: "awsSigV4 secretRef namespace", spec: `{sandboxSelector: {}, rules: [{https: {hosts: [a.b], credential: {awsSigV4: {secretRef: {name: s, namespace: other}}}}}]}`,
			reject: "unknown field"},
		{name: "awsSigV4 endpoint without service", spec: `{sandboxSelector: {}, rules: [{https: {hosts: [a.b], credential: {awsSigV4: {roleArn: "arn:aws:iam::123456789012:role/r", endpoint: {region: us-east-1}}}}}]}`,
			reject: "service: Required value"},
		{name: "awsSigV4 endpoint upper case", spec: `{sandboxSelector: {}, rules: [{https: {hosts: [a.b], credential: {awsSigV4: {roleArn: "arn:aws:iam::123456789012:role/r", endpoint: {region: US-EAST-1, service: s3}}}}}]}`,
			reject: "endpoint.region"},
		{name: "reserved header x-amz-date", spec: `{sandboxSelector: {}, rules: [{https: {hosts: [a.b], credential: {header: {name: X-Amz-Date, secretRef: {name: s, key: k}}}}}]}`, reject: "cannot carry a credential"},
		{name: "reserved header x-amz-security-token", spec: `{sandboxSelector: {}, rules: [{https: {hosts: [a.b], credential: {header: {name: x-amz-security-token, secretRef: {name: s, key: k}}}}}]}`, reject: "cannot carry a credential"},
		{name: "reserved header x-amz-content-sha256", spec: `{sandboxSelector: {}, rules: [{https: {hosts: [a.b], credential: {header: {name: X-Amz-Content-Sha256, secretRef: {name: s, key: k}}}}}]}`, reject: "cannot carry a credential"},
		{name: "Authorization is not reserved", spec: `{sandboxSelector: {}, rules: [{https: {hosts: [a.b], credential: {header: {name: Authorization, secretRef: {name: s, key: k}}}}}]}`},
		// P4.6: sandboxToken. The audience and the hosts' domain are the
		// install's, checked by the compiler, not the schema.
		{name: "sandboxToken", spec: `
sandboxSelector: {}
rules:
- https:
    hosts: [8080-b.research.sandboxes.internal, "*.direct.research.sandboxes.internal"]
    credential: {sandboxToken: {audience: boxe-ingress}}`},
		{name: "sandboxToken on http", spec: `{sandboxSelector: {}, rules: [{http: {hosts: [a.b], allowCleartextCredential: true, credential: {sandboxToken: {audience: boxe-ingress}}}}]}`,
			reject: "sandboxToken is for https rules only"},
		{name: "sandboxToken on passthrough", spec: `{sandboxSelector: {}, rules: [{tlsPassthrough: {hosts: [a.b], ports: [443], credential: {sandboxToken: {audience: boxe-ingress}}}}]}`,
			reject: "unknown field"},
		{name: "sandboxToken without audience", spec: `{sandboxSelector: {}, rules: [{https: {hosts: [a.b], credential: {sandboxToken: {}}}}]}`,
			reject: "audience: Required value"},
		{name: "sandboxToken empty audience", spec: `{sandboxSelector: {}, rules: [{https: {hosts: [a.b], credential: {sandboxToken: {audience: ""}}}}]}`,
			reject: "audience"},
		{name: "sandboxToken audience with space", spec: `{sandboxSelector: {}, rules: [{https: {hosts: [a.b], credential: {sandboxToken: {audience: "boxe ingress"}}}}]}`,
			reject: "audience"},
		{name: "sandboxToken audience too long", spec: fmt.Sprintf(`{sandboxSelector: {}, rules: [{https: {hosts: [a.b], credential: {sandboxToken: {audience: %q}}}}]}`, strings.Repeat("a", 257)),
			reject: "audience"},
		{name: "sandboxToken unknown field", spec: `{sandboxSelector: {}, rules: [{https: {hosts: [a.b], credential: {sandboxToken: {audience: boxe-ingress, expirationSeconds: 60}}}}]}`,
			reject: "unknown field"},
		{name: "sandboxToken and header", spec: `{sandboxSelector: {}, rules: [{https: {hosts: [a.b], credential: {header: {name: x, secretRef: {name: s, key: k}}, sandboxToken: {audience: boxe-ingress}}}}]}`,
			reject: "exactly one of the fields in [header awsSigV4 sandboxToken] must be set"},
		{name: "sandboxToken and awsSigV4", spec: `{sandboxSelector: {}, rules: [{https: {hosts: [a.b], credential: {awsSigV4: {roleArn: "arn:aws:iam::123456789012:role/r"}, sandboxToken: {audience: boxe-ingress}}}}]}`,
			reject: "exactly one of the fields in [header awsSigV4 sandboxToken] must be set"},
		{name: "reserved header boxe-sandbox-token", spec: `{sandboxSelector: {}, rules: [{https: {hosts: [a.b], credential: {header: {name: Boxe-Sandbox-Token, secretRef: {name: s, key: k}}}}}]}`, reject: "cannot carry a credential"},
		{name: "bad secret key", spec: `{sandboxSelector: {}, rules: [{https: {hosts: [a.b], credential: {header: {name: x, secretRef: {name: s, key: "a/b"}}}}}]}`, reject: "secretRef.key"},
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
			err := c.Create(ctx, obj, client.FieldValidation("Strict"))
			switch {
			case tc.reject == "" && err != nil:
				t.Fatalf("rejected: %v", err)
			case tc.reject != "" && err == nil:
				t.Fatalf("accepted, want rejection containing %q", tc.reject)
			case tc.reject != "" && (!(apierrors.IsInvalid(err) || apierrors.IsBadRequest(err)) || !strings.Contains(err.Error(), tc.reject)):
				t.Fatalf("error = %v, want Invalid containing %q", err, tc.reject)
			}
		})
	}

	// The schema sentinel (D80) is stored as written: the LIST gate finds
	// it intact when read back.
	t.Run("schema sentinel", func(t *testing.T) {
		ns := &unstructured.Unstructured{}
		ns.SetAPIVersion("v1")
		ns.SetKind("Namespace")
		ns.SetName(v1alpha1.SchemaSentinelNamespace)
		if err := c.Create(ctx, ns); err != nil {
			t.Fatal(err)
		}
		s := policyschema.Sentinel()
		delete(s.Object, "status")
		if err := c.Create(ctx, s, client.FieldValidation("Strict")); err != nil {
			t.Fatalf("the sentinel is rejected: %v", err)
		}
		got := &unstructured.Unstructured{}
		got.SetGroupVersionKind(s.GroupVersionKind())
		if err := c.Get(ctx, client.ObjectKeyFromObject(s), got); err != nil {
			t.Fatal(err)
		}
		if err := policyschema.CheckSentinel(got); err != nil {
			t.Fatalf("the sentinel as stored: %v", err)
		}
	})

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
