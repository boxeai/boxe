package v1alpha1_test

import (
	"context"
	"encoding/json"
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
	"github.com/samueltorres/boxe/internal/credentialuri"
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

	// D82: the spec schema is non-pruning, so the API server accepts a
	// field it does not know and stores it; boxe refuses such a policy as
	// Invalid (TestUnknownFieldInvalid in internal/egress). A case whose
	// reject is kept+name is accepted, and the stored spec still holds name.
	const kept = "kept:"
	// HDR is a policy with one https rule replacing the headers given.
	HDR := func(entries string) string {
		return `{sandboxSelector: {}, rules: [{https: {hosts: [a.b], effects: {replaceHeaders: [` + entries + `]}}}]}`
	}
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

		// Effects (P2.4, rewritten by P5.9: D90, D92-D94).
		{name: "replaceHeaders", spec: `
sandboxSelector: {}
rules:
- https:
    hosts: [api.github.com]
    effects:
      replaceHeaders:
      - {header: Authorization, prefix: "Bearer ", credentialUri: "boxe-secret://k8s.boxe.dev/shared/github-readonly/token"}
- https:
    hosts: [api.anthropic.com]
    effects:
      replaceHeaders:
      - {header: x-api-key, credentialUri: "boxe-secret://vault.example.com/kv/team-a/anthropic"}
      - {header: x-caller, prefix: "Bearer ", sandboxJwt: {audiences: ["https://api.anthropic.com"], expirationSeconds: 900}}`},
		{name: "http effects with opt-in", spec: `
sandboxSelector: {}
rules:
- http:
    hosts: [plain.example.com]
    allowCleartextCredential: true
    effects: {replaceHeaders: [{header: x-api-key, credentialUri: "URI"}]}`},
		{name: "http effects without opt-in", spec: `{sandboxSelector: {}, rules: [{http: {hosts: [a.b], effects: {replaceHeaders: [{header: x-api-key, credentialUri: "URI"}]}}}]}`,
			reject: "set allowCleartextCredential: true"},
		{name: "http effects with opt-in false", spec: `{sandboxSelector: {}, rules: [{http: {hosts: [a.b], allowCleartextCredential: false, effects: {replaceHeaders: [{header: x-api-key, credentialUri: "URI"}]}}}]}`,
			reject: "set allowCleartextCredential: true"},
		{name: "empty effects", spec: `{sandboxSelector: {}, rules: [{https: {hosts: [a.b], effects: {}}}]}`, reject: "exactly one of the fields in [replaceHeaders resignAwsSigV4 sandboxToken] must be set"},
		{name: "empty replaceHeaders", spec: `{sandboxSelector: {}, rules: [{https: {hosts: [a.b], effects: {replaceHeaders: []}}}]}`, reject: "replaceHeaders"},
		{name: "nine headers", spec: `{sandboxSelector: {}, rules: [{https: {hosts: [a.b], effects: {replaceHeaders: [` + strings.TrimSuffix(strings.Repeat(`{header: x, credentialUri: "URI"},`, 9), ",") + `]}}}]}`, reject: "must have at most 8 items"},
		{name: "the same header twice", spec: HDR(`{header: X-Api-Key, credentialUri: "URI"}, {header: x-api-key, sandboxJwt: {audiences: [a], expirationSeconds: 300}}`), reject: "each header may be replaced by one entry only"},
		{name: "effects on passthrough", spec: `{sandboxSelector: {}, rules: [{tlsPassthrough: {hosts: [a.b], ports: [443], effects: {replaceHeaders: [{header: x, credentialUri: "URI"}]}}}]}`,
			reject: kept + "effects"},
		{name: "old credential field", spec: `{sandboxSelector: {}, rules: [{https: {hosts: [a.b], credential: {header: {name: x, secretRef: {name: s, key: k}}}}}]}`,
			reject: kept + "credential"},
		{name: "neither credentialUri nor sandboxJwt", spec: HDR(`{header: x}`), reject: "exactly one of the fields in [credentialUri sandboxJwt] must be set"},
		{name: "both credentialUri and sandboxJwt", spec: HDR(`{header: x, credentialUri: "URI", sandboxJwt: {audiences: [a], expirationSeconds: 300}}`), reject: "exactly one of the fields in [credentialUri sandboxJwt] must be set"},
		{name: "missing header", spec: HDR(`{credentialUri: "URI"}`), reject: "header: Required value"},
		{name: "header name with colon", spec: HDR(`{header: ":authority", credentialUri: "URI"}`), reject: "header"},
		{name: "header name with space", spec: HDR(`{header: "x key", credentialUri: "URI"}`), reject: "header"},
		{name: "prefix with LF", spec: HDR(`{header: x, prefix: "Bearer\n", credentialUri: "URI"}`), reject: "prefix"},
		{name: "prefix with CR", spec: HDR(`{header: x, prefix: "a\rb", credentialUri: "URI"}`), reject: "prefix"},
		{name: "prefix with tab", spec: HDR(`{header: x, prefix: "a\tb", credentialUri: "URI"}`), reject: "prefix"},
		{name: "prefix non-ASCII", spec: HDR(`{header: x, prefix: "Bé ", credentialUri: "URI"}`), reject: "prefix"},
		{name: "prefix leading space", spec: HDR(`{header: x, prefix: " Bearer", credentialUri: "URI"}`), reject: "prefix"},
		{name: "prefix too long", spec: HDR(fmt.Sprintf(`{header: x, prefix: %q, credentialUri: "URI"}`, strings.Repeat("a", 1025))), reject: "prefix"},
		{name: "reserved header host", spec: HDR(`{header: Host, credentialUri: "URI"}`), reject: "cannot carry a credential"},
		{name: "reserved header content-length", spec: HDR(`{header: content-length, credentialUri: "URI"}`), reject: "cannot carry a credential"},
		{name: "reserved header boxe-", spec: HDR(`{header: Boxe-Deny-Reason, credentialUri: "URI"}`), reject: "cannot carry a credential"},
		{name: "reserved header boxe-sandbox-token", spec: HDR(`{header: Boxe-Sandbox-Token, credentialUri: "URI"}`), reject: "cannot carry a credential"},
		{name: "reserved header x-amz-date", spec: HDR(`{header: X-Amz-Date, credentialUri: "URI"}`), reject: "cannot carry a credential"},
		{name: "reserved header x-amz-security-token", spec: HDR(`{header: x-amz-security-token, credentialUri: "URI"}`), reject: "cannot carry a credential"},
		{name: "reserved header x-amz-content-sha256", spec: HDR(`{header: X-Amz-Content-Sha256, credentialUri: "URI"}`), reject: "cannot carry a credential"},
		{name: "Authorization is not reserved", spec: HDR(`{header: Authorization, credentialUri: "URI"}`)},
		// D94: sandboxJwt.
		{name: "sandboxJwt without lifetime", spec: HDR(`{header: x, sandboxJwt: {audiences: [a]}}`), reject: "expirationSeconds: Required value"},
		{name: "sandboxJwt lifetime too short", spec: HDR(`{header: x, sandboxJwt: {audiences: [a], expirationSeconds: 299}}`), reject: "greater than or equal to 300"},
		{name: "sandboxJwt lifetime too long", spec: HDR(`{header: x, sandboxJwt: {audiences: [a], expirationSeconds: 3601}}`), reject: "less than or equal to 3600"},
		{name: "sandboxJwt lifetime 3600", spec: HDR(`{header: x, sandboxJwt: {audiences: [a], expirationSeconds: 3600}}`)},
		{name: "sandboxJwt without audiences", spec: HDR(`{header: x, sandboxJwt: {expirationSeconds: 300}}`), reject: "audiences: Required value"},
		{name: "sandboxJwt no audience", spec: HDR(`{header: x, sandboxJwt: {audiences: [], expirationSeconds: 300}}`), reject: "audiences"},
		{name: "sandboxJwt two audiences", spec: HDR(`{header: x, sandboxJwt: {audiences: [a, b], expirationSeconds: 300}}`), reject: "must have at most 1 item"},
		{name: "sandboxJwt audience with space", spec: HDR(`{header: x, sandboxJwt: {audiences: ["a b"], expirationSeconds: 300}}`), reject: "audiences"},
		{name: "sandboxJwt unknown field", spec: HDR(`{header: x, sandboxJwt: {audiences: [a], expirationSeconds: 300, subject: s}}`), reject: kept + "subject"},
		// D93: resignAwsSigV4.
		{name: "resignAwsSigV4", spec: `
sandboxSelector: {}
rules:
- https:
    hosts: ["*.s3.eu-west-1.amazonaws.com", sts.eu-west-1.amazonaws.com]
    effects: {resignAwsSigV4: {credentialUri: "boxe-secret://aws.boxe.dev/role/arn:aws:iam::123456789012:role/research-sandbox"}}
- https:
    hosts: [store.example.com]
    effects: {resignAwsSigV4: {credentialUri: "boxe-secret://k8s.boxe.dev/team/minio-keys", endpoint: {region: us-east-1, service: s3}}}`},
		{name: "resignAwsSigV4 on http", spec: `{sandboxSelector: {}, rules: [{http: {hosts: [a.b], allowCleartextCredential: true, effects: {resignAwsSigV4: {credentialUri: "URI"}}}}]}`,
			reject: "resignAwsSigV4 is for https rules only"},
		{name: "replaceHeaders and resignAwsSigV4", spec: `{sandboxSelector: {}, rules: [{https: {hosts: [a.b], effects: {replaceHeaders: [{header: x, credentialUri: "URI"}], resignAwsSigV4: {credentialUri: "URI"}}}}]}`,
			reject: "exactly one of the fields in [replaceHeaders resignAwsSigV4 sandboxToken] must be set"},
		{name: "resignAwsSigV4 without URI", spec: `{sandboxSelector: {}, rules: [{https: {hosts: [a.b], effects: {resignAwsSigV4: {}}}}]}`,
			reject: "credentialUri: Required value"},
		{name: "resignAwsSigV4 roleArn", spec: `{sandboxSelector: {}, rules: [{https: {hosts: [a.b], effects: {resignAwsSigV4: {credentialUri: "URI", roleArn: "arn:aws:iam::123456789012:role/r"}}}}]}`,
			reject: kept + "roleArn"},
		{name: "resignAwsSigV4 roleArn alone", spec: `{sandboxSelector: {}, rules: [{https: {hosts: [a.b], effects: {resignAwsSigV4: {roleArn: "arn:aws:iam::123456789012:role/r"}}}}]}`,
			reject: "credentialUri: Required value"},
		{name: "resignAwsSigV4 endpoint without service", spec: `{sandboxSelector: {}, rules: [{https: {hosts: [a.b], effects: {resignAwsSigV4: {credentialUri: "URI", endpoint: {region: us-east-1}}}}}]}`,
			reject: "service: Required value"},
		{name: "resignAwsSigV4 endpoint upper case", spec: `{sandboxSelector: {}, rules: [{https: {hosts: [a.b], effects: {resignAwsSigV4: {credentialUri: "URI", endpoint: {region: US-EAST-1, service: s3}}}}}]}`,
			reject: "endpoint.region"},
		// P4.6: sandboxToken. The audience and the hosts' domain are the
		// install's, checked by the compiler, not the schema.
		{name: "sandboxToken", spec: `
sandboxSelector: {}
rules:
- https:
    hosts: [8080-b.research.sandboxes.internal, "*.direct.research.sandboxes.internal"]
    effects: {sandboxToken: {audience: boxe-ingress}}`},
		{name: "sandboxToken on http", spec: `{sandboxSelector: {}, rules: [{http: {hosts: [a.b], allowCleartextCredential: true, effects: {sandboxToken: {audience: boxe-ingress}}}}]}`,
			reject: "sandboxToken is for https rules only"},
		{name: "sandboxToken without audience", spec: `{sandboxSelector: {}, rules: [{https: {hosts: [a.b], effects: {sandboxToken: {}}}}]}`,
			reject: "audience: Required value"},
		{name: "sandboxToken empty audience", spec: `{sandboxSelector: {}, rules: [{https: {hosts: [a.b], effects: {sandboxToken: {audience: ""}}}}]}`,
			reject: "audience"},
		{name: "sandboxToken audience with space", spec: `{sandboxSelector: {}, rules: [{https: {hosts: [a.b], effects: {sandboxToken: {audience: "boxe ingress"}}}}]}`,
			reject: "audience"},
		{name: "sandboxToken audience too long", spec: fmt.Sprintf(`{sandboxSelector: {}, rules: [{https: {hosts: [a.b], effects: {sandboxToken: {audience: %q}}}}]}`, strings.Repeat("a", 257)),
			reject: "audience"},
		{name: "sandboxToken unknown field", spec: `{sandboxSelector: {}, rules: [{https: {hosts: [a.b], effects: {sandboxToken: {audience: boxe-ingress, expirationSeconds: 60}}}}]}`,
			reject: kept + "expirationSeconds"},
		{name: "misspelled routes", spec: `{sandboxSelector: {}, rules: [{https: {hosts: [a.b], rotues: [{methods: [GET]}]}}]}`,
			reject: kept + "rotues"},
		{name: "unknown top-level field", spec: `{sandboxSelector: {}, rules: [{https: {hosts: [a.b]}}], future: {x: 1}}`,
			reject: kept + "future"},
		{name: "unknown selector field", spec: `{sandboxSelector: {matchLabelz: {a: b}}, rules: [{https: {hosts: [a.b]}}]}`,
			reject: kept + "matchLabelz"},
		{name: "unknown field still validated around", spec: `{sandboxSelector: {}, rules: [{https: {hosts: [a.b], ports: [0], typo: 1}}]}`,
			reject: "should be greater than or equal to 1"},
		{name: "sandboxToken and replaceHeaders", spec: `{sandboxSelector: {}, rules: [{https: {hosts: [a.b], effects: {replaceHeaders: [{header: x, credentialUri: "URI"}], sandboxToken: {audience: boxe-ingress}}}}]}`,
			reject: "exactly one of the fields in [replaceHeaders resignAwsSigV4 sandboxToken] must be set"},
		{name: "sandboxToken and resignAwsSigV4", spec: `{sandboxSelector: {}, rules: [{https: {hosts: [a.b], effects: {resignAwsSigV4: {credentialUri: "URI"}, sandboxToken: {audience: boxe-ingress}}}}]}`,
			reject: "exactly one of the fields in [replaceHeaders resignAwsSigV4 sandboxToken] must be set"},
	}
	// D90: the credential URI grammar, as internal/credentialuri.Parse
	// (Substrate's rejection list, and boxe's own). Every effect that takes
	// a URI has the same pattern.
	for _, uri := range []string{
		"https://k8s.boxe.dev/ns/name/key",
		"boxe-secret://k8s.boxe.dev/provider",
		"boxe-secret://k8s.boxe.dev//provider/secret",
		"boxe-secret://k8s.boxe.dev/provider/secret/",
		"boxe-secret://k8s.boxe.dev:443/provider/secret",
		"boxe-secret://k8s.boxe.dev/provider/sec%2Fret",
		"boxe-secret://k8s.boxe.dev/provider/sec%2Dret",
		"boxe-secret://user@k8s.boxe.dev/a/b",
		"boxe-secret://k8s.boxe.dev/a/b?x=1",
		"boxe-secret://k8s.boxe.dev/a/b?",
		"boxe-secret://k8s.boxe.dev/a/b#f",
		"boxe-secret://K8s.boxe.dev/a/b",
		"boxe-secret://k8s_boxe.dev/a/b",
		"boxe-secret://k8s.boxe.dev/a/../b",
		"boxe-secret://k8s.boxe.dev/a/b c",
		"boxe-secret://k8s.boxe.dev/a/" + strings.Repeat("b", 4096),
	} {
		cases = append(cases,
			struct{ name, spec, reject string }{name: fmt.Sprintf("credentialUri %q", uri), spec: HDR(fmt.Sprintf(`{header: x, credentialUri: %q}`, uri)), reject: "credentialUri"},
			struct{ name, spec, reject string }{name: fmt.Sprintf("resignAwsSigV4 credentialUri %q", uri), spec: fmt.Sprintf(`{sandboxSelector: {}, rules: [{https: {hosts: [a.b], effects: {resignAwsSigV4: {credentialUri: %q}}}}]}`, uri), reject: "credentialUri"})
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
			if err := yaml.Unmarshal([]byte(strings.ReplaceAll(tc.spec, `"URI"`, `"boxe-secret://k8s.boxe.dev/team/s/k"`)), &spec); err != nil {
				t.Fatal(err)
			}
			obj := &unstructured.Unstructured{Object: map[string]any{"spec": spec}}
			obj.SetAPIVersion(v1alpha1.GroupVersion.String())
			obj.SetKind("EgressPolicy")
			obj.SetNamespace("default")
			obj.SetName(fmt.Sprintf("case-%d", i))
			err := c.Create(ctx, obj, client.FieldValidation("Strict"))
			if field, ok := strings.CutPrefix(tc.reject, kept); ok {
				if err != nil {
					t.Fatalf("rejected: %v; want the unknown field %s accepted and kept (D82)", err, field)
				}
				got := &unstructured.Unstructured{}
				got.SetGroupVersionKind(obj.GroupVersionKind())
				if err := c.Get(ctx, client.ObjectKeyFromObject(obj), got); err != nil {
					t.Fatal(err)
				}
				if b, _ := json.Marshal(got.Object["spec"]); !strings.Contains(string(b), `"`+field+`":`) {
					t.Fatalf("the unknown field %s was pruned: %s", field, b)
				}
				return
			}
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

// TestCredentialURIPattern holds the CRD's credentialUri pattern, at every
// place it appears, to internal/credentialuri.Pattern, which Parse and its
// tests share (D90).
func TestCredentialURIPattern(t *testing.T) {
	b, err := os.ReadFile("../../deploy/crd/boxe.samueltorres.github.io_egresspolicies.yaml")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, line := range strings.Split(string(b), "\n") {
		l := strings.TrimSpace(line)
		if !strings.HasPrefix(l, "pattern: ^boxe-secret://") {
			continue
		}
		n++
		if got := strings.TrimPrefix(l, "pattern: "); got != credentialuri.Pattern {
			t.Errorf("CRD pattern %s\nwant %s", got, credentialuri.Pattern)
		}
	}
	// replaceHeaders[].credentialUri and resignAwsSigV4.credentialUri, on
	// http and https rules.
	if n != 4 {
		t.Errorf("%d credentialUri patterns in the CRD, want 4", n)
	}
}
