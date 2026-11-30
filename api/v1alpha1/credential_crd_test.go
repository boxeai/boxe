package v1alpha1_test

import (
	"context"
	"os"
	"slices"
	"strings"
	"testing"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/yaml"

	"github.com/samueltorres/boxe/api/v1alpha1"
	"github.com/samueltorres/boxe/deploy/crd"
)

func credentialCRD(t *testing.T, manifest []byte) *apiextensionsv1.CustomResourceDefinition {
	t.Helper()
	var c apiextensionsv1.CustomResourceDefinition
	if err := yaml.UnmarshalStrict(manifest, &c); err != nil {
		t.Fatal(err)
	}
	if len(c.Spec.Versions) != 1 || c.Spec.Versions[0].Name != v1alpha1.GroupVersion.Version {
		t.Fatalf("unexpected CRD %s with %d versions", c.Name, len(c.Spec.Versions))
	}
	return &c
}

// TestCredentialCRDNames: both kinds are cluster-scoped (only admins write
// them), in category boxe, with a status subresource.
func TestCredentialCRDNames(t *testing.T) {
	for _, c := range []struct {
		manifest            []byte
		kind, plural, short string
	}{
		{crd.CredentialProviders, "CredentialProvider", "credentialproviders", "credprovider"},
		{crd.CredentialGrants, "CredentialGrant", "credentialgrants", "credgrant"},
	} {
		d := credentialCRD(t, c.manifest)
		n := d.Spec.Names
		if d.Name != c.plural+"."+v1alpha1.GroupVersion.Group || n.Kind != c.kind || n.Plural != c.plural || n.ListKind != c.kind+"List" {
			t.Errorf("%s: names %+v", d.Name, n)
		}
		if !slices.Equal(n.ShortNames, []string{c.short}) || !slices.Equal(n.Categories, []string{"boxe"}) {
			t.Errorf("%s: shortNames %v, categories %v", d.Name, n.ShortNames, n.Categories)
		}
		if d.Spec.Scope != apiextensionsv1.ClusterScoped {
			t.Errorf("%s: scope %s, want Cluster: only admins write it", d.Name, d.Spec.Scope)
		}
		if v := d.Spec.Versions[0]; v.Subresources == nil || v.Subresources.Status == nil {
			t.Errorf("%s: status is not a subresource", d.Name)
		}
	}
}

// credentialFields is every spec field of the two kinds: each is required,
// so no absence ever allows more. A field added to either fails
// TestCredentialSchemaNoWidening until it is listed here.
var credentialFields = map[string]map[string]noWidenField{
	"CredentialProvider": {
		"spec.address":        {required: true},
		"spec.serviceAccount": {required: true},
		"spec.rpcs":           {required: true},
	},
	"CredentialGrant": {
		"spec.sandboxNamespace": {required: true},
		"spec.secretNamespaces": {required: true},
	},
}

// TestCredentialSchemaNoWidening holds both schemas to the no-widening
// rule: every field listed, no defaults, no unknown fields, no selector.
func TestCredentialSchemaNoWidening(t *testing.T) {
	for kind, manifest := range map[string][]byte{"CredentialProvider": crd.CredentialProviders, "CredentialGrant": crd.CredentialGrants} {
		root := credentialCRD(t, manifest).Spec.Versions[0].Schema.OpenAPIV3Schema
		if !slices.Contains(root.Required, "spec") {
			t.Errorf("%s: spec is not required", kind)
		}
		var seen []string
		walkSpec(t, credentialFields[kind], "spec", root.Properties["spec"], &seen)
		for fp := range credentialFields[kind] {
			if !slices.Contains(seen, fp) {
				t.Errorf("%s: credentialFields lists %s, which the schema does not have", kind, fp)
			}
		}
		for _, fp := range seen {
			if strings.Contains(strings.ToLower(fp), "selector") {
				t.Errorf("%s: %s is a selector, whose absence would match everything", kind, fp)
			}
		}
	}
}

// TestCredentialCRDSchema applies both CRDs to a real kube-apiserver and
// checks what they accept and refuse.
func TestCredentialCRDSchema(t *testing.T) {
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
	create := func(kind, name, spec string) error {
		u := &unstructured.Unstructured{}
		if err := yaml.Unmarshal([]byte("apiVersion: boxe.samueltorres.github.io/v1alpha1\nkind: "+kind+"\nmetadata: {name: \""+name+"\"}\nspec: "+spec), &u.Object); err != nil {
			t.Fatal(err)
		}
		return c.Create(ctx, u, client.FieldValidation("Strict"))
	}
	const p, g = "CredentialProvider", "CredentialGrant"
	cases := []struct {
		name, kind, obj, spec, reject string
	}{
		{name: "k8s provider", kind: p, obj: "k8s.boxe.dev", spec: "{address: 'boxe-credprovider-k8s.boxe-system.svc:9443', serviceAccount: boxe-credprovider-k8s, rpcs: [FetchSecret, FetchAWSCredentials]}"},
		{name: "third-party provider", kind: p, obj: "vault.example.com", spec: "{address: 'vault:65535', serviceAccount: vault, rpcs: [FetchSecret]}"},
		{name: "upper-case name", kind: p, obj: "Vault.example.com", spec: "{address: 'vault:1', serviceAccount: vault, rpcs: [FetchSecret]}", reject: "metadata.name"},
		{name: "no address", kind: p, obj: "p1", spec: "{serviceAccount: v, rpcs: [FetchSecret]}", reject: "spec.address: Required value"},
		{name: "no port", kind: p, obj: "p2", spec: "{address: vault, serviceAccount: v, rpcs: [FetchSecret]}", reject: "spec.address"},
		{name: "port 0", kind: p, obj: "p3", spec: "{address: 'vault:0', serviceAccount: v, rpcs: [FetchSecret]}", reject: "spec.address"},
		{name: "port too large", kind: p, obj: "p4", spec: "{address: 'vault:65536', serviceAccount: v, rpcs: [FetchSecret]}", reject: "spec.address"},
		{name: "a URL", kind: p, obj: "p5", spec: "{address: 'https://vault:1', serviceAccount: v, rpcs: [FetchSecret]}", reject: "spec.address"},
		{name: "an IP and port", kind: p, obj: "p5b", spec: "{address: '10.0.0.1:1', serviceAccount: v, rpcs: [FetchSecret]}"},
		{name: "no service account", kind: p, obj: "p6", spec: "{address: 'vault:1', rpcs: [FetchSecret]}", reject: "spec.serviceAccount: Required value"},
		{name: "a SPIFFE ID for a service account", kind: p, obj: "p7", spec: "{address: 'vault:1', serviceAccount: 'spiffe://boxe.local/ns/team-a/sa/x', rpcs: [FetchSecret]}", reject: "spec.serviceAccount"},
		{name: "no RPC", kind: p, obj: "p8", spec: "{address: 'vault:1', serviceAccount: v, rpcs: []}", reject: "spec.rpcs"},
		{name: "unknown RPC", kind: p, obj: "p9", spec: "{address: 'vault:1', serviceAccount: v, rpcs: [FetchCredential]}", reject: "spec.rpcs[0]"},
		{name: "repeated RPC", kind: p, obj: "p10", spec: "{address: 'vault:1', serviceAccount: v, rpcs: [FetchSecret, FetchSecret]}", reject: "Duplicate value"},
		{name: "a SPIFFE ID field", kind: p, obj: "p11", spec: "{address: 'vault:1', serviceAccount: v, rpcs: [FetchSecret], spiffeId: 'spiffe://x/y'}", reject: `unknown field "spec.spiffeId"`},
		{name: "grant", kind: g, obj: "research", spec: "{sandboxNamespace: research, secretNamespaces: [research, shared-keys]}"},
		{name: "grant with a dotted name", kind: g, obj: "research.shared", spec: "{sandboxNamespace: research, secretNamespaces: [shared-keys]}"},
		{name: "no Sandbox namespace", kind: g, obj: "g1", spec: "{secretNamespaces: [a]}", reject: "spec.sandboxNamespace: Required value"},
		{name: "no Secret namespaces", kind: g, obj: "g2", spec: "{sandboxNamespace: a}", reject: "spec.secretNamespaces: Required value"},
		{name: "empty Secret namespaces", kind: g, obj: "g3", spec: "{sandboxNamespace: a, secretNamespaces: []}", reject: "spec.secretNamespaces"},
		{name: "bad Sandbox namespace", kind: g, obj: "g4", spec: "{sandboxNamespace: 'Team_A', secretNamespaces: [a]}", reject: "spec.sandboxNamespace"},
		{name: "bad Secret namespace", kind: g, obj: "g5", spec: "{sandboxNamespace: a, secretNamespaces: [a.b]}", reject: "spec.secretNamespaces[0]"},
		{name: "repeated Secret namespace", kind: g, obj: "g6", spec: "{sandboxNamespace: a, secretNamespaces: [a, a]}", reject: "Duplicate value"},
		{name: "a wildcard", kind: g, obj: "g7", spec: "{sandboxNamespace: a, secretNamespaces: ['*']}", reject: "spec.secretNamespaces[0]"},
		{name: "a selector", kind: g, obj: "g8", spec: "{sandboxNamespace: a, secretNamespaces: [a], namespaceSelector: {}}", reject: `unknown field "spec.namespaceSelector"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := create(tc.kind, tc.obj, tc.spec)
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
}
