package credprovider

import (
	"os"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/yaml"
)

func providerObj(t *testing.T, doc string) *unstructured.Unstructured {
	t.Helper()
	u := &unstructured.Unstructured{}
	if err := yaml.Unmarshal([]byte("apiVersion: boxe.samueltorres.github.io/v1alpha1\nkind: CredentialProvider\n"+doc), &u.Object); err != nil {
		t.Fatal(err)
	}
	return u
}

// TestValidateProvider: a registration resolves its SPIFFE ID in the
// install namespace of the given trust domain, and every malformed field
// refuses the whole object, as does a field this build does not know.
func TestValidateProvider(t *testing.T) {
	u := providerObj(t, "metadata: {name: vault.example.com}\nspec: {address: 'vault-provider.boxe-system.svc:50051', serviceAccount: vault-provider, rpcs: [FetchSecret]}")
	p, err := DecodeProvider(u)
	if err != nil {
		t.Fatal(err)
	}
	r, err := ValidateProvider(p, "boxe.local")
	if err != nil || r.Name != "vault.example.com" || r.SPIFFEID.String() != "spiffe://boxe.local/ns/boxe-system/sa/vault-provider" ||
		!r.Serves(RPCFetchSecret) || r.Serves(RPCFetchAWSCredentials) || r.Address != "vault-provider.boxe-system.svc:50051" {
		t.Fatalf("%+v %v", r, err)
	}
	if !strings.Contains(ProviderMessage(r), "spiffe://boxe.local/ns/boxe-system/sa/vault-provider") {
		t.Errorf("message %q does not name the pinned identity", ProviderMessage(r))
	}
	for name, c := range map[string]struct{ doc, want string }{
		"bad name":      {"metadata: {name: A_B}\nspec: {address: 'a:1', serviceAccount: p, rpcs: [FetchSecret]}", "DNS-1123"},
		"no port":       {"metadata: {name: a.b}\nspec: {address: a, serviceAccount: p, rpcs: [FetchSecret]}", "spec.address"},
		"bad port":      {"metadata: {name: a.b}\nspec: {address: 'a:99999', serviceAccount: p, rpcs: [FetchSecret]}", "spec.address"},
		"leading zero":  {"metadata: {name: a.b}\nspec: {address: 'a:0443', serviceAccount: p, rpcs: [FetchSecret]}", "spec.address"},
		"URL address":   {"metadata: {name: a.b}\nspec: {address: 'https://a:1', serviceAccount: p, rpcs: [FetchSecret]}", "spec.address"},
		"no SA":         {"metadata: {name: a.b}\nspec: {address: 'a:1', serviceAccount: '', rpcs: [FetchSecret]}", "spec.serviceAccount"},
		"SA with slash": {"metadata: {name: a.b}\nspec: {address: 'a:1', serviceAccount: 'team-a/p', rpcs: [FetchSecret]}", "spec.serviceAccount"},
		"no RPC":        {"metadata: {name: a.b}\nspec: {address: 'a:1', serviceAccount: p, rpcs: []}", "spec.rpcs"},
		"unknown RPC":   {"metadata: {name: a.b}\nspec: {address: 'a:1', serviceAccount: p, rpcs: [FetchCredential]}", "FetchCredential"},
		"repeated RPC":  {"metadata: {name: a.b}\nspec: {address: 'a:1', serviceAccount: p, rpcs: [FetchSecret, FetchSecret]}", "twice"},
		"unknown field": {"metadata: {name: a.b}\nspec: {address: 'a:1', serviceAccount: p, rpcs: [FetchSecret], namespace: team-a}", "does not decode"},
	} {
		p, err := DecodeProvider(providerObj(t, c.doc))
		if err == nil {
			_, err = ValidateProvider(p, "boxe.local")
		}
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want an error containing %q", name, err, c.want)
		}
	}
}

// TestShippedProviders: the install registers the two bundled providers,
// each pinned to its own service account and serving exactly its RPCs.
func TestShippedProviders(t *testing.T) {
	b, err := os.ReadFile("../../deploy/boxe/credential-providers.yaml")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"k8s.boxe.dev": "boxe-credprovider-k8s.boxe-system.svc:9443 spiffe://boxe.local/ns/boxe-system/sa/boxe-credprovider-k8s [FetchAWSCredentials FetchSecret]",
		"aws.boxe.dev": "boxe-credprovider-aws.boxe-system.svc:9443 spiffe://boxe.local/ns/boxe-system/sa/boxe-credprovider-aws [FetchAWSCredentials]",
	}
	n := 0
	for _, doc := range strings.Split(string(b), "\n---\n") {
		u := &unstructured.Unstructured{}
		if err := yaml.UnmarshalStrict([]byte(doc), &u.Object); err != nil {
			t.Fatal(err)
		}
		p, err := DecodeProvider(u)
		if err != nil {
			t.Fatal(err)
		}
		r, err := ValidateProvider(p, "boxe.local")
		if err != nil {
			t.Fatal(err)
		}
		if got := r.Address + " " + r.SPIFFEID.String() + " [" + strings.Join(r.RPCs, " ") + "]"; got != want[r.Name] {
			t.Errorf("provider %s: %s, want %s", r.Name, got, want[r.Name])
		}
		n++
	}
	if n != len(want) {
		t.Errorf("%d providers shipped, want %d", n, len(want))
	}
}
