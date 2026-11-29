package installsettings

import (
	"context"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

func cm(data map[string]string) *corev1.ConfigMap {
	return &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: Namespace, Name: Name}, Data: data}
}

func TestFromConfigMap(t *testing.T) {
	good := map[string]string{KeyTrustDomain: "example.org", KeyIngressDomain: "sb.example.org", KeyIngressAudience: "boxe-ingress", KeyCredentialProviders: "[]"}
	s, err := FromConfigMap(cm(good))
	if err != nil || s != (Settings{TrustDomain: "example.org", IngressDomain: "sb.example.org", IngressAudience: "boxe-ingress", CredentialProviders: "[]"}) {
		t.Fatalf("%+v %v", s, err)
	}
	withP := func(m map[string]string) map[string]string { m[KeyCredentialProviders] = "[]"; return m }
	for name, tc := range map[string]struct {
		data map[string]string
		want string
	}{
		"no trust domain":    {withP(map[string]string{KeyIngressDomain: "a.b", KeyIngressAudience: "x"}), "no key trustDomain"},
		"no ingress domain":  {withP(map[string]string{KeyTrustDomain: "a", KeyIngressAudience: "x"}), "no key ingressDomain"},
		"no audience":        {withP(map[string]string{KeyTrustDomain: "a", KeyIngressDomain: "a.b"}), "no key ingressAudience"},
		"no registry":        {map[string]string{KeyTrustDomain: "a", KeyIngressDomain: "a.b", KeyIngressAudience: "x"}, "no key credentialProviders"},
		"empty registry":     {map[string]string{KeyTrustDomain: "a", KeyIngressDomain: "a.b", KeyIngressAudience: "x", KeyCredentialProviders: ""}, "empty"},
		"bad registry":       {map[string]string{KeyTrustDomain: "a", KeyIngressDomain: "a.b", KeyIngressAudience: "x", KeyCredentialProviders: "- name: X"}, "credentialProviders[0]"},
		"bad trust domain":   {withP(map[string]string{KeyTrustDomain: "Boxe/Local", KeyIngressDomain: "a.b", KeyIngressAudience: "x"}), "invalid character"},
		"one-label domain":   {withP(map[string]string{KeyTrustDomain: "a", KeyIngressDomain: "internal", KeyIngressAudience: "x"}), "at least two labels"},
		"upper-case domain":  {withP(map[string]string{KeyTrustDomain: "a", KeyIngressDomain: "Sb.Example", KeyIngressAudience: "x"}), "ingress domain"},
		"empty audience":     {withP(map[string]string{KeyTrustDomain: "a", KeyIngressDomain: "a.b", KeyIngressAudience: ""}), "ingress audience"},
		"empty trust domain": {withP(map[string]string{KeyTrustDomain: "", KeyIngressDomain: "a.b", KeyIngressAudience: "x"}), "empty"},
	} {
		if _, err := FromConfigMap(cm(tc.data)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want an error containing %q", name, err, tc.want)
		}
	}
	if _, err := FromConfigMap(nil); err == nil {
		t.Error("a nil ConfigMap was accepted")
	}
}

func TestRead(t *testing.T) {
	kube := fake.NewClientset(cm(map[string]string{KeyTrustDomain: "example.org", KeyIngressDomain: "sb.example.org", KeyIngressAudience: "aud", KeyCredentialProviders: "[]"}))
	s, err := Read(context.Background(), kube)
	if err != nil || s.TrustDomain != "example.org" || s.IngressDomain != "sb.example.org" || s.IngressAudience != "aud" {
		t.Fatalf("%+v %v", s, err)
	}
	if _, err := Read(context.Background(), fake.NewClientset()); !apierrors.IsNotFound(err) {
		t.Errorf("missing ConfigMap: %v, want NotFound", err)
	}
}

func TestParseProviders(t *testing.T) {
	const good = `
- name: k8s.boxe.dev
  address: boxe-credprovider-k8s.boxe-system.svc:9443
  spiffeId: spiffe://boxe.local/ns/boxe-system/sa/boxe-credprovider-k8s
  rpcs: [FetchSecret, FetchAWSCredentials]
- name: vault.example.com
  address: vault-provider.boxe-system.svc:50051
  spiffeId: spiffe://boxe.local/ns/boxe-system/sa/vault-provider
  rpcs: [FetchSecret]
`
	ps, err := ParseProviders(good, "boxe.local")
	if err != nil || len(ps) != 2 || !ps[0].Serves(RPCFetchAWSCredentials) || ps[1].Serves(RPCFetchAWSCredentials) || ps[1].Address != "vault-provider.boxe-system.svc:50051" {
		t.Fatalf("%+v %v", ps, err)
	}
	if ps, err := ParseProviders("[]", "boxe.local"); err != nil || ps == nil || len(ps) != 0 {
		t.Errorf("empty list: %v %v", ps, err)
	}
	entry := func(name, addr, id, rpcs string) string {
		return "- {name: " + name + ", address: " + addr + ", spiffeId: " + id + ", rpcs: " + rpcs + "}"
	}
	const id = "spiffe://boxe.local/ns/boxe-system/sa/p"
	for name, c := range map[string]struct{ raw, want string }{
		"not a list":         {"name: x", "YAML list"},
		"unknown field":      {"- {name: a.b, address: a:1, spiffeId: " + id + ", rpcs: [FetchSecret], tls: false}", "unknown field"},
		"bad name":           {entry("A_B", "a:1", id, "[FetchSecret]"), "DNS-1123"},
		"duplicate name":     {entry("a.b", "a:1", id, "[FetchSecret]") + "\n" + entry("a.b", "b:1", id, "[FetchSecret]"), "twice"},
		"no port":            {entry("a.b", "a", id, "[FetchSecret]"), "address"},
		"bad port":           {entry("a.b", "a:99999", id, "[FetchSecret]"), "address"},
		"URL address":        {entry("a.b", "https://a:1", id, "[FetchSecret]"), "address"},
		"no SPIFFE ID":       {entry("a.b", "a:1", "\"\"", "[FetchSecret]"), "spiffeId"},
		"other trust domain": {entry("a.b", "a:1", "spiffe://evil/ns/boxe-system/sa/p", "[FetchSecret]"), "install namespace"},
		"Team namespace":     {entry("a.b", "a:1", "spiffe://boxe.local/ns/team-a/sa/p", "[FetchSecret]"), "install namespace"},
		"a Sandbox":          {entry("a.b", "a:1", "spiffe://boxe.local/ns/boxe-system/sandbox/p", "[FetchSecret]"), "install namespace"},
		"no RPC":             {entry("a.b", "a:1", id, "[]"), "rpcs"},
		"unknown RPC":        {entry("a.b", "a:1", id, "[FetchCredential]"), "FetchCredential"},
		"repeated RPC":       {entry("a.b", "a:1", id, "[FetchSecret, FetchSecret]"), "twice"},
		"blank":              {"  ", "empty"},
	} {
		if _, err := ParseProviders(c.raw, "boxe.local"); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want an error containing %q", name, err, c.want)
		}
	}
}
