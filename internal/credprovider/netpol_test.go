package credprovider

import (
	"os"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"sigs.k8s.io/yaml"
)

// ClientLabel marks the pods the provider's NetworkPolicy admits to its gRPC
// port (D55). Only the boxe-egress pod template sets it.
const ClientLabel = "boxe.dev/credential-client"

func docs(t *testing.T, file, kind string) []string {
	t.Helper()
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, doc := range strings.Split(string(b), "\n---\n") {
		var m struct {
			Kind string `json:"kind"`
		}
		if err := yaml.Unmarshal([]byte(doc), &m); err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		if m.Kind == kind {
			out = append(out, doc)
		}
	}
	return out
}

// TestProviderNetworkPolicy: the provider's gRPC port is reachable only from
// boxe-system pods with the client label, its health port from anywhere
// (kubelet probes), and the label is on boxe-egress's pods and is not a
// selector of any Service, so a pod carrying it receives nothing.
func TestProviderNetworkPolicy(t *testing.T) {
	for _, p := range []struct{ file, name string }{
		{"../../deploy/boxe/boxe-credprovider-k8s.yaml", ServiceAccount},
		{"../../deploy/boxe/boxe-credprovider-aws.yaml", AWSServiceAccount},
	} {
		t.Run(p.name, func(t *testing.T) { checkProviderNetworkPolicy(t, p.file, p.name) })
	}
}

func checkProviderNetworkPolicy(t *testing.T, file, name string) {
	nps := docs(t, file, "NetworkPolicy")
	if len(nps) != 1 {
		t.Fatalf("%d NetworkPolicies, want 1", len(nps))
	}
	var np networkingv1.NetworkPolicy
	if err := yaml.UnmarshalStrict([]byte(nps[0]), &np); err != nil {
		t.Fatal(err)
	}
	// The pods the policy selects are the provider's own.
	for _, d := range docs(t, file, "Deployment") {
		var dep appsv1.Deployment
		if err := yaml.Unmarshal([]byte(d), &dep); err != nil {
			t.Fatal(err)
		}
		if dep.Spec.Template.Labels["app.kubernetes.io/name"] != name {
			t.Errorf("Deployment %s's pods are not selected by the NetworkPolicy", dep.Name)
		}
	}
	if np.Namespace != "boxe-system" || np.Spec.PodSelector.MatchLabels["app.kubernetes.io/name"] != name ||
		len(np.Spec.PolicyTypes) != 1 || np.Spec.PolicyTypes[0] != networkingv1.PolicyTypeIngress {
		t.Fatalf("policy %+v", np)
	}
	ports := map[int32]bool{}
	for _, r := range np.Spec.Ingress {
		if len(r.Ports) != 1 {
			t.Fatalf("rule %+v: want one port", r)
		}
		p := r.Ports[0].Port.IntVal
		ports[p] = true
		switch p {
		case 9443:
			if len(r.From) != 1 || r.From[0].NamespaceSelector != nil || r.From[0].IPBlock != nil ||
				len(r.From[0].PodSelector.MatchLabels) != 1 || r.From[0].PodSelector.MatchLabels[ClientLabel] != "true" {
				t.Errorf("9443 admits %+v, want only same-namespace pods with %s", r.From, ClientLabel)
			}
		case 8081:
		default:
			t.Errorf("unexpected port %d", p)
		}
	}
	if !ports[9443] || !ports[8081] {
		t.Fatalf("ports %v", ports)
	}

	deps := docs(t, "../../deploy/boxe/boxe-egress.yaml", "Deployment")
	found := false
	for _, d := range deps {
		var dep appsv1.Deployment
		if err := yaml.Unmarshal([]byte(d), &dep); err != nil {
			t.Fatal(err)
		}
		if dep.Name == GatewayServiceAccount {
			found = dep.Spec.Template.Labels[ClientLabel] == "true" && dep.Spec.Template.Spec.ServiceAccountName == GatewayServiceAccount
		}
	}
	if !found {
		t.Error("boxe-egress's pod template lacks the client label")
	}
	for _, f := range []string{"../../deploy/boxe/boxe-egress.yaml", file} {
		for _, d := range docs(t, f, "Service") {
			if strings.Contains(d, ClientLabel) {
				t.Errorf("%s: a Service selects on %s", f, ClientLabel)
			}
		}
	}
}
