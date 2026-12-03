package credprovider

import (
	"os"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
)

func TestParseProviders(t *testing.T) {
	regs, err := ParseProviders(`[{"name":"k8s.boxe.dev"},{"name":"aws.boxe.dev"},
		{"name":"vault.example.com","address":"vault-provider.boxe-system.svc:50051","serviceAccount":"vault-provider"}]`, "boxe.local")
	if err != nil {
		t.Fatal(err)
	}
	want := []Registration{
		{Name: "k8s.boxe.dev", Address: "boxe-credprovider-k8s.boxe-system.svc:9443"},
		{Name: "aws.boxe.dev", Address: "boxe-credprovider-aws.boxe-system.svc:9443"},
		{Name: "vault.example.com", Address: "vault-provider.boxe-system.svc:50051"},
	}
	ids := []string{"spiffe://boxe.local/ns/boxe-system/sa/boxe-credprovider-k8s", "spiffe://boxe.local/ns/boxe-system/sa/boxe-credprovider-aws",
		"spiffe://boxe.local/ns/boxe-system/sa/vault-provider"}
	if len(regs) != len(want) {
		t.Fatalf("regs %+v", regs)
	}
	for i, r := range regs {
		if r.Name != want[i].Name || r.Address != want[i].Address || r.SPIFFEID.String() != ids[i] {
			t.Errorf("reg %d: %+v", i, r)
		}
	}
	// A single object, as Substrate's flag takes.
	if regs, err := ParseProviders(`{"name":"k8s.boxe.dev","address":"other.boxe-system.svc:1"}`, "boxe.local"); err != nil || len(regs) != 1 || regs[0].Address != "other.boxe-system.svc:1" {
		t.Errorf("one object: %+v %v", regs, err)
	}
	// Turned off.
	if regs, err := ParseProviders(` {"enabled":false} `, "boxe.local"); err != nil || len(regs) != 0 {
		t.Errorf("enabled false: %+v %v", regs, err)
	}
	for name, raw := range map[string]string{
		"empty":                       ``,
		"empty array":                 `[]`,
		"a string":                    `"k8s.boxe.dev"`,
		"unknown key":                 `{"name":"k8s.boxe.dev","rpcs":["FetchSecret"]}`,
		"enabled false with a name":   `{"enabled":false,"name":"k8s.boxe.dev"}`,
		"array entry enabled false":   `[{"name":"k8s.boxe.dev"},{"enabled":false}]`,
		"no name":                     `{"address":"a.b:1"}`,
		"name twice":                  `[{"name":"k8s.boxe.dev"},{"name":"k8s.boxe.dev"}]`,
		"upper-case name":             `{"name":"K8s.boxe.dev"}`,
		"third party without address": `{"name":"vault.example.com","serviceAccount":"v"}`,
		"third party without sa":      `{"name":"vault.example.com","address":"v.boxe-system.svc:1"}`,
		"address without port":        `{"name":"k8s.boxe.dev","address":"a.b"}`,
		"address port zero":           `{"name":"k8s.boxe.dev","address":"a.b:0"}`,
		"address leading zero":        `{"name":"k8s.boxe.dev","address":"a.b:080"}`,
		"address IP literal":          `{"name":"k8s.boxe.dev","address":"[::1]:9443"}`,
		"bad service account":         `{"name":"k8s.boxe.dev","serviceAccount":"Bad_SA"}`,
		"trailing data":               `{"name":"k8s.boxe.dev"} {}`,
	} {
		if regs, err := ParseProviders(raw, "boxe.local"); err == nil {
			t.Errorf("%s: accepted: %+v", name, regs)
		}
	}
}

// TestShippedProviders: the install's credentialProviders selects both
// bundled providers at their Services, pinned to their service accounts.
func TestShippedProviders(t *testing.T) {
	b, err := os.ReadFile("../../bin/chart/boxe/templates/settings.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, doc := range strings.Split(string(b), "\n---\n") {
		var cm struct {
			Kind     string
			Metadata struct{ Name string }
			Data     map[string]string
		}
		if err := yaml.Unmarshal([]byte(doc), &cm); err != nil {
			t.Fatal(err)
		}
		if cm.Kind != "ConfigMap" || cm.Metadata.Name != "boxe-install" {
			continue
		}
		regs, err := ParseProviders(cm.Data["credentialProviders"], cm.Data["trustDomain"])
		if err != nil {
			t.Fatal(err)
		}
		if len(regs) != 2 || regs[0].SPIFFEID.String() != "spiffe://boxe.local/ns/boxe-system/sa/"+ServiceAccount ||
			regs[1].SPIFFEID.String() != "spiffe://boxe.local/ns/boxe-system/sa/"+AWSServiceAccount {
			t.Errorf("shipped providers %+v", regs)
		}
		return
	}
	t.Fatal("no boxe-install ConfigMap in namespace.yaml")
}
