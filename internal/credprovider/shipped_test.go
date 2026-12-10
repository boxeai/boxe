package credprovider

import (
	"os"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"

	"github.com/boxeai/boxe/internal/installsettings"
)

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
		regs, err := installsettings.ParseCredentialProviders(cm.Data["credentialProviders"], cm.Data["trustDomain"])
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
