package carotation

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The rotation configuration the chart renders (make render) loads, names
// every CA the signers read, with the pool Secrets the chart mounts, and
// gives each an age-out longer than any certificate its CA signs.
func TestChartConfig(t *testing.T) {
	b, err := os.ReadFile("../../bin/chart/boxe/templates/boxe-ca.yaml")
	if err != nil {
		t.Fatalf("%v (run make render)", err)
	}
	_, rest, ok := strings.Cut(string(b), "config.json: |\n")
	if !ok {
		t.Fatal("no config.json in the rendered ConfigMap")
	}
	line, _, _ := strings.Cut(rest, "\n")
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(strings.TrimSpace(line)), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	specs, _ := c.Specs()
	leaf := map[string]time.Duration{ // the longest certificate each CA signs
		"component-identity": 24 * time.Hour, "sandbox-identity": time.Hour, "token-issuer": 24 * time.Hour,
		"ingress-serving": 15 * time.Minute, "egress-mitm": 15 * time.Minute,
	}
	pools := map[string]string{
		"component-identity": "boxe-podcert-ca", "sandbox-identity": "boxe-identity-ca", "token-issuer": "boxe-identity-issuer-ca",
		"ingress-serving": "boxe-ingress-serving-ca", "egress-mitm": "boxe-egress-mitm-ca",
	}
	if len(specs) != len(Known) {
		t.Fatalf("%d CAs configured, want all %d", len(specs), len(Known))
	}
	for _, s := range specs {
		if s.PoolSecret != pools[s.Name] || s.SourceSecret != pools[s.Name]+"-source" {
			t.Errorf("%s: pool %s source %s", s.Name, s.PoolSecret, s.SourceSecret)
		}
		if s.AgeOut <= leaf[s.Name] {
			t.Errorf("%s: age-out %s is not longer than its %s certificates", s.Name, s.AgeOut, leaf[s.Name])
		}
	}
}
