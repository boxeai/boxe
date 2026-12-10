package lint

import (
	"strings"
	"testing"

	"github.com/boxeai/boxe/internal/policyfile"
)

func TestRunWithCluster(t *testing.T) {
	const raw = `apiVersion: boxe.ai/v1alpha1
kind: EgressPolicy
metadata:
  name: agent-policy
  namespace: research
spec:
  sandboxSelector:
    matchLabels:
      boxe.ai/class: nonexistent-class
  rules:
  - https:
      hosts: [api.example.com]
      routes:
      - methods: [POST]
        paths: [/v1/run]
      effects:
        replaceHeaders:
        - header: authorization
          credentialUri: boxe-secret://vault.example.com/team/token
`
	set, err := policyfile.Load([]string{"-"}, strings.NewReader(raw), "research")
	if err != nil {
		t.Fatal(err)
	}

	// Offline: reports BX308 (info), no BX401-BX403.
	offline := Run(set)
	if !hasCode(offline, CredentialProvider.Code) {
		t.Fatalf("expected offline BX308, got %+v", offline)
	}
	if hasCode(offline, ClusterProviderMissing.Code) || hasCode(offline, ClusterSelectorUnmatched.Code) || hasCode(offline, ClusterNamespaceUnfenced.Code) {
		t.Fatalf("unexpected cluster finding offline: %+v", offline)
	}

	// With cluster context: missing provider (BX401), unmatched selector (BX402), unfenced namespace (BX403), and BX308 suppressed.
	cc := &ClusterContext{
		RegisteredProviders: map[string]bool{"k8s.boxe.ai": true, "aws.boxe.ai": true},
		ClassLabels:         []map[string]string{{"boxe.ai/class": "coding"}},
		NamespaceFenced:     map[string]bool{"research": false},
	}
	got := RunWithCluster(set, cc)
	if hasCode(got, CredentialProvider.Code) {
		t.Errorf("BX308 should be suppressed when cluster providers are known: %+v", got)
	}
	for _, want := range []string{ClusterProviderMissing.Code, ClusterSelectorUnmatched.Code, ClusterNamespaceUnfenced.Code} {
		if !hasCode(got, want) {
			t.Errorf("expected %s, got %+v", want, got)
		}
	}

	// Matching cluster context: zero BX4xx findings.
	ccGood := &ClusterContext{
		RegisteredProviders: map[string]bool{"vault.example.com": true},
		ClassLabels:         []map[string]string{{"boxe.ai/class": "nonexistent-class"}},
		NamespaceFenced:     map[string]bool{"research": true},
	}
	gotGood := RunWithCluster(set, ccGood)
	for _, bad := range []string{ClusterProviderMissing.Code, ClusterSelectorUnmatched.Code, ClusterNamespaceUnfenced.Code} {
		if hasCode(gotGood, bad) {
			t.Errorf("unexpected %s in matching cluster: %+v", bad, gotGood)
		}
	}
}

func hasCode(fs []Finding, code string) bool {
	for _, f := range fs {
		if f.Code == code {
			return true
		}
	}
	return false
}
