package policy

import (
	"testing"

	"sigs.k8s.io/yaml"

	"github.com/samueltorres/boxe/api/v1alpha1"
)

func mustPolicy(t *testing.T, name, spec string) *v1alpha1.EgressPolicy {
	t.Helper()
	p := &v1alpha1.EgressPolicy{}
	p.Name, p.Namespace = name, "ns"
	if err := yaml.UnmarshalStrict([]byte(spec), &p.Spec); err != nil {
		t.Fatal(err)
	}
	return p
}

func switched(p *v1alpha1.EgressPolicy) *v1alpha1.EgressPolicy {
	c := p.DeepCopy()
	c.Spec.EnforcementMode = v1alpha1.EnforcementModeEnforce
	return c
}

// TestCompare covers what switching an Audit policy to Enforce changes, as
// boxectl lint reports it (D41, D47 as amended).
func TestCompare(t *testing.T) {
	cases := []struct {
		name, enforce, audit, pattern string
		want                          string
	}{
		{"credential appears, routes and verdict unchanged",
			`{sandboxSelector: {}, rules: [{https: {hosts: ["*.example.com"]}}]}`,
			`{sandboxSelector: {}, enforcementMode: Audit, rules: [{https: {hosts: [api.example.com], effects: {replaceHeaders: [{header: x-api-key, credentialUri: "boxe-secret://k8s.boxe.dev/research/s/k"}]}}}]}`,
			"api.example.com", "changes the credential injected"},
		{"same pattern, both any",
			`{sandboxSelector: {}, rules: [{https: {hosts: [a.example.com]}}]}`,
			`{sandboxSelector: {}, enforcementMode: Audit, rules: [{https: {hosts: [a.example.com]}}]}`,
			"a.example.com", "unchanged"},
		{"more specific, both any, no credential",
			`{sandboxSelector: {}, rules: [{https: {hosts: ["*.example.com"]}}]}`,
			`{sandboxSelector: {}, enforcementMode: Audit, rules: [{https: {hosts: [a.example.com]}}]}`,
			"a.example.com", "unchanged"},
		{"routes narrowed",
			`{sandboxSelector: {}, rules: [{https: {hosts: ["*.example.com"], routes: [{methods: [GET]}]}}]}`,
			`{sandboxSelector: {}, enforcementMode: Audit, rules: [{https: {hosts: [a.example.com], routes: [{methods: [GET], paths: [/x/**]}]}}]}`,
			"a.example.com", "narrows"},
		{"routes added up",
			`{sandboxSelector: {}, rules: [{https: {hosts: [a.example.com], routes: [{methods: [GET]}]}}]}`,
			`{sandboxSelector: {}, enforcementMode: Audit, rules: [{https: {hosts: [a.example.com], routes: [{methods: [POST]}]}}]}`,
			"a.example.com", "widens"},
		{"inspect to passthrough",
			`{sandboxSelector: {}, rules: [{https: {hosts: ["*.example.com"]}}]}`,
			`{sandboxSelector: {}, enforcementMode: Audit, rules: [{tlsPassthrough: {hosts: [a.example.com], ports: [443]}}]}`,
			"a.example.com", "widens"},
		// Conflicts are found across modes (D42), so a pair that conflicts
		// is rejected before the switch too: nothing changes.
		{"already conflicting",
			`{sandboxSelector: {}, rules: [{https: {hosts: [a.example.com]}}]}`,
			`{sandboxSelector: {}, enforcementMode: Audit, rules: [{https: {hosts: [a.example.com], effects: {replaceHeaders: [{header: x-api-key, credentialUri: "boxe-secret://k8s.boxe.dev/research/s/k"}]}}}]}`,
			"a.example.com", "unchanged"},
		{"routes: [] replaces any",
			`{sandboxSelector: {}, rules: [{https: {hosts: ["*"]}}]}`,
			`{sandboxSelector: {}, enforcementMode: Audit, rules: [{https: {hosts: ["*.example.com"], routes: []}}]}`,
			"*.example.com", "narrows"},
	}
	for _, c := range cases {
		e, a := mustPolicy(t, "e", c.enforce), mustPolicy(t, "a", c.audit)
		before := Compile([]*v1alpha1.EgressPolicy{e, a})
		after := Compile([]*v1alpha1.EgressPolicy{e, switched(a)})
		pattern, err := ParseHostPattern(c.pattern)
		if err != nil {
			t.Fatal(err)
		}
		got := Compare(before, after, pattern, LegTLS, 443)
		if got.String() != c.want && !(c.want == "narrows" && got.Narrows && !got.Widens) {
			t.Errorf("%s: got %q (%+v), want %q", c.name, got, got, c.want)
		}
		if (c.want == "unchanged") != got.Same() {
			t.Errorf("%s: Same() = %v", c.name, got.Same())
		}
	}
}
