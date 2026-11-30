package ctl

import (
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/samueltorres/boxe/api/v1alpha1"
)

func apiPolicy(mode v1alpha1.EnforcementMode) *v1alpha1.EgressPolicy {
	return &v1alpha1.EgressPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "coding", Namespace: "research", ResourceVersion: "42",
			Annotations: map[string]string{"kubectl.kubernetes.io/last-applied-configuration": "{}"}},
		Spec: v1alpha1.EgressPolicySpec{
			SandboxSelector: metav1.LabelSelector{MatchLabels: map[string]string{"boxe.dev/profile": "coding"}},
			EnforcementMode: mode,
			Rules: []v1alpha1.EgressRule{{HTTPS: &v1alpha1.HTTPSRule{
				Hosts:  []v1alpha1.HostPattern{"api.github.com"},
				Routes: []v1alpha1.Route{{Methods: []v1alpha1.Method{"GET"}, Paths: []string{"/repos/acme/*"}}},
			}}},
		},
		Status: v1alpha1.EgressPolicyStatus{Conditions: []metav1.Condition{{Type: "Accepted", Status: "True", Reason: "Accepted", LastTransitionTime: metav1.Now()}}},
	}
}

func TestExplainPoliciesDecidesAsTheCLI(t *testing.T) {
	labels := map[string]string{"boxe.dev/profile": "coding"}
	ps := []*v1alpha1.EgressPolicy{apiPolicy(v1alpha1.EnforcementModeEnforce)}

	ex, invalid, err := ExplainPolicies(ps, "research", labels, "GET https://api.github.com/repos/acme/boxe", false)
	if err != nil || len(invalid) > 0 {
		t.Fatalf("allowed request: err %v, invalid %v", err, invalid)
	}
	if ex.Decision != "allow" {
		t.Errorf("allowed request: decision %q, want allow (%+v)", ex.Decision, ex)
	}

	ex, _, err = ExplainPolicies(ps, "research", labels, "DELETE https://api.github.com/repos/acme/boxe", false)
	if err != nil {
		t.Fatal(err)
	}
	if ex.Decision != "deny" || ex.Reason != "NoMatchingRoute" {
		t.Errorf("refused request: %s %s, want deny NoMatchingRoute", ex.Decision, ex.Reason)
	}

	ex, _, err = ExplainPolicies(ps, "research", map[string]string{"boxe.dev/profile": "other"}, "GET https://api.github.com/", false)
	if err != nil {
		t.Fatal(err)
	}
	if ex.Reason != "NoPolicy" {
		t.Errorf("unselected Sandbox: reason %s, want NoPolicy", ex.Reason)
	}
}

func TestExplainPoliciesRefusesAnInvalidDraft(t *testing.T) {
	bad := apiPolicy(v1alpha1.EnforcementModeEnforce)
	bad.Spec.Rules[0].HTTPS.Hosts = []v1alpha1.HostPattern{"not a host"}
	_, invalid, err := ExplainPolicies([]*v1alpha1.EgressPolicy{bad}, "research", nil, "GET https://api.github.com/", false)
	if err != nil {
		t.Fatal(err)
	}
	if len(invalid) == 0 {
		t.Fatal("an invalid policy was decided from")
	}
}

func TestLintPoliciesFindsAConflict(t *testing.T) {
	a := apiPolicy(v1alpha1.EnforcementModeEnforce)
	b := apiPolicy(v1alpha1.EnforcementModeEnforce)
	b.Name = "other"
	b.Spec.Rules[0].HTTPS.Effects = &v1alpha1.Effects{ReplaceHeaders: []v1alpha1.ReplaceHeader{{
		Header: "Authorization", CredentialURI: "boxe-secret://k8s.boxe.dev/research/gh/token"}}}
	invalid, findings, err := LintPolicies([]*v1alpha1.EgressPolicy{a, b})
	if err != nil || len(invalid) > 0 {
		t.Fatalf("err %v, invalid %v", err, invalid)
	}
	var conflict bool
	for _, f := range findings {
		if f.Severity == "error" {
			conflict = true
		}
	}
	if !conflict {
		t.Errorf("no error finding for a credential conflict: %v", findings)
	}
	if _, f, err := LintPolicies(nil); err != nil || f != nil {
		t.Errorf("no policies: %v %v", f, err)
	}
}
