package ingresspolicy

import (
	"testing"

	"github.com/samueltorres/boxe/api/v1alpha1"
)

// Select agrees with Decide: a matching policy, an empty selector and a
// broken one select; another namespace, other labels and non-boxe.dev
// labels do not.
func TestSelectAgreesWithDecide(t *testing.T) {
	ok := architecture()
	all := pol("all", nil, rule(ports(8080), creator()))
	other := pol("other", map[string]string{"boxe.dev/profile": "other"}, rule(ports(8080), creator()))
	elsewhere := architecture()
	elsewhere.Name, elsewhere.Namespace = "elsewhere", "team-b"
	broken := pol("broken", map[string]string{"app": "x"}, rule(ports(8080), creator()))
	noRules := pol("norules", coding())

	sel, invalid := Select([]*v1alpha1.IngressPolicy{ok, all, other, elsewhere, broken, noRules, nil}, ns,
		map[string]string{"boxe.dev/profile": "coding", "app": "x"})
	got := map[string]bool{}
	for i, p := range sel {
		got[p.Name] = invalid[i] == nil
	}
	want := map[string]bool{"coding-agent": true, "all": true, "broken": false, "norules": false}
	if len(got) != len(want) {
		t.Fatalf("selected %v, want %v", got, want)
	}
	for k, v := range want {
		if g, present := got[k]; !present || g != v {
			t.Errorf("%s: selected=%v valid=%v, want valid=%v", k, present, g, v)
		}
	}
}
