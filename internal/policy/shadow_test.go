package policy

import (
	"strings"
	"testing"

	"github.com/samueltorres/boxe/api/v1alpha1"
)

// D41 as amended: every Audit rule an enforcing rule decides instead is
// reported, wholly or for some names, and by a rejected rule too.
func TestShadowedAudit(t *testing.T) {
	p := Compile([]*v1alpha1.EgressPolicy{
		audit(pol("a",
			withRoutes(httpRule("api.example.com"), rt("GET", "/audit")),
			passRule("api.example.com", 443),
			httpRule("*.audit.example.org"),
			httpRule("free.example.net"),
			httpsRule("*", 8443),
		)),
		pol("e",
			withRoutes(httpRule("*.example.com"), rt("GET", "/enforce")),
			httpsRule("*.example.com"),
			httpRule("x.audit.example.org"),
		),
		// r is rejected (it conflicts with itself on y.example.org:8443)
		// and denies y.example.org under a's "*".
		pol("r", httpsRule("y.example.org", 8443), passRule("y.example.org", 8443)),
	})
	var got []string
	for _, s := range p.ShadowedAudit() {
		if s.Rule.Policy.Name != "a" {
			t.Fatalf("shadow of a non-Audit rule: %+v", s)
		}
		got = append(got, s.String())
	}
	want := []string{
		"rules[0].http api.example.com:80 is decided by Enforce rule research/e rules[0].http *.example.com:80",
		"rules[1].tlsPassthrough api.example.com:443 is decided by Enforce rule research/e rules[1].https *.example.com:443",
		"rules[2].http *.audit.example.org:80 is decided for x.audit.example.org by Enforce rule research/e rules[2].http x.audit.example.org:80",
		"rules[4].https *:8443 is decided for y.example.org by rejected rule research/r rules[0].https y.example.org:8443, which denies",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("shadows:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	// Nothing shadowed without enforcing rules.
	if s := Compile([]*v1alpha1.EgressPolicy{audit(pol("a", httpRule("api.example.com")))}).ShadowedAudit(); len(s) != 0 {
		t.Fatalf("%+v", s)
	}
}
