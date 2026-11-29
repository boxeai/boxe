package policy

import (
	"strings"
	"testing"

	"github.com/samueltorres/boxe/api/v1alpha1"
)

// TestCompileCheckedRejects: a policy the decoder found unknown fields in is
// rejected as Invalid and keeps denying its hosts.
func TestCompileCheckedRejects(t *testing.T) {
	p := CompileChecked([]*v1alpha1.EgressPolicy{
		pol("newer", httpsRule("api.example.com")),
		pol("wild", httpsRule("*.example.com")),
	}, map[PolicyRef][]string{{Namespace: ns, Name: "newer"}: {`unknown field "spec.rules[0].https.futureField"`}})
	rej := p.Rejections()
	if len(rej) != 1 || rej[0].Policy.Name != "newer" || rej[0].Reason != v1alpha1.ReasonInvalid || !strings.Contains(rej[0].Message, "futureField") {
		t.Fatalf("rejections = %+v", rej)
	}
	runRequests(t, p, []requestCase{
		{"its host stays denied", req(tls("api.example.com", 443), "GET", "/"), Deny, ReasonPolicyRejected, "newer rules[0].https api.example.com:443", ""},
		{"other hosts are unaffected", req(tls("x.example.com", 443), "GET", "/"), Inspect, ReasonAllowed, "wild rules[0].https *.example.com:443", ""},
	})
}
