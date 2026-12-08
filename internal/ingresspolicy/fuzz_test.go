package ingresspolicy

import (
	"reflect"
	"slices"
	"testing"

	"github.com/boxeai/boxe/api/v1alpha1"
)

// fuzzPolicies is a fixed policy set covering every from kind, an empty
// selector, a policy in another namespace and an invalid policy.
func fuzzPolicies() []*v1alpha1.IngressPolicy {
	other := pol("other-ns", nil, rule(ports(8080), sandboxes(nil), creator()))
	other.Namespace = "elsewhere"
	return []*v1alpha1.IngressPolicy{
		architecture(),
		pol("emails", nil, rule(ports(81, 8080), emails("alice@example.com"))),
		pol("all-sandboxes", map[string]string{"boxe.dev/open": "yes"}, rule(ports(443), sandboxes(nil))),
		pol("invalid", nil, rule(ports(1), v1alpha1.CallerSelector{})),
		other,
	}
}

// FuzzDecide checks, for arbitrary Callers, targets and ports, that:
// every reason is in the fixed set; an allow names a rule that really holds
// the port and a from entry of the Caller's kind that matches it; a
// sandboxes entry never allows a Sandbox from another namespace; and the
// verdict over all policies is the union of the verdicts over each one.
func FuzzDecide(f *testing.F) {
	f.Add(uint8(0), uint16(8080), ns, "coding", "research-team", "alice@example.com", true, aliceUser, aliceUser, runnerID, false)
	f.Add(uint8(1), uint16(9000), ns, "coding", "", "", false, "", "", runnerID, false)
	f.Add(uint8(2), uint16(8080), ns, "coding", "", "", false, "", "", "", false)
	f.Add(uint8(2), uint16(8080), "elsewhere", "coding", "", "", false, "", "", "", true)
	f.Add(uint8(2), uint16(443), "elsewhere", "", "", "", false, "", "", "", true)
	f.Add(uint8(0), uint16(81), ns, "review", "", "alice@example.com", true, "", "", "", false)
	f.Add(uint8(3), uint16(0), "", "", "", "", false, "", "", "", false)
	f.Fuzz(func(t *testing.T, kind uint8, port uint16, callerNS, profile, group, email string, verified bool, username, stampedCreator, id string, open bool) {
		tl := map[string]string{"boxe.dev/profile": profile}
		if open {
			tl["boxe.dev/open"] = "yes"
		}
		tgt := Target{Namespace: ns, Name: "b", Labels: tl, Creator: stampedCreator}
		var c Caller
		switch kind % 4 {
		case 0:
			c = Caller{Person: &Person{Issuer: issuer, Subject: "s", Username: username, Email: email, EmailVerified: verified, Groups: []string{group}}}
		case 1:
			c = Caller{Service: &Service{SPIFFEID: id}}
		case 2:
			c = Caller{Sandbox: &SandboxCaller{SPIFFEID: "spiffe://boxe.local/ns/" + callerNS + "/sandbox/a", Namespace: callerNS, SandboxUID: "u", Labels: map[string]string{"boxe.dev/profile": profile, "profile": group}}}
		case 3:
			// No kind, or two.
			if verified {
				c = Caller{Person: &Person{Issuer: issuer, Subject: "s"}, Service: &Service{SPIFFEID: runnerID}}
			}
		}
		policies := fuzzPolicies()
		d := Decide(Input{Policies: policies, Target: tgt, Port: port, Caller: c})
		if !slices.Contains(Reasons, d.Reason) {
			t.Fatalf("reason %q not in the fixed set", d.Reason)
		}
		if d.Allowed != (d.Reason == ReasonAllowed) || d.Allowed != (d.Rule != nil) {
			t.Fatalf("inconsistent decision %+v", d)
		}

		// Considered decides alike, and its first matching entry is the
		// deciding one.
		cd, weighed := Considered(Input{Policies: policies, Target: tgt, Port: port, Caller: c})
		if !reflect.DeepEqual(cd, d) {
			t.Fatalf("Considered decided %+v, Decide %+v", cd, d)
		}
		first := slices.IndexFunc(weighed, func(m Match) bool { return m.Matched })
		if (first >= 0) != d.Allowed || (first >= 0 && weighed[first].Rule != *d.Rule) {
			t.Fatalf("first matching entry %d of %+v, decision %+v", first, weighed, d)
		}

		union := false
		for _, p := range policies {
			if Decide(Input{Policies: []*v1alpha1.IngressPolicy{p}, Target: tgt, Port: port, Caller: c}).Allowed {
				union = true
			}
		}
		if union != d.Allowed {
			t.Fatalf("all policies allowed=%v, union of single policies allowed=%v", d.Allowed, union)
		}
		if !d.Allowed {
			return
		}

		// Independent check of the deciding entry.
		r := d.Rule
		if r.Policy.Namespace != tgt.Namespace || r.Port != port {
			t.Fatalf("allowed by %v for port %d", r, port)
		}
		var p *v1alpha1.IngressPolicy
		for _, q := range policies {
			if q.Namespace == r.Policy.Namespace && q.Name == r.Policy.Name {
				p = q
			}
		}
		if p == nil || Validate(p) != nil {
			t.Fatalf("allowed by unknown or invalid policy %v", r)
		}
		rule := p.Spec.Rules[r.Rule]
		if !slices.Contains(rule.Ports, v1alpha1.Port(port)) {
			t.Fatalf("rule %v lacks port %d", r, port)
		}
		from := rule.From[r.From]
		switch r.Kind {
		case SelectorCreator:
			if c.Person == nil || stampedCreator == "" || c.Person.Username != stampedCreator || from.Creator == nil {
				t.Fatalf("creator allowed %+v with stamp %q", c, stampedCreator)
			}
		case SelectorGroups:
			if c.Person == nil || !slices.Contains(from.Groups, v1alpha1.Group(group)) {
				t.Fatalf("groups allowed %+v", c)
			}
		case SelectorEmails:
			if c.Person == nil || !verified || !slices.Contains(from.Emails, v1alpha1.Email(email)) {
				t.Fatalf("emails allowed %+v", c)
			}
		case SelectorSPIFFEIDs:
			if c.Service == nil || !slices.Contains(from.SPIFFEIDs, v1alpha1.ComponentSPIFFEID(id)) {
				t.Fatalf("spiffeIDs allowed %+v", c)
			}
		case SelectorSandboxes:
			if c.Sandbox == nil || c.Sandbox.Namespace != tgt.Namespace || from.Sandboxes == nil {
				t.Fatalf("sandboxes allowed %+v from namespace %q", c.Sandbox, callerNS)
			}
		default:
			t.Fatalf("unknown kind in %v", r)
		}
	})
}

// FuzzValidate checks that the engine's SPIFFE ID and email checks never
// accept what the CRD patterns refuse, and that every accepted component ID
// is a valid SPIFFE ID.
func FuzzValidate(f *testing.F) {
	for _, s := range []string{runnerID, "spiffe://boxe.local/ns/research/sandbox/a", "spiffe://boxe.local/ns/../sa/x", "alice@example.com", "a@b@c", "", "@", "spiffe://a/ns/b/sa/c."} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if validComponentSPIFFEID(s) != (len(s) <= 512 && componentSPIFFEIDRE.MatchString(s)) {
			t.Fatalf("component SPIFFE ID %q: engine and CRD pattern disagree", s)
		}
		if validEmail(s) && !emailRE.MatchString(s) {
			t.Fatalf("email %q accepted against the CRD pattern", s)
		}
		p := pol("p", nil, rule(ports(80), spiffeIDs(v1alpha1.ComponentSPIFFEID(s))))
		if (Validate(p) == nil) != validComponentSPIFFEID(s) {
			t.Fatalf("Validate disagrees with validComponentSPIFFEID for %q", s)
		}
	})
}
