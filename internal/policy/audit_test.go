package policy

import (
	"testing"

	"github.com/samueltorres/boxe/api/v1alpha1"
)

func audit(p *v1alpha1.EgressPolicy) *v1alpha1.EgressPolicy {
	p.Spec.EnforcementMode = v1alpha1.EnforcementModeAudit
	return p
}

type auditCase struct {
	name      string
	req       Request
	verdict   Verdict
	reason    Reason
	audit     bool
	wouldDeny bool
	// rule as "policy rules[i] host:port", or "" to not check it.
	rule string
}

func runAudit(t *testing.T, p *Policy, cases []auditCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := p.DecideRequest(tc.req)
			if got.Verdict != tc.verdict || got.Reason != tc.reason || got.Audit != tc.audit || got.WouldDeny != tc.wouldDeny {
				t.Fatalf("DecideRequest(%+v) = %v/%s audit=%v wouldDeny=%v (rule %v), want %v/%s audit=%v wouldDeny=%v",
					tc.req, got.Verdict, got.Reason, got.Audit, got.WouldDeny, got.Rule, tc.verdict, tc.reason, tc.audit, tc.wouldDeny)
			}
			if got.WouldDeny && (got.Verdict != Inspect || !got.Audit || got.Reason == ReasonAllowed) {
				t.Fatalf("would-deny with verdict %v audit %v reason %s", got.Verdict, got.Audit, got.Reason)
			}
			if tc.rule != "" && (got.Rule == nil || got.Rule.String() != ns+"/"+tc.rule) {
				t.Fatalf("rule %v, want %s", got.Rule, tc.rule)
			}
		})
	}
}

// An Audit policy alone: its hosts keep their verdicts, a request no route
// allows is allowed with WouldDeny and the deny reason, and hosts it does
// not name stay denied.
func TestAuditAlone(t *testing.T) {
	p := Compile([]*v1alpha1.EgressPolicy{audit(pol("a",
		withRoutes(httpRule("api.example.com"), rt("GET", "/ok")),
		withRoutes(httpsRule("tls.example.com")),
		httpsRule("open.example.com"),
		passRule("pinned.example.com", 443),
	))})
	mustAccept(t, p)
	if d := p.Decide(tls("tls.example.com", 443)); d.Verdict != Inspect || !d.Audit {
		t.Fatalf("Audit host verdict %v audit=%v", d.Verdict, d.Audit)
	}
	if d := p.Decide(tls("pinned.example.com", 443)); d.Verdict != Passthrough || !d.Audit {
		t.Fatalf("Audit passthrough host %v audit=%v", d.Verdict, d.Audit)
	}
	if d := p.Decide(tls("other.example.com", 443)); d.Verdict != Deny || d.Reason != ReasonNoMatchingRule || d.Audit {
		t.Fatalf("unnamed host under an Audit policy: %+v", d)
	}
	if !p.CoversName("api.example.com") || p.CoversName("other.example.com") {
		t.Fatal("DNS coverage of an Audit policy")
	}
	runAudit(t, p, []auditCase{
		{"route matches", req(plain("api.example.com", 80), "GET", "/ok"), Inspect, ReasonAllowed, true, false, "a rules[0].http api.example.com:80"},
		{"route miss", req(plain("api.example.com", 80), "POST", "/ok"), Inspect, ReasonNoMatchingRoute, true, true, "a rules[0].http api.example.com:80"},
		{"non-canonical", req(plain("api.example.com", 80), "GET", "/x/../ok"), Inspect, ReasonPathNotCanonical, true, true, "a rules[0].http api.example.com:80"},
		{"routes: []", req(tls("tls.example.com", 443), "GET", "/"), Inspect, ReasonNoMatchingRoute, true, true, "a rules[1].https tls.example.com:443"},
		{"no routes", req(tls("open.example.com", 443), "DELETE", "/a//b"), Inspect, ReasonAllowed, true, false, ""},
		{"unnamed host", req(plain("other.example.com", 80), "GET", "/ok"), Deny, ReasonNoMatchingRule, false, false, ""},
		{"passthrough host", req(tls("pinned.example.com", 443), "GET", "/"), Deny, ReasonNoMatchingRule, false, false, ""},
		{"other port", req(plain("api.example.com", 8080), "GET", "/ok"), Deny, ReasonNoMatchingRule, false, false, ""},
	})
}

// An Enforce policy naming the same host takes precedence: the Audit
// policy's routes add nothing and its misses are denied.
func TestAuditEnforcePrecedence(t *testing.T) {
	p := Compile([]*v1alpha1.EgressPolicy{
		audit(pol("a", withRoutes(httpRule("api.example.com"), rt("GET", "/audit")))),
		pol("e", withRoutes(httpRule("api.example.com"), rt("GET", "/enforce"))),
	})
	mustAccept(t, p)
	runAudit(t, p, []auditCase{
		{"enforce route", req(plain("api.example.com", 80), "GET", "/enforce"), Inspect, ReasonAllowed, false, false, "e rules[0].http api.example.com:80"},
		{"audit route does not widen", req(plain("api.example.com", 80), "GET", "/audit"), Deny, ReasonNoMatchingRoute, false, false, "e rules[0].http api.example.com:80"},
		{"miss", req(plain("api.example.com", 80), "POST", "/x"), Deny, ReasonNoMatchingRoute, false, false, ""},
		{"non-canonical", req(plain("api.example.com", 80), "GET", "/a/../enforce"), Deny, ReasonPathNotCanonical, false, false, ""},
	})
	// Even when the Audit rule allows every request.
	p = Compile([]*v1alpha1.EgressPolicy{
		audit(pol("a", httpRule("api.example.com"))),
		pol("e", withRoutes(httpRule("api.example.com"))),
	})
	runAudit(t, p, []auditCase{
		{"audit any-request rule", req(plain("api.example.com", 80), "GET", "/"), Deny, ReasonNoMatchingRoute, false, false, "e rules[0].http api.example.com:80"},
	})
}

// D19's slot rule with Audit: an Enforce rule at a less specific pattern
// still decides over a more specific Audit rule, both for the host verdict
// and for requests. Among Audit rules alone the most specific decides.
func TestAuditSpecificity(t *testing.T) {
	p := Compile([]*v1alpha1.EgressPolicy{
		audit(pol("a",
			withRoutes(httpRule("api.example.com"), rt("GET", "/audit")),
			passRule("api.example.com", 443),
			withRoutes(httpRule("*.audit.example.org"), rt("GET", "/wild")),
			withRoutes(httpRule("x.audit.example.org"), rt("GET", "/exact")),
		)),
		pol("e",
			withRoutes(httpRule("*.example.com"), rt("GET", "/enforce")),
			httpsRule("*.example.com"),
		),
	})
	mustAccept(t, p)
	if d := p.Decide(tls("api.example.com", 443)); d.Verdict != Inspect || d.Audit || d.Rule.Policy.Name != "e" {
		t.Fatalf("an Audit exact passthrough beat an Enforce wildcard: %+v", d)
	}
	runAudit(t, p, []auditCase{
		{"enforce wildcard allows", req(plain("api.example.com", 80), "GET", "/enforce"), Inspect, ReasonAllowed, false, false, "e rules[0].http *.example.com:80"},
		{"enforce wildcard denies", req(plain("api.example.com", 80), "GET", "/audit"), Deny, ReasonNoMatchingRoute, false, false, "e rules[0].http *.example.com:80"},
		{"audit exact beats audit wildcard", req(plain("x.audit.example.org", 80), "GET", "/exact"), Inspect, ReasonAllowed, true, false, "a rules[3].http x.audit.example.org:80"},
		{"audit exact miss", req(plain("x.audit.example.org", 80), "GET", "/wild"), Inspect, ReasonNoMatchingRoute, true, true, "a rules[3].http x.audit.example.org:80"},
		{"audit wildcard", req(plain("y.audit.example.org", 80), "GET", "/wild"), Inspect, ReasonAllowed, true, false, "a rules[2].http *.audit.example.org:80"},
	})
	// Slots: the shadowed Audit slots (api.example.com on both legs) are
	// not listed, so the server-name table falls to the Enforce wildcard.
	for _, s := range p.Slots() {
		if s.Audit && s.Pattern.String() == "api.example.com" {
			t.Fatalf("shadowed Audit slot listed: %+v", s)
		}
	}
	var auditSlots int
	for _, s := range p.Slots() {
		if s.Audit {
			auditSlots++
		}
	}
	if auditSlots != 2 {
		t.Fatalf("%d Audit slots listed, want the two under audit.example.org", auditSlots)
	}
}

// A rejected policy is never Audit-allow: a rejected Audit policy denies
// its hosts like a rejected Enforce policy, over other Audit rules too.
func TestRejectedAuditDenies(t *testing.T) {
	p := Compile([]*v1alpha1.EgressPolicy{
		// a and b conflict on x.example.com:443: both rejected.
		audit(pol("a", httpsRule("x.example.com"), withRoutes(httpRule("api.example.com"), rt("GET", "/a")))),
		audit(pol("b", passRule("x.example.com", 443))),
		// c is an accepted Audit policy naming a's host more broadly.
		audit(pol("c", httpRule("*.example.com"))),
	})
	if got := len(p.Rejections()); got != 2 {
		t.Fatalf("%d rejections, want 2", got)
	}
	if d := p.Decide(tls("x.example.com", 443)); d.Verdict != Deny || d.Reason != ReasonPolicyRejected {
		t.Fatalf("rejected Audit host: %+v", d)
	}
	runAudit(t, p, []auditCase{
		{"rejected audit host", req(plain("api.example.com", 80), "GET", "/a"), Deny, ReasonPolicyRejected, false, false, "a rules[1].http api.example.com:80"},
		{"other names stay with the accepted Audit policy", req(plain("y.example.com", 80), "GET", "/"), Inspect, ReasonAllowed, true, false, "c rules[0].http *.example.com:80"},
	})
	// And a rejected Enforce policy at a less specific pattern shadows an
	// accepted Audit rule at a more specific one.
	p = Compile([]*v1alpha1.EgressPolicy{
		pol("r", httpsRule("*.example.com"), passRule("*.example.com", 443)),
		audit(pol("a", httpsRule("api.example.com"))),
	})
	if d := p.Decide(tls("api.example.com", 443)); d.Verdict != Deny || d.Reason != ReasonPolicyRejected {
		t.Fatalf("rejected wildcard over an Audit exact: %+v", d)
	}
	if p.CoversName("api.example.com") {
		t.Fatal("DNS answers a name a rejected wildcard denies")
	}
}

// Conflicts are found across modes: an Audit rule conflicting with an
// Enforce rule rejects both.
func TestAuditConflictsWithEnforce(t *testing.T) {
	p := Compile([]*v1alpha1.EgressPolicy{
		audit(pol("a", passRule("x.example.com", 443))),
		pol("e", httpsRule("x.example.com")),
	})
	if got := len(p.Rejections()); got != 2 {
		t.Fatalf("%d rejections, want 2", got)
	}
	if d := p.Decide(tls("x.example.com", 443)); d.Verdict != Deny || d.Reason != ReasonPolicyRejected {
		t.Fatalf("%+v", d)
	}
}

func TestUnknownModeRejects(t *testing.T) {
	q := pol("m", httpRule("api.example.com"))
	q.Spec.EnforcementMode = "Permissive"
	p := Compile([]*v1alpha1.EgressPolicy{q})
	rs := p.Rejections()
	if len(rs) != 1 || rs[0].Reason != v1alpha1.ReasonInvalid {
		t.Fatalf("rejections %+v", rs)
	}
	if d := p.DecideRequest(req(plain("api.example.com", 80), "GET", "/")); d.Verdict != Deny || d.Reason != ReasonPolicyRejected {
		t.Fatalf("%+v", d)
	}
}
