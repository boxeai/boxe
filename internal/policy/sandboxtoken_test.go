package policy

import (
	"strings"
	"testing"

	"github.com/boxeai/boxe/api/v1alpha1"
)

// Ingress hostnames of the default install (sandboxes.internal).
const (
	ingB    = "8080-b.research.sandboxes.internal"
	ingDeep = "8080-b.x.research.sandboxes.internal" // not of the scheme, one label too many
)

// withToken sets a sandboxToken credential on an https (or, for the
// negative cases, http) rule.
func withToken(rule v1alpha1.EgressRule, audience string) v1alpha1.EgressRule {
	return withEffects(rule, &v1alpha1.Effects{SandboxToken: &v1alpha1.SandboxTokenEffect{Audience: audience}})
}

func TestSandboxTokenCompiles(t *testing.T) {
	p := Compile([]*v1alpha1.EgressPolicy{pol("a",
		withToken(httpsRule(ingB+" *.x.research.sandboxes.internal"), DefaultIngressAudience),
		withToken(httpsRule("*.other.sandboxes.internal"), DefaultIngressAudience),
	)})
	mustAccept(t, p)
	want := Credential{Type: CredentialSandboxToken, Audience: DefaultIngressAudience}
	for _, h := range []string{ingB, ingDeep, "9000-x.other.sandboxes.internal", "8080-B.Research.Sandboxes.Internal."} {
		if got := credOf(t, p, req(tls(h, 443), "GET", "/")); !Same(got, &want) {
			t.Errorf("%s: %+v, want %+v", h, got, want)
		}
	}
	if got := (&want).String(); got != "sandboxToken audience boxe-ingress" {
		t.Errorf("String() = %q", got)
	}
	if !p.IsIngressName(ingB) || p.IsIngressName("api.example.com") || p.Install() != DefaultInstall() {
		t.Errorf("install: %+v", p.Install())
	}
	// A wildcard covers one label, so "*.<ns>.<domain>" never covers a
	// name one label deeper, which needs its own pattern.
	q := Compile([]*v1alpha1.EgressPolicy{pol("a", withToken(httpsRule("*.research.sandboxes.internal"), DefaultIngressAudience))})
	mustAccept(t, q)
	if d := q.DecideRequest(req(tls(ingDeep, 443), "GET", "/")); d.Verdict != Deny {
		t.Errorf("deeper hostname under *.<ns>.<domain>: %+v", d)
	}
	if d := q.DecideRequest(req(tls(ingB, 443), "GET", "/")); d.Verdict != Inspect || d.Credential == nil {
		t.Errorf("claimed hostname under *.<ns>.<domain>: %+v", d)
	}
}

// TestSandboxTokenInvalid: the audience is the install's, the hosts
// all in the ingress domain and able to name a hostname of the scheme, the
// rule https; anything else rejects the policy, which keeps denying.
func TestSandboxTokenInvalid(t *testing.T) {
	headerAndToken := withCred(httpsRule(ingB), "x-api-key", "", "s", "k")
	headerAndToken.HTTPS.Effects.SandboxToken = &v1alpha1.SandboxTokenEffect{Audience: DefaultIngressAudience}
	cases := []struct {
		name string
		rule v1alpha1.EgressRule
		msg  string
	}{
		{"another audience", withToken(httpsRule(ingB), "sts.amazonaws.com"), `"sts.amazonaws.com" is not this install's ingress audience "boxe-ingress"`},
		{"audience with a space", withToken(httpsRule(ingB), "boxe ingress"), "sandboxToken.audience"},
		{"empty audience", withToken(httpsRule(ingB), ""), "sandboxToken.audience"},
		{"audience too long", withToken(httpsRule(ingB), strings.Repeat("a", 257)), "sandboxToken.audience"},
		{"a host outside the ingress domain", withToken(httpsRule(ingB+" api.example.com"), DefaultIngressAudience), "api.example.com is not in the ingress domain"},
		{"another domain's look-alike", withToken(httpsRule("8080-b.research.sandboxes.internal.evil.com"), DefaultIngressAudience), "is not in the ingress domain"},
		{"a suffix that is not a label boundary", withToken(httpsRule("8080-b.research.xsandboxes.internal"), DefaultIngressAudience), "is not in the ingress domain"},
		{"*", withToken(httpsRule("*"), DefaultIngressAudience), "* is not in the ingress domain"},
		{"*.<domain>", withToken(httpsRule("*.sandboxes.internal"), DefaultIngressAudience), "matches no hostname of the ingress scheme"},
		{"the domain itself", withToken(httpsRule("sandboxes.internal"), DefaultIngressAudience), "matches no hostname of the ingress scheme"},
		{"one label below the domain", withToken(httpsRule("8080-b.sandboxes.internal"), DefaultIngressAudience), "matches no hostname of the ingress scheme"},
		{"on an http rule", withToken(httpRule(ingB), DefaultIngressAudience), "https rules only"},
		{"header and sandboxToken on one rule", headerAndToken, "exactly one of replaceHeaders, resignAwsSigV4, sandboxToken"},
		// The ingress domain is reserved for sandboxToken rules.
		{"an https rule without a credential", httpsRule(ingB), "reached only through an https rule with effects.sandboxToken"},
		{"an https wildcard without a credential", httpsRule("*.research.sandboxes.internal"), "reached only through"},
		{"an https rule with a header credential", withCred(httpsRule(ingB), "authorization", "Bearer ", "s", "k"), "reached only through"},
		{"an https rule with awsSigV4", withAWS(httpsRule(ingB), role(testRole)), "reached only through"},
		{"an https rule with a sandboxJwt", withHeaders(httpsRule(ingB), jwt("authorization", "https://x.example.com", 900)), "reached only through"},
		{"an http rule", httpRule(ingB), "reached only through"},
		{"a passthrough rule", passRule(ingB, 443), "reached only through"},
		{"a passthrough wildcard", passRule("*.research.sandboxes.internal", 443), "reached only through"},
		{"a rule on the domain itself", httpsRule("sandboxes.internal"), "reached only through"},
		{"*.<domain> without a credential", passRule("*.sandboxes.internal", 443), "reached only through"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := Compile([]*v1alpha1.EgressPolicy{pol("bad", tc.rule)})
			rs := p.Rejections()
			if len(rs) != 1 || rs[0].Reason != v1alpha1.ReasonInvalid || !strings.Contains(rs[0].Message, tc.msg) {
				t.Fatalf("rejections %+v, want Invalid mentioning %q", rs, tc.msg)
			}
			for _, h := range []string{ingB, "api.example.com"} {
				for _, in := range []Input{tls(h, 443), {Leg: LegCleartext, Host: h, Port: 80}} {
					if d := p.DecideRequest(req(in, "GET", "/")); d.Verdict != Deny || d.Credential != nil {
						t.Fatalf("%v of an invalid policy: %v/%s credential %v", in, d.Verdict, d.Reason, d.Credential)
					}
				}
			}
		})
	}
}

// TestSandboxTokenInstall: CompileInstall holds the rules to the install it
// is given; an install with no ingress domain or audience accepts no
// sandboxToken rule.
func TestSandboxTokenInstall(t *testing.T) {
	in := Install{IngressDomain: "agents.corp.example", IngressAudience: "corp-ingress"}
	ok := pol("a", withToken(httpsRule("8080-b.research.agents.corp.example"), "corp-ingress"))
	p := CompileInstall(in, []*v1alpha1.EgressPolicy{ok}, nil)
	mustAccept(t, p)
	if got := credOf(t, p, req(tls("8080-b.research.agents.corp.example", 443), "GET", "/")); got == nil || got.Audience != "corp-ingress" {
		t.Errorf("credential %+v", got)
	}
	for _, tc := range []struct {
		name string
		in   Install
		pol  *v1alpha1.EgressPolicy
		msg  string
	}{
		{"the default audience on another install", in, pol("a", withToken(httpsRule("8080-b.research.agents.corp.example"), DefaultIngressAudience)), "not this install's ingress audience"},
		{"the default domain on another install", in, pol("a", withToken(httpsRule(ingB), "corp-ingress")), "not in the ingress domain agents.corp.example"},
		{"no ingress domain", Install{IngressAudience: "boxe-ingress"}, pol("a", withToken(httpsRule(ingB), DefaultIngressAudience)), "this install has no ingress domain"},
		{"no audience", Install{IngressDomain: DefaultIngressDomain}, pol("a", withToken(httpsRule(ingB), DefaultIngressAudience)), "not this install's ingress audience"},
		{"the install's domain without a token", in, pol("a", httpsRule("8080-b.research.agents.corp.example")), "reached only through"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rs := CompileInstall(tc.in, []*v1alpha1.EgressPolicy{tc.pol}, nil).Rejections()
			if len(rs) != 1 || rs[0].Reason != v1alpha1.ReasonInvalid || !strings.Contains(rs[0].Message, tc.msg) {
				t.Fatalf("rejections %+v, want Invalid mentioning %q", rs, tc.msg)
			}
		})
	}
	// Another install's domain is an ordinary domain here.
	mustAccept(t, CompileInstall(in, []*v1alpha1.EgressPolicy{pol("a", httpsRule(ingB))}, nil))
}

// TestAnyNeverMatchesIngressNames: "*" decides no name in the ingress
// domain, on either leg, for requests, connections and DNS alike, while a
// sandboxToken rule still decides its own names next to it.
func TestAnyNeverMatchesIngressNames(t *testing.T) {
	for _, tc := range []struct {
		name string
		rule v1alpha1.EgressRule
	}{
		{"https *", httpsRule("*")},
		{"http *", httpRule("*")},
		{"passthrough *", passRule("*", 443)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := Compile([]*v1alpha1.EgressPolicy{pol("a", tc.rule)})
			mustAccept(t, p)
			for _, h := range []string{ingB, ingDeep, "sandboxes.internal", "x.sandboxes.internal", "8080-B.research.SANDBOXES.internal."} {
				for _, in := range []Input{tls(h, 443), {Leg: LegCleartext, Host: h, Port: 80}} {
					if d := p.Decide(in); d.Verdict != Deny || d.Reason != ReasonNoMatchingRule {
						t.Errorf("%v: %+v", in, d)
					}
				}
				if p.CoversName(h) {
					t.Errorf("DNS covers %s through *", h)
				}
			}
			if !p.CoversName("api.example.com") || !p.CoversName("sandboxes.internal.example.com") {
				t.Errorf("* no longer covers other names")
			}
		})
	}
	both := Compile([]*v1alpha1.EgressPolicy{pol("a", passRule("*", 443), withToken(httpsRule(ingB), DefaultIngressAudience))})
	mustAccept(t, both)
	if d := both.Decide(tls(ingB, 443)); d.Verdict != Inspect {
		t.Errorf("token rule next to *: %+v", d)
	}
	if d := both.Decide(tls("9090-b.research.sandboxes.internal", 443)); d.Verdict != Deny {
		t.Errorf("another ingress name next to *: %+v", d)
	}
	if !both.CoversName(ingB) || both.CoversName("9090-b.research.sandboxes.internal") {
		t.Errorf("DNS: %v %v", both.CoversName(ingB), both.CoversName("9090-b.research.sandboxes.internal"))
	}
	// Slots: an Audit token rule is not covered by an Enforce "*", which
	// does not match its names, so it is listed (Envoy's table needs it)
	// and not reported as shadowed.
	audit := pol("audit", withToken(httpsRule(ingB), DefaultIngressAudience))
	audit.Spec.EnforcementMode = v1alpha1.EnforcementModeAudit
	mixed := Compile([]*v1alpha1.EgressPolicy{audit, pol("enforce", httpsRule("*"))})
	mustAccept(t, mixed)
	listed := false
	for _, s := range mixed.Slots() {
		if name, ok := s.Pattern.ExactName(); ok && name == ingB && s.Audit {
			listed = true
		}
	}
	if !listed {
		t.Errorf("the Audit token slot is not listed: %+v", mixed.Slots())
	}
	if sh := mixed.ShadowedAudit(); len(sh) != 0 {
		t.Errorf("shadowed: %+v", sh)
	}
	if d := mixed.DecideRequest(req(tls(ingB, 443), "GET", "/")); d.Verdict != Inspect || !d.Audit || d.Credential == nil {
		t.Errorf("audit token rule: %+v", d)
	}
	// And an Enforce "*" over an Audit "*": switching changes nothing on
	// ingress names, which neither decides.
	if c := Compare(Compile([]*v1alpha1.EgressPolicy{pol("a", httpsRule("*"))}), Compile([]*v1alpha1.EgressPolicy{pol("a", passRule("*", 443))}), HostPattern{kind: kindAny}, LegTLS, 443); c.Same() {
		t.Errorf("https * versus passthrough * reported the same")
	} else {
		for _, n := range c.Names {
			if InDomain(n, DefaultIngressDomain) {
				t.Errorf("Compare reports ingress name %s, which * does not decide", n)
			}
		}
	}
}

// TestSandboxTokenConflicts: a sandboxToken credential is one more
// credential that every rule of a slot must agree on.
func TestSandboxTokenConflicts(t *testing.T) {
	cases := []struct {
		name     string
		a, b     v1alpha1.EgressRule
		conflict bool
	}{
		{"the same token", withToken(httpsRule(ingB), DefaultIngressAudience), withToken(withRoutes(httpsRule(ingB), rt("GET", "/x")), DefaultIngressAudience), false},
		{"other port", withToken(httpsRule(ingB), DefaultIngressAudience), withToken(httpsRule(ingB, 8443), DefaultIngressAudience), false},
		{"a wildcard and an exact name", withToken(httpsRule(ingB), DefaultIngressAudience), withToken(httpsRule("*.research.sandboxes.internal"), DefaultIngressAudience), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := Compile([]*v1alpha1.EgressPolicy{pol("a", tc.a), pol("b", tc.b)})
			if !tc.conflict {
				mustAccept(t, p)
			}
		})
	}
	// Token versus none, or versus another credential, on one slot: each
	// of those other rules is already Invalid on its own (the ingress
	// domain is reserved), so the policy holding it is rejected and keeps
	// denying the host; the token rule's policy is accepted but its slot
	// denies, because a rejected rule names the same pattern.
	for _, other := range []v1alpha1.EgressRule{
		httpsRule(ingB),
		withCred(httpsRule(ingB), "authorization", "", "s", "k"),
		withAWS(httpsRule(ingB), role(testRole)),
	} {
		p := Compile([]*v1alpha1.EgressPolicy{pol("a", withToken(httpsRule(ingB), DefaultIngressAudience)), pol("b", other)})
		rs := p.Rejections()
		if len(rs) != 1 || rs[0].Policy.Name != "b" || rs[0].Reason != v1alpha1.ReasonInvalid {
			t.Errorf("rejections %+v, want b Invalid", rs)
		}
		if d := p.DecideRequest(req(tls(ingB, 443), "GET", "/")); d.Verdict != Deny || d.Credential != nil {
			t.Errorf("after the rejection: %+v", d)
		}
	}
	// Two audiences: only the install's compiles, so the other policy is
	// Invalid and denies the slot.
	p := Compile([]*v1alpha1.EgressPolicy{pol("a", withToken(httpsRule(ingB), DefaultIngressAudience)), pol("b", withToken(httpsRule(ingB), "other"))})
	if rs := p.Rejections(); len(rs) != 1 || rs[0].Policy.Name != "b" {
		t.Errorf("rejections %+v", rs)
	}
	if d := p.DecideRequest(req(tls(ingB, 443), "GET", "/")); d.Verdict != Deny {
		t.Errorf("after the rejection: %+v", d)
	}
}

// TestSandboxTokenRefusesTrace: sandboxToken is a credential, so the
// one check in DecideRequest denies TRACE and CONNECT on its slots, before
// anything is minted, in any case and mode.
func TestSandboxTokenRefusesTrace(t *testing.T) {
	for _, audit := range []bool{false, true} {
		p := pol("a", withToken(httpsRule(ingB), DefaultIngressAudience))
		if audit {
			p.Spec.EnforcementMode = v1alpha1.EnforcementModeAudit
		}
		c := Compile([]*v1alpha1.EgressPolicy{p})
		mustAccept(t, c)
		for _, m := range []string{"TRACE", "trace", "CONNECT", "Connect"} {
			d := c.DecideRequest(req(tls(ingB, 443), m, "/"))
			if d.Credential != nil || d.Reason != ReasonNoMatchingRoute || (audit && !d.WouldDeny) || (!audit && d.Verdict != Deny) {
				t.Errorf("audit=%v %s: %+v", audit, m, d)
			}
		}
		if d := c.DecideRequest(req(tls(ingB, 443), "GET", "/")); d.Verdict != Inspect || d.Credential == nil || d.Credential.Type != CredentialSandboxToken {
			t.Errorf("audit=%v GET: %+v", audit, d)
		}
	}
}

// TestSandboxTokenHeaderReserved: no header credential can write the
// header the sandboxToken effect owns.
func TestSandboxTokenHeaderReserved(t *testing.T) {
	for _, h := range []string{SandboxTokenHeader, "Boxe-Sandbox-Token", "BOXE-SANDBOX-TOKEN"} {
		if err := CheckHeaderName(h); err == nil {
			t.Errorf("%s is not reserved", h)
		}
		p := Compile([]*v1alpha1.EgressPolicy{pol("a", withCred(httpsRule("a.example.com"), h, "", "s", "k"))})
		if rs := p.Rejections(); len(rs) != 1 || !strings.Contains(rs[0].Message, "reserved") {
			t.Errorf("%s: rejections %+v, want reserved", h, rs)
		}
	}
}
