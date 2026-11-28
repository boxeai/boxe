package policy

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/samueltorres/boxe/api/v1alpha1"
)

const ns = "research"

func pol(name string, rules ...v1alpha1.EgressRule) *v1alpha1.EgressPolicy {
	return &v1alpha1.EgressPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name},
		Spec:       v1alpha1.EgressPolicySpec{Rules: rules},
	}
}

func hostList(hosts string) []v1alpha1.HostPattern {
	var out []v1alpha1.HostPattern
	for h := range strings.FieldsSeq(hosts) {
		out = append(out, v1alpha1.HostPattern(h))
	}
	return out
}

func portList(ports []int32) []v1alpha1.Port {
	var out []v1alpha1.Port
	for _, p := range ports {
		out = append(out, v1alpha1.Port(p))
	}
	return out
}

// httpRule, httpsRule and passRule build rules; hosts are space separated.
func httpRule(hosts string, ports ...int32) v1alpha1.EgressRule {
	return v1alpha1.EgressRule{HTTP: &v1alpha1.HTTPRule{Hosts: hostList(hosts), Ports: portList(ports)}}
}

func httpsRule(hosts string, ports ...int32) v1alpha1.EgressRule {
	return v1alpha1.EgressRule{HTTPS: &v1alpha1.HTTPSRule{Hosts: hostList(hosts), Ports: portList(ports)}}
}

func passRule(hosts string, ports ...int32) v1alpha1.EgressRule {
	return v1alpha1.EgressRule{TLSPassthrough: &v1alpha1.TLSPassthroughRule{Hosts: hostList(hosts), Ports: portList(ports)}}
}

func tls(host string, port uint16) Input   { return Input{Leg: LegTLS, Host: host, Port: port} }
func plain(host string, port uint16) Input { return Input{Leg: LegCleartext, Host: host, Port: port} }

type decideCase struct {
	name    string
	in      Input
	verdict Verdict
	reason  Reason
	// rule is the deciding rule as "policy rules[i] host:port", or "" for none.
	rule string
}

func runDecide(t *testing.T, p *Policy, cases []decideCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := p.Decide(tc.in)
			if got.Verdict != tc.verdict || got.Reason != tc.reason {
				t.Fatalf("Decide(%+v) = %v/%s (rule %v), want %v/%s", tc.in, got.Verdict, got.Reason, got.Rule, tc.verdict, tc.reason)
			}
			var rule string
			if got.Rule != nil {
				rule = got.Rule.Policy.Name + " " + strings.TrimPrefix(got.Rule.String(), got.Rule.Policy.String()+" ")
			}
			if tc.rule != "" && rule != tc.rule {
				t.Fatalf("deciding rule = %q, want %q", rule, tc.rule)
			}
			if tc.rule == "" && tc.verdict == Deny && tc.reason != ReasonPolicyRejected && got.Rule != nil {
				t.Fatalf("deciding rule = %v, want none", got.Rule)
			}
			if (got.Verdict == Deny) != (got.Reason != ReasonAllowed) {
				t.Fatalf("verdict %v with reason %s", got.Verdict, got.Reason)
			}
		})
	}
}

func TestHostForms(t *testing.T) {
	p := Compile([]*v1alpha1.EgressPolicy{
		pol("exact", httpsRule("api.example.com")),
		pol("wild", httpsRule("*.svc.example.org")),
		pol("any", passRule("*", 8443)),
		pol("single", httpsRule("localhost")),
	})
	if r := p.Rejections(); len(r) != 0 {
		t.Fatalf("unexpected rejections: %+v", r)
	}
	runDecide(t, p, []decideCase{
		{"exact matches itself", tls("api.example.com", 443), Inspect, ReasonAllowed, "exact rules[0].https api.example.com:443"},
		{"exact is not a suffix", tls("x.api.example.com", 443), Deny, ReasonNoMatchingRule, ""},
		{"exact is not a prefix", tls("api.example.com.evil", 443), Deny, ReasonNoMatchingRule, ""},
		{"exact does not cover the parent", tls("example.com", 443), Deny, ReasonNoMatchingRule, ""},
		{"exact single label", tls("localhost", 443), Inspect, ReasonAllowed, "single rules[0].https localhost:443"},
		{"wildcard matches one label", tls("a.svc.example.org", 443), Inspect, ReasonAllowed, "wild rules[0].https *.svc.example.org:443"},
		{"wildcard does not match the apex", tls("svc.example.org", 443), Deny, ReasonNoMatchingRule, ""},
		{"wildcard does not match two labels", tls("a.b.svc.example.org", 443), Deny, ReasonNoMatchingRule, ""},
		{"wildcard is not a substring match", tls("asvc.example.org", 443), Deny, ReasonNoMatchingRule, ""},
		{"star matches any name", tls("anything.at.all", 8443), Passthrough, ReasonAllowed, "any rules[0].tlsPassthrough *:8443"},
		{"star matches an IPv4 literal", tls("10.1.2.3", 8443), Passthrough, ReasonAllowed, "any rules[0].tlsPassthrough *:8443"},
		{"star matches an IPv6 literal", tls("2001:db8::1", 8443), Passthrough, ReasonAllowed, ""},
		{"star matches a bracketed IPv6 literal", tls("[2001:db8::1]", 8443), Passthrough, ReasonAllowed, ""},
		{"IPv4 literal is matched only by star", tls("10.1.2.3", 443), Deny, ReasonNoMatchingRule, ""},
		{"IPv4-mapped IPv6 is an IP literal", tls("::ffff:10.1.2.3", 443), Deny, ReasonNoMatchingRule, ""},
		{"uppercase is folded", tls("API.Example.COM", 443), Inspect, ReasonAllowed, ""},
		{"one trailing dot is dropped", tls("api.example.com.", 443), Inspect, ReasonAllowed, ""},
		{"two trailing dots are invalid", tls("api.example.com..", 443), Deny, ReasonInvalidHost, ""},
		{"non-ASCII kelvin sign is not k", tls("api.example.Kom", 8443), Deny, ReasonInvalidHost, ""},
		{"host with port is invalid", tls("api.example.com:443", 443), Deny, ReasonInvalidHost, ""},
		{"IPv6 with zone is invalid", tls("fe80::1%eth0", 8443), Deny, ReasonInvalidHost, ""},
		{"brackets around a name are invalid", tls("[api.example.com]", 443), Deny, ReasonInvalidHost, ""},
		{"dotted-decimal shorthand is invalid", tls("10.1.2", 8443), Deny, ReasonInvalidHost, ""},
		{"leading-zero dotted quad is invalid", tls("010.1.2.3", 8443), Deny, ReasonInvalidHost, ""},
		{"TLS with no server name", tls("", 8443), Deny, ReasonNoServerName, ""},
		{"port zero", tls("api.example.com", 0), Deny, ReasonInvalidInput, ""},
		{"unknown leg", Input{Leg: 9, Host: "api.example.com", Port: 443}, Deny, ReasonInvalidInput, ""},
	})
}

func TestParseHostPattern(t *testing.T) {
	for _, tc := range []struct {
		raw string
		ok  bool
	}{
		{"*", true},
		{"api.example.com", true},
		{"*.example.com", true},
		{"*.com", true},
		{"localhost", true},
		{"a-b.c1.example", true},
		{"123.example.com", true},
		{strings.Repeat("a", 63) + ".com", true},
		{"", false},
		{"**", false},
		{"*.", false},
		{"*.*.example.com", false},
		{"a.*.example.com", false},
		{"*example.com", false},
		{"api*.example.com", false},
		{"Example.com", false},
		{"example.com.", false},
		{".example.com", false},
		{"example..com", false},
		{"-api.example.com", false},
		{"api-.example.com", false},
		{"api_x.example.com", false},
		{"10.0.0.1", false},
		{"example.123", false},
		{"::1", false},
		{"[::1]", false},
		{"example.com:443", false},
		{"https://example.com", false},
		{"example.com/path", false},
		{strings.Repeat("a", 64) + ".com", false},
		{strings.Repeat("a.", 126) + "ab", false}, // 254 characters
	} {
		_, err := ParseHostPattern(tc.raw)
		if (err == nil) != tc.ok {
			t.Errorf("ParseHostPattern(%q) error = %v, want ok=%v", tc.raw, err, tc.ok)
		}
	}
}

func TestSpecificityAndPorts(t *testing.T) {
	p := Compile([]*v1alpha1.EgressPolicy{
		pol("a",
			passRule("pinned.example.com", 443),
			httpsRule("*.example.com"),
			httpsRule("*", 443),
			httpsRule("alt.example.net", 8443, 9443),
			httpRule("plain.example.com"),
			httpRule("alt.example.com", 8080),
			passRule("only-wild.example.io", 443),
			passRule("*.example.io", 8443),
		),
	})
	runDecide(t, p, []decideCase{
		{"exact passthrough beats wildcard https", tls("pinned.example.com", 443), Passthrough, ReasonAllowed, "a rules[0].tlsPassthrough pinned.example.com:443"},
		{"wildcard beats star", tls("api.example.com", 443), Inspect, ReasonAllowed, "a rules[1].https *.example.com:443"},
		{"star catches the rest", tls("other.test", 443), Inspect, ReasonAllowed, "a rules[2].https *:443"},
		{"https defaults to 443 only", tls("api.example.com", 8443), Deny, ReasonNoMatchingRule, ""},
		{"https with ports: first", tls("alt.example.net", 8443), Inspect, ReasonAllowed, "a rules[3].https alt.example.net:8443"},
		{"https with ports: second", tls("alt.example.net", 9443), Inspect, ReasonAllowed, "a rules[3].https alt.example.net:9443"},
		{"https with ports: unlisted falls back to star on 443", tls("alt.example.net", 443), Inspect, ReasonAllowed, "a rules[2].https *:443"},
		{"https with ports: unlisted port denied", tls("alt.example.net", 10443), Deny, ReasonNoMatchingRule, ""},
		{"http defaults to 80", plain("plain.example.com", 80), Inspect, ReasonAllowed, "a rules[4].http plain.example.com:80"},
		{"http default is not 443", plain("plain.example.com", 443), Deny, ReasonNoMatchingRule, ""},
		{"http with ports replaces the default", plain("alt.example.com", 80), Deny, ReasonNoMatchingRule, ""},
		{"http with ports", plain("alt.example.com", 8080), Inspect, ReasonAllowed, ""},
		{"http rule does not allow TLS", tls("plain.example.com", 80), Deny, ReasonNoMatchingRule, ""},
		{"https rule does not allow cleartext", plain("api.example.com", 443), Deny, ReasonNoMatchingRule, ""},
		{"passthrough does not allow cleartext", plain("pinned.example.com", 443), Deny, ReasonNoMatchingRule, ""},
		{"port filters before specificity", tls("only-wild.example.io", 8443), Passthrough, ReasonAllowed, "a rules[7].tlsPassthrough *.example.io:8443"},
	})
}

func TestUnionAndNoPolicy(t *testing.T) {
	a := pol("a", httpsRule("a.example.com"))
	b := pol("b", passRule("b.example.com", 443), httpRule("b.example.com"))
	p := Compile([]*v1alpha1.EgressPolicy{b, a, a}) // order and duplicates do not matter
	runDecide(t, p, []decideCase{
		{"from a", tls("a.example.com", 443), Inspect, ReasonAllowed, "a rules[0].https a.example.com:443"},
		{"from b", tls("b.example.com", 443), Passthrough, ReasonAllowed, "b rules[0].tlsPassthrough b.example.com:443"},
		{"from b, http", plain("b.example.com", 80), Inspect, ReasonAllowed, "b rules[1].http b.example.com:80"},
		{"in neither", tls("c.example.com", 443), Deny, ReasonNoMatchingRule, ""},
	})

	t.Run("same verdict in two policies is not a conflict", func(t *testing.T) {
		p := Compile([]*v1alpha1.EgressPolicy{pol("x", httpsRule("s.example.com")), pol("y", httpsRule("s.example.com"))})
		if r := p.Rejections(); len(r) != 0 {
			t.Fatalf("rejections = %+v", r)
		}
		runDecide(t, p, []decideCase{{"first policy decides", tls("s.example.com", 443), Inspect, ReasonAllowed, "x rules[0].https s.example.com:443"}})
	})

	for name, none := range map[string]*Policy{"nil": nil, "zero": {}, "empty": Compile(nil), "nil entries": Compile([]*v1alpha1.EgressPolicy{nil})} {
		t.Run("no policy: "+name, func(t *testing.T) {
			if none.Selected() {
				t.Fatal("Selected() = true")
			}
			for _, in := range []Input{tls("a.example.com", 443), plain("a.example.com", 80), tls("10.0.0.1", 443), tls("", 443)} {
				if d := none.Decide(in); d.Verdict != Deny || d.Reason != ReasonNoPolicy {
					t.Errorf("Decide(%+v) = %+v", in, d)
				}
			}
			if none.CoversName("a.example.com") || len(none.DNSPatterns()) != 0 {
				t.Error("no policy covers DNS names")
			}
		})
	}
}

func TestConflicts(t *testing.T) {
	inspect := pol("inspect", httpsRule("api.example.com"), httpsRule("only-inspect.example.com"))
	pass := pol("pass", passRule("api.example.com", 443, 8443), passRule("only-pass.example.com", 443))
	bystander := pol("bystander", httpsRule("*.example.com"), httpsRule("bystander.example.com"))
	p := Compile([]*v1alpha1.EgressPolicy{inspect, pass, bystander})

	runDecide(t, p, []decideCase{
		{"conflicting host is denied", tls("api.example.com", 443), Deny, ReasonPolicyRejected, "inspect rules[0].https api.example.com:443"},
		{"rejected policy's other host stays denied", tls("only-inspect.example.com", 443), Deny, ReasonPolicyRejected, "inspect rules[1].https only-inspect.example.com:443"},
		{"other rejected policy's host stays denied", tls("only-pass.example.com", 443), Deny, ReasonPolicyRejected, "pass rules[1].tlsPassthrough only-pass.example.com:443"},
		{"rejected passthrough on another port still denies", tls("api.example.com", 8443), Deny, ReasonPolicyRejected, "pass rules[0].tlsPassthrough api.example.com:8443"},
		{"accepted policy still works", tls("bystander.example.com", 443), Inspect, ReasonAllowed, "bystander rules[1].https bystander.example.com:443"},
		{"accepted wildcard still covers unrelated names", tls("free.example.com", 443), Inspect, ReasonAllowed, "bystander rules[0].https *.example.com:443"},
	})

	rej := p.Rejections()
	if got := []string{rej[0].Policy.Name, rej[1].Policy.Name}; len(rej) != 2 || !slices.Equal(got, []string{"inspect", "pass"}) {
		t.Fatalf("rejections = %+v", rej)
	}
	for _, r := range rej {
		if r.Reason != v1alpha1.ReasonConflict || len(r.Conflicts) != 1 {
			t.Fatalf("rejection = %+v", r)
		}
		c := r.Conflicts[0]
		if c.Host != "api.example.com" || c.Port != 443 || len(c.Rules) != 2 ||
			c.Rules[0].Kind != KindHTTPS || c.Rules[1].Kind != KindTLSPassthrough {
			t.Fatalf("conflict = %+v", c)
		}
		want := "conflicting rules: api.example.com:443 is named by https (research/inspect rules[0]), tlsPassthrough (research/pass rules[0])"
		if r.Message != want {
			t.Fatalf("message = %q, want %q", r.Message, want)
		}
	}

	t.Run("conflict denies even where an accepted star would allow", func(t *testing.T) {
		p := Compile([]*v1alpha1.EgressPolicy{
			pol("a", httpsRule("x.example.com")), pol("b", passRule("x.example.com", 443)), pol("c", httpsRule("*")),
		})
		runDecide(t, p, []decideCase{
			{"denied", tls("x.example.com", 443), Deny, ReasonPolicyRejected, ""},
			{"star elsewhere", tls("y.example.com", 443), Inspect, ReasonAllowed, "c rules[0].https *:443"},
		})
	})

	t.Run("an accepted policy naming the same host and port is denied too", func(t *testing.T) {
		p := Compile([]*v1alpha1.EgressPolicy{
			pol("a", httpsRule("x.example.com")), pol("b", passRule("x.example.com", 443)), pol("c", httpsRule("x.example.com")),
		})
		runDecide(t, p, []decideCase{{"denied", tls("x.example.com", 443), Deny, ReasonPolicyRejected, ""}})
		if n := len(p.Rejections()); n != 3 {
			t.Fatalf("want all three policies rejected, got %+v", p.Rejections())
		}
	})

	t.Run("a more specific accepted rule still decides", func(t *testing.T) {
		p := Compile([]*v1alpha1.EgressPolicy{
			pol("a", httpsRule("*.example.com")), pol("b", passRule("*.example.com", 443)), pol("c", httpsRule("x.example.com")),
		})
		runDecide(t, p, []decideCase{
			{"exact from accepted policy", tls("x.example.com", 443), Inspect, ReasonAllowed, "c rules[0].https x.example.com:443"},
			{"wildcard conflict", tls("y.example.com", 443), Deny, ReasonPolicyRejected, ""},
		})
	})

	t.Run("conflict inside one policy", func(t *testing.T) {
		p := Compile([]*v1alpha1.EgressPolicy{pol("self", httpsRule("x.example.com"), passRule("x.example.com", 443))})
		if r := p.Rejections(); len(r) != 1 || r[0].Reason != v1alpha1.ReasonConflict {
			t.Fatalf("rejections = %+v", r)
		}
		runDecide(t, p, []decideCase{{"denied", tls("x.example.com", 443), Deny, ReasonPolicyRejected, ""}})
	})

	for _, tc := range []struct {
		name string
		a, b *v1alpha1.EgressPolicy
		in   Input
		want Verdict
	}{
		{"different ports", pol("a", httpsRule("x.example.com")), pol("b", passRule("x.example.com", 8443)), tls("x.example.com", 8443), Passthrough},
		{"wildcard versus exact", pol("a", httpsRule("*.example.com")), pol("b", passRule("x.example.com", 443)), tls("x.example.com", 443), Passthrough},
		{"star versus exact", pol("a", passRule("*", 443)), pol("b", httpsRule("x.example.com")), tls("y.example.com", 443), Passthrough},
		{"http versus passthrough on the same port", pol("a", httpRule("x.example.com", 8080)), pol("b", passRule("x.example.com", 8080)), plain("x.example.com", 8080), Inspect},
	} {
		t.Run("no conflict: "+tc.name, func(t *testing.T) {
			p := Compile([]*v1alpha1.EgressPolicy{tc.a, tc.b})
			if r := p.Rejections(); len(r) != 0 {
				t.Fatalf("rejections = %+v", r)
			}
			if d := p.Decide(tc.in); d.Verdict != tc.want {
				t.Fatalf("Decide = %+v, want %v", d, tc.want)
			}
		})
	}
}

func TestInvalidPolicyIsRejected(t *testing.T) {
	for _, tc := range []struct {
		name string
		p    *v1alpha1.EgressPolicy
		msg  string
	}{
		{"no rules", pol("bad"), "spec.rules: must not be empty"},
		{"empty rule", pol("bad", httpsRule("ok.example.com"), v1alpha1.EgressRule{}), "spec.rules[1]: exactly one of"},
		{"two kinds", pol("bad", v1alpha1.EgressRule{HTTP: httpRule("a.example.com").HTTP, HTTPS: httpsRule("a.example.com").HTTPS}), "exactly one of"},
		{"no hosts", pol("bad", httpsRule("")), "spec.rules[0].https.hosts: must not be empty"},
		{"malformed host", pol("bad", httpsRule("ok.example.com Bad.example.com")), `host "Bad.example.com"`},
		{"IP host", pol("bad", httpsRule("10.0.0.1")), `host "10.0.0.1"`},
		{"passthrough without ports", pol("bad", passRule("ok.example.com")), "spec.rules[0].tlsPassthrough.ports: required"},
		{"port out of range", pol("bad", httpsRule("ok.example.com", 70000)), "70000 is not a port number"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := Compile([]*v1alpha1.EgressPolicy{tc.p, pol("good", httpsRule("good.example.com"))})
			rej := p.Rejections()
			if len(rej) != 1 || rej[0].Policy.Name != "bad" || rej[0].Reason != v1alpha1.ReasonInvalid || !strings.Contains(rej[0].Message, tc.msg) {
				t.Fatalf("rejections = %+v, want Invalid containing %q", rej, tc.msg)
			}
			if d := p.Decide(tls("ok.example.com", 443)); d.Verdict != Deny {
				t.Fatalf("invalid policy allowed: %+v", d)
			}
			if d := p.Decide(tls("good.example.com", 443)); d.Verdict != Inspect {
				t.Fatalf("valid policy broken: %+v", d)
			}
		})
	}

	t.Run("invalid policy does not reject others by conflict", func(t *testing.T) {
		p := Compile([]*v1alpha1.EgressPolicy{
			pol("bad", passRule("x.example.com", 443), httpsRule("BAD")), pol("good", httpsRule("x.example.com")),
		})
		if rej := p.Rejections(); len(rej) != 1 || rej[0].Policy.Name != "bad" {
			t.Fatalf("rejections = %+v", rej)
		}
		// The invalid policy keeps denying its hosts.
		runDecide(t, p, []decideCase{{"denied", tls("x.example.com", 443), Deny, ReasonPolicyRejected, "bad rules[0].tlsPassthrough x.example.com:443"}})
	})
}

func TestDNSNames(t *testing.T) {
	p := Compile([]*v1alpha1.EgressPolicy{
		pol("a",
			httpsRule("api.example.com"),
			httpsRule("*.svc.example.org"),
			httpRule("plain.example.net"),
			passRule("pinned.example.com", 8443),
		),
		// A conflict on an exact name under an accepted wildcard.
		pol("w", httpsRule("*.cdn.example")),
		pol("x", httpsRule("bad.cdn.example")),
		pol("y", passRule("bad.cdn.example", 443)),
	})
	for _, tc := range []struct {
		name string
		want bool
	}{
		{"api.example.com", true},
		{"API.EXAMPLE.COM.", true},
		{"a.svc.example.org", true},
		{"svc.example.org", false},
		{"a.b.svc.example.org", false},
		{"plain.example.net", true},
		{"pinned.example.com", true},
		{"example.com", false},
		{"other.cdn.example", true},
		{"bad.cdn.example", false},
		{"10.0.0.1", false},
		{"not a name", false},
		{"", false},
	} {
		if got := p.CoversName(tc.name); got != tc.want {
			t.Errorf("CoversName(%q) = %v, want %v", tc.name, got, tc.want)
		}
	}
	want := []string{"*.cdn.example", "*.svc.example.org", "api.example.com", "pinned.example.com", "plain.example.net"}
	if got := p.DNSPatterns(); !slices.Equal(got, want) {
		t.Errorf("DNSPatterns() = %q, want %q", got, want)
	}

	t.Run("star covers every name", func(t *testing.T) {
		p := Compile([]*v1alpha1.EgressPolicy{pol("any", passRule("*", 443))})
		for _, n := range []string{"a", "x.y.z", "anything.example.com"} {
			if !p.CoversName(n) {
				t.Errorf("CoversName(%q) = false", n)
			}
		}
		if p.CoversName("10.0.0.1") {
			t.Error("an IP literal is not a DNS name")
		}
	})

	t.Run("a name denied on one port but allowed on another is covered", func(t *testing.T) {
		p := Compile([]*v1alpha1.EgressPolicy{
			pol("a", httpsRule("x.example.com")), pol("b", passRule("x.example.com", 443)), pol("c", httpsRule("*.example.com", 8443)),
		})
		if !p.CoversName("x.example.com") {
			t.Error("x.example.com is reachable on 8443")
		}
	})
}

func TestDecideName(t *testing.T) {
	p := Compile([]*v1alpha1.EgressPolicy{
		pol("a", httpsRule("api.example.com"), httpRule("*.svc.example.org")),
		pol("x", httpsRule("bad.example.com")),
		pol("y", passRule("bad.example.com", 443)),
	})
	for _, tc := range []struct {
		name   string
		reason Reason
		rule   string
	}{
		{"API.example.com.", ReasonAllowed, "a/0/api.example.com"},
		{"q.svc.example.org", ReasonAllowed, "a/1/*.svc.example.org"},
		{"bad.example.com", ReasonPolicyRejected, "x/0/bad.example.com"},
		{"other.example.com", ReasonNoMatchingRule, ""},
		{"10.0.0.1", ReasonInvalidHost, ""},
		{"", ReasonInvalidHost, ""},
		{"a_b.example.com", ReasonInvalidHost, ""},
	} {
		d := p.DecideName(tc.name)
		var rule string
		if d.Rule != nil {
			rule = fmt.Sprintf("%s/%d/%s", d.Rule.Policy.Name, d.Rule.Index, d.Rule.Host)
		}
		if d.Reason != tc.reason || rule != tc.rule || (d.Verdict != Deny) != (tc.reason == ReasonAllowed) {
			t.Errorf("DecideName(%q) = %v/%s %q, want %s %q", tc.name, d.Verdict, d.Reason, rule, tc.reason, tc.rule)
		}
		if p.CoversName(tc.name) != (d.Verdict != Deny) {
			t.Errorf("CoversName(%q) disagrees with DecideName", tc.name)
		}
	}
	if d := Compile(nil).DecideName("api.example.com"); d.Reason != ReasonNoPolicy || d.Verdict != Deny {
		t.Errorf("no policy: %+v", d)
	}
}

func TestSelect(t *testing.T) {
	mk := func(namespace, name string, sel metav1.LabelSelector) *v1alpha1.EgressPolicy {
		p := pol(name, httpsRule("x.example.com"))
		p.Namespace, p.Spec.SandboxSelector = namespace, sel
		return p
	}
	coding := metav1.LabelSelector{MatchLabels: map[string]string{"boxe.dev/profile": "coding"}}
	policies := []*v1alpha1.EgressPolicy{
		mk(ns, "coding", coding),
		mk(ns, "all", metav1.LabelSelector{}),
		mk("other", "elsewhere", metav1.LabelSelector{}),
		mk(ns, "expr", metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{{Key: "boxe.dev/tier", Operator: metav1.LabelSelectorOpIn, Values: []string{"gold"}}}}),
		mk(ns, "broken", metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{{Key: "k", Operator: "Bogus"}}}),
		nil,
	}
	for _, tc := range []struct {
		labels map[string]string
		want   []string
	}{
		{map[string]string{"boxe.dev/profile": "coding"}, []string{"coding", "all"}},
		{map[string]string{"boxe.dev/profile": "browsing", "boxe.dev/tier": "gold"}, []string{"all", "expr"}},
		{nil, []string{"all"}},
	} {
		got, errs := Select(policies, ns, tc.labels)
		var names []string
		for _, p := range got {
			names = append(names, p.Name)
		}
		if !slices.Equal(names, tc.want) {
			t.Errorf("Select(%v) = %v, want %v", tc.labels, names, tc.want)
		}
		if len(errs) != 1 || !strings.Contains(errs[0].Error(), "research/broken") {
			t.Errorf("errs = %v", errs)
		}
	}
}
