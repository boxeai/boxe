package policy

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/samueltorres/boxe/api/v1alpha1"
)

// crdHostPattern and crdLastLabel are the CRD's schema for a hosts entry:
// its pattern and its CEL rule. TestCRDHostSchema checks they are what the
// generated CRD holds.
const (
	crdHostPattern = `^(\*|(\*\.)?[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?(\.[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?)*)$`
	crdLastLabel   = `(^|[.])[0-9]+$`
	crdFile        = "../../deploy/charts/boxe/crds/boxe.samueltorres.github.io_egresspolicies.yaml"
)

var (
	crdHostRE      = regexp.MustCompile(crdHostPattern)
	crdLastLabelRE = regexp.MustCompile(crdLastLabel)
)

func crdAccepts(raw string) bool {
	return len(raw) >= 1 && len(raw) <= 253 && crdHostRE.MatchString(raw) &&
		(raw == "*" || !crdLastLabelRE.MatchString(raw))
}

func TestCRDHostSchema(t *testing.T) {
	b, err := os.ReadFile(crdFile)
	if err != nil {
		t.Fatal(err)
	}
	crd := string(b)
	for _, want := range []string{"pattern: " + crdHostPattern, "self.matches('" + crdLastLabel + "')", "maxLength: 253"} {
		if !strings.Contains(crd, want) {
			t.Errorf("generated CRD lacks %q; run make generate or update this test", want)
		}
	}
}

var hostSeeds = []string{
	"*", "*.", "**", "*.*", "*.example.com", "a.*.com", "api.example.com", "API.example.com",
	"example.com.", "10.0.0.1", "01.2.3.4", "1.2.3", "::1", "[::1]", "fe80::1%eth0", "a-.b", "-a.b",
	"a..b", ".a", "a.b:443", "https://a.b", "x.Kom", "a.123", "123.a", "\x00", "localhost",
	strings.Repeat("a", 63) + ".b", strings.Repeat("a", 64) + ".b", strings.Repeat("ab.", 84) + "c",
}

// FuzzParseHostPattern holds the engine's parser to the CRD schema, so the
// API server and the gateway cannot disagree about what a host is, and
// checks that a parsed pattern round-trips and matches as documented.
func FuzzParseHostPattern(f *testing.F) {
	for _, s := range hostSeeds {
		f.Add(s, "api.example.com")
	}
	f.Fuzz(func(t *testing.T, raw, host string) {
		p, err := ParseHostPattern(raw)
		if (err == nil) != crdAccepts(raw) {
			t.Fatalf("ParseHostPattern(%q) err = %v, CRD accepts = %v", raw, err, crdAccepts(raw))
		}
		if err != nil {
			return
		}
		if p.String() != raw {
			t.Fatalf("String() = %q, want %q", p.String(), raw)
		}
		d, ok := normalizeHost(host)
		matched := p.Matches(host)
		if !ok {
			if matched {
				t.Fatalf("%q matched invalid host %q", raw, host)
			}
			return
		}
		var want bool
		switch {
		case raw == "*":
			want = true
		case d.name == "":
			want = false // IP literals match only "*"
		case strings.HasPrefix(raw, "*."):
			label, found := strings.CutSuffix(d.name, raw[1:])
			want = found && label != "" && !strings.Contains(label, ".")
		default:
			want = d.name == raw
		}
		if matched != want {
			t.Fatalf("%q.Matches(%q) = %v, want %v", raw, host, matched, want)
		}
	})
}

// FuzzDecide checks that Decide never allows a host the deciding rule's
// pattern does not match, nor on another leg or port, and that a host the
// policy allows is covered for DNS.
func FuzzDecide(f *testing.F) {
	for _, s := range hostSeeds {
		f.Add(s, uint16(443), true)
	}
	f.Add("x.svc.example.org", uint16(8443), true)
	f.Add("plain.example.com", uint16(80), false)
	p := Compile([]*v1alpha1.EgressPolicy{
		pol("a", httpsRule("api.example.com *.svc.example.org"), passRule("*", 8443), httpRule("plain.example.com")),
		pol("b", passRule("api.example.com", 443)),
		pol("c", httpsRule("*.example.com")),
	})
	f.Fuzz(func(t *testing.T, host string, port uint16, isTLS bool) {
		leg := LegCleartext
		if isTLS {
			leg = LegTLS
		}
		d := p.Decide(Input{Leg: leg, Host: host, Port: port})
		if d.Verdict == Deny {
			return
		}
		if d.Rule == nil || d.Reason != ReasonAllowed {
			t.Fatalf("allow without a rule: %+v", d)
		}
		pattern, err := ParseHostPattern(d.Rule.Host)
		if err != nil || !pattern.Matches(host) || d.Rule.Port != port {
			t.Fatalf("Decide(%q, %d) allowed by %v", host, port, d.Rule)
		}
		if (d.Rule.Kind == KindHTTP) != (leg == LegCleartext) {
			t.Fatalf("rule kind %s decided leg %v", d.Rule.Kind, leg)
		}
		if dest, _ := normalizeHost(host); dest.name != "" && !p.CoversName(host) {
			t.Fatalf("%q is allowed but not covered for DNS", host)
		}
	})
}
