package policy

import (
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/samueltorres/boxe/api/v1alpha1"
	"github.com/samueltorres/boxe/internal/pathmatch"
)

// compileSeeds are EgressPolicy specs (a JSON array, one spec per policy)
// covering every rule kind, routes, Audit, conflicts and invalid entries.
var compileSeeds = []string{
	`[{"rules":[{"https":{"hosts":["api.example.com","*.svc.example.org"]}},{"tlsPassthrough":{"hosts":["*"],"ports":[8443]}},{"http":{"hosts":["plain.example.com"]}}]},
	  {"rules":[{"tlsPassthrough":{"hosts":["api.example.com"],"ports":[443]}}]},
	  {"rules":[{"https":{"hosts":["*.example.com"]}}]}]`,
	`[{"rules":[{"https":{"hosts":["api.example.com"],"routes":[{"methods":["POST"],"paths":["/v1/messages"]},{"methods":["GET","HEAD"],"paths":["/repos/acme/*","/repos/acme/*/**"],"caseInsensitive":true},{"methods":["DELETE"]}]}},{"https":{"hosts":["open.example.com"]}}]}]`,
	`[{"enforcementMode":"Audit","rules":[{"https":{"hosts":["api.example.com"],"routes":[{"methods":["GET"],"paths":["/a/*"]}]}}]},
	  {"rules":[{"https":{"hosts":["*.example.com"],"ports":[443,8443],"routes":[]}}]}]`,
	`[{"enforcementMode":"Audit","rules":[{"tlsPassthrough":{"hosts":["x.example.com"],"ports":[443]}}]},{"rules":[{"https":{"hosts":["x.example.com"]}}]}]`,
	`[{"rules":[{"https":{"hosts":["a..b","*.*","10.0.0.1","API.example.com","example.com."],"ports":[0,65536,-1]}}]},{"rules":[{}]},{"rules":[{"http":{"hosts":["a"]},"https":{"hosts":["a"]}}]}]`,
	`[{"rules":[{"https":{"hosts":["a.example.com"],"routes":[{"methods":["BREW"],"paths":["/a/**/b","/..","relative","/a%2F"]}]}}]}]`,
	`[{"enforcementMode":"Bogus","rules":[]},{"sandboxSelector":{"matchLabels":{"a":"b"}},"rules":null}]`,
}

func fuzzPolicies(specs []v1alpha1.EgressPolicySpec) []*v1alpha1.EgressPolicy {
	out := make([]*v1alpha1.EgressPolicy, len(specs))
	for i := range specs {
		out[i] = &v1alpha1.EgressPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: fmt.Sprintf("p%d", i)}, Spec: specs[i]}
	}
	return out
}

// FuzzCompile compiles arbitrary policy sets, as an EgressPolicy author
// writes them (the CRD schema is not assumed to have run), and decides an
// arbitrary request against the result. Compiling never panics and does not
// depend on the order the policies come in; an allow names a rule of an
// accepted policy whose host pattern, port and kind fit the request, and
// whose route, when one is named, matches the canonical path.
func FuzzCompile(f *testing.F) {
	for _, s := range compileSeeds {
		for _, r := range []struct {
			host, method, path string
			port               uint16
			tls                bool
		}{
			{"api.example.com", "POST", "/v1/messages", 443, true},
			{"x.svc.example.org", "GET", "/repos/acme/x/y", 8443, true},
			{"plain.example.com", "GET", "/", 80, false},
			{"x.example.com", "GET", "/a/b", 443, true},
		} {
			f.Add([]byte(s), r.host, r.port, r.tls, r.method, r.path)
		}
	}
	f.Fuzz(func(t *testing.T, specJSON []byte, host string, port uint16, isTLS bool, method, path string) {
		if len(specJSON) > 16<<10 {
			return
		}
		var specs []v1alpha1.EgressPolicySpec
		if err := json.Unmarshal(specJSON, &specs); err != nil || len(specs) > 16 {
			return
		}
		pols := fuzzPolicies(specs)
		p := Compile(pols)
		reversed := slices.Clone(pols)
		slices.Reverse(reversed)
		q := Compile(reversed)

		leg := LegCleartext
		if isTLS {
			leg = LegTLS
		}
		in := Input{Leg: leg, Host: host, Port: port}
		r := Request{Input: in, Method: method, Path: path}
		d, rd := p.Decide(in), p.DecideRequest(r)
		for _, c := range []struct {
			what string
			a, b any
		}{
			{"slots", p.Slots(), q.Slots()},
			{"rejections", p.Rejections(), q.Rejections()},
			{"DNS patterns", p.DNSPatterns(), q.DNSPatterns()},
			{"shadowed audit", p.ShadowedAudit(), q.ShadowedAudit()},
			{"decision", d, q.Decide(in)},
			{"request decision", fmt.Sprint(rd), fmt.Sprint(q.DecideRequest(r))},
			{"name decision", p.DecideName(host), q.DecideName(host)},
		} {
			if !reflect.DeepEqual(c.a, c.b) {
				t.Fatalf("%s depend on policy order:\n%+v\n%+v", c.what, c.a, c.b)
			}
		}

		rejected := map[PolicyRef]bool{}
		for _, rej := range p.Rejections() {
			rejected[rej.Policy] = true
		}
		audit := map[PolicyRef]bool{}
		for _, pol := range pols {
			audit[refOf(pol)] = pol.Spec.EnforcementMode == v1alpha1.EnforcementModeAudit
		}
		checkAllow := func(what string, d Decision) {
			if d.Verdict == Deny {
				return
			}
			if d.Rule == nil {
				t.Fatalf("%s: allow without a rule: %+v", what, d)
			}
			if rejected[d.Rule.Policy] {
				t.Fatalf("%s: allowed by %v of a rejected policy", what, d.Rule)
			}
			if d.Audit != audit[d.Rule.Policy] {
				t.Fatalf("%s: audit %v by %v", what, d.Audit, d.Rule)
			}
			pattern, err := ParseHostPattern(d.Rule.Host)
			if err != nil || !pattern.Matches(host) || d.Rule.Port != port {
				t.Fatalf("%s: %q:%d allowed by %v", what, host, port, d.Rule)
			}
			if (d.Rule.Kind == KindHTTP) != (leg == LegCleartext) {
				t.Fatalf("%s: rule kind %s decided leg %v", what, d.Rule.Kind, leg)
			}
		}
		checkAllow("Decide", d)
		if d.Verdict != Deny && d.Reason != ReasonAllowed {
			t.Fatalf("Decide: verdict %v with reason %v", d.Verdict, d.Reason)
		}
		if d.Verdict != Deny && !p.CoversName(host) {
			if dest, _ := normalizeHost(host); dest.name != "" {
				t.Fatalf("%q is allowed but not covered for DNS", host)
			}
		}
		switch rd.Verdict {
		case Deny:
		case Inspect:
			checkAllow("DecideRequest", rd)
			if d.Verdict != Inspect {
				t.Fatalf("DecideRequest allowed a request to a host Decide gives %v", d.Verdict)
			}
			if rd.WouldDeny && !rd.Audit {
				t.Fatalf("would-deny outside Audit: %+v", rd)
			}
			if rd.Pattern != "" && !rd.WouldDeny {
				if _, err := pathmatch.Canonicalize(path); err != nil {
					t.Fatalf("allowed non-canonical path %q by %q", path, rd.Pattern)
				}
				if _, ok := parseMethod(method); !ok {
					t.Fatalf("allowed method %q by %q", method, rd.Pattern)
				}
			}
		default:
			t.Fatalf("DecideRequest verdict %v", rd.Verdict)
		}
	})
}
