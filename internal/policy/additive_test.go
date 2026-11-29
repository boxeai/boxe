package policy

import (
	"strconv"
	"strings"
	"testing"

	"github.com/samueltorres/boxe/api/v1alpha1"
)

// slotsOf parses "leg/port pattern verdict[ audit]" lines into slots.
func slotsOf(t *testing.T, lines ...string) []Slot {
	t.Helper()
	var out []Slot
	for _, l := range lines {
		f := strings.Fields(l)
		if len(f) < 3 {
			t.Fatalf("bad slot %q", l)
		}
		legPort := strings.SplitN(f[0], "/", 2)
		leg := LegTLS
		if legPort[0] == "http" {
			leg = LegCleartext
		}
		port, err := strconv.Atoi(legPort[1])
		if err != nil {
			t.Fatal(err)
		}
		p, err := ParseHostPattern(f[1])
		if err != nil {
			t.Fatal(err)
		}
		v := map[string]Verdict{"Inspect": Inspect, "Passthrough": Passthrough, "Deny": Deny}[f[2]]
		out = append(out, Slot{Pattern: p, Leg: leg, Port: uint16(port), Verdict: v, Audit: len(f) > 3 && f[3] == "audit"})
	}
	return out
}

// TestAdditive is D97's additive test: a change is additive when every old
// slot survives identically and no added slot is a Deny or is more specific
// than an old slot with a different verdict.
func TestAdditive(t *testing.T) {
	in := Install{IngressDomain: "sb.example.org", IngressAudience: "boxe-ingress"}
	cases := []struct {
		name     string
		old, new []string
		want     bool
	}{
		{"no change", []string{"tls/443 example.com Inspect"}, []string{"tls/443 example.com Inspect"}, true},
		{"both empty", nil, nil, true},
		{"first policy", nil, []string{"tls/443 example.com Inspect"}, true},
		{"host added", []string{"tls/443 example.com Inspect"}, []string{"tls/443 example.com Inspect", "tls/443 example.org Passthrough"}, true},
		{"port added", []string{"tls/443 example.com Inspect"}, []string{"tls/443 example.com Inspect", "tls/8443 example.com Inspect"}, true},
		{"policy deleted", []string{"tls/443 example.com Inspect"}, nil, false},
		{"host removed", []string{"tls/443 a.example Inspect", "tls/443 b.example Inspect"}, []string{"tls/443 a.example Inspect"}, false},
		{"verdict changed", []string{"tls/443 example.com Passthrough"}, []string{"tls/443 example.com Inspect"}, false},
		{"Enforce to Audit", []string{"tls/443 example.com Inspect"}, []string{"tls/443 example.com Inspect audit"}, false},
		{"Audit to Enforce", []string{"tls/443 example.com Inspect audit"}, []string{"tls/443 example.com Inspect"}, false},
		{"port moved", []string{"tls/443 example.com Inspect"}, []string{"tls/8443 example.com Inspect"}, false},
		{"leg moved", []string{"http/80 example.com Inspect"}, []string{"tls/80 example.com Inspect"}, false},
		{"added Deny", []string{"tls/443 example.com Inspect"}, []string{"tls/443 example.com Inspect", "tls/443 other.example Deny"}, false},
		{"first policy has a Deny", nil, []string{"tls/443 example.com Deny"}, false},

		// Wildcard shadowing: an added slot more specific than an old one
		// takes some of its names.
		{"exact under wildcard, other verdict", []string{"tls/443 *.example.com Passthrough"},
			[]string{"tls/443 *.example.com Passthrough", "tls/443 api.example.com Inspect"}, false},
		{"exact under wildcard, same verdict", []string{"tls/443 *.example.com Inspect"},
			[]string{"tls/443 *.example.com Inspect", "tls/443 api.example.com Inspect"}, true},
		{"exact under wildcard, same verdict, Audit", []string{"tls/443 *.example.com Inspect"},
			[]string{"tls/443 *.example.com Inspect", "tls/443 api.example.com Inspect audit"}, true},
		{"exact two labels under wildcard is not shadowed", []string{"tls/443 *.example.com Passthrough"},
			[]string{"tls/443 *.example.com Passthrough", "tls/443 a.b.example.com Inspect"}, true},
		{"wildcard under star, other verdict", []string{"tls/443 * Inspect"},
			[]string{"tls/443 * Inspect", "tls/443 *.example.com Passthrough"}, false},
		{"exact under star, other verdict", []string{"tls/443 * Passthrough"},
			[]string{"tls/443 * Passthrough", "tls/443 example.com Inspect"}, false},
		{"exact under star, same verdict", []string{"tls/443 * Inspect"},
			[]string{"tls/443 * Inspect", "tls/443 example.com Inspect"}, true},
		{"under star on another port", []string{"tls/443 * Passthrough"},
			[]string{"tls/443 * Passthrough", "tls/8443 example.com Inspect"}, true},
		{"under star on another leg", []string{"http/80 * Inspect"},
			[]string{"http/80 * Inspect", "tls/80 example.com Passthrough"}, true},
		{"star added over exact", []string{"tls/443 example.com Inspect"},
			[]string{"tls/443 example.com Inspect", "tls/443 * Passthrough"}, true},
		{"wildcard added over exact", []string{"tls/443 api.example.com Inspect"},
			[]string{"tls/443 api.example.com Inspect", "tls/443 *.example.com Passthrough"}, true},
		// "*" matches no name in the ingress domain, so an ingress name is
		// not more specific than it.
		{"ingress name under star", []string{"tls/443 * Passthrough"},
			[]string{"tls/443 * Passthrough", "tls/443 8080-a.ns.sb.example.org Inspect"}, true},
		{"ingress wildcard under star", []string{"tls/443 * Passthrough"},
			[]string{"tls/443 * Passthrough", "tls/443 *.ns.sb.example.org Inspect"}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := Additive(in, slotsOf(t, tc.old...), slotsOf(t, tc.new...)); got != tc.want {
				t.Fatalf("Additive(%v -> %v) = %v, want %v", tc.old, tc.new, got, tc.want)
			}
		})
	}
}

// TestAdditiveCompiled runs the additive test over compiled policies, so the
// slots are the ones boxe-node really keeps: a conflict rejects a policy,
// which turns its slots into Denies.
func TestAdditiveCompiled(t *testing.T) {
	in := DefaultInstall()
	compile := func(ps ...*v1alpha1.EgressPolicy) []Slot { return CompileInstall(in, ps, nil).Slots() }
	base := pol("base", httpsRule("api.example.com"), passRule("*.pinned.example", 443))
	cases := []struct {
		name string
		new  []*v1alpha1.EgressPolicy
		want bool
	}{
		{"unchanged", []*v1alpha1.EgressPolicy{base}, true},
		{"second policy adds a host", []*v1alpha1.EgressPolicy{base, pol("more", httpsRule("pypi.org"))}, true},
		{"conflict rejects both", []*v1alpha1.EgressPolicy{base, pol("clash", passRule("api.example.com", 443))}, false},
		{"exact inspected under the passthrough wildcard", []*v1alpha1.EgressPolicy{base, pol("more", httpsRule("x.pinned.example"))}, false},
		{"deleted", nil, false},
		{"Audit added elsewhere", []*v1alpha1.EgressPolicy{base, audit(pol("try", httpsRule("pypi.org")))}, true},
	}
	old := compile(base)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := Additive(in, old, compile(tc.new...)); got != tc.want {
				t.Fatalf("Additive = %v, want %v (new slots %+v)", got, tc.want, compile(tc.new...))
			}
		})
	}
}
