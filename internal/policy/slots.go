package policy

import (
	"cmp"
	"slices"
)

// Slot is the resolved outcome for one host pattern, leg and port: what
// Decide answers for a destination whose most specific matching pattern on
// that leg and port is Pattern. Reason is ReasonAllowed (Verdict Inspect or
// Passthrough) or ReasonPolicyRejected (Verdict Deny).
//
// The Egress Gateway turns the TLS slots into Envoy's server-name table
// (P1.9): Envoy picks the chain alone, so the table must give exactly the
// answers Decide gives.
type Slot struct {
	Pattern HostPattern
	Leg     Leg
	Port    uint16
	Verdict Verdict
	Reason  Reason
	Rule    RuleRef
}

// Slots lists every slot of the policy, sorted by leg, port, then pattern
// (exact names, then wildcards, then "*", each alphabetically). A nil or
// unselected policy has none.
func (p *Policy) Slots() []Slot {
	if !p.Selected() {
		return nil
	}
	out := make([]Slot, 0, len(p.slots))
	for k, s := range p.slots {
		out = append(out, Slot{Pattern: k.pattern, Leg: k.leg, Port: k.port, Verdict: s.verdict, Reason: s.reason, Rule: s.rule})
	}
	slices.SortFunc(out, func(a, b Slot) int {
		return cmp.Or(cmp.Compare(a.Leg, b.Leg), cmp.Compare(a.Port, b.Port),
			cmp.Compare(a.Pattern.kind, b.Pattern.kind), cmp.Compare(a.Pattern.name, b.Pattern.name))
	})
	return out
}

// IsAny reports whether the pattern is "*".
func (p HostPattern) IsAny() bool { return p.kind == kindAny }

// ExactName returns the name of an exact pattern.
func (p HostPattern) ExactName() (string, bool) { return p.name, p.kind == kindExact }

// WildcardParent returns the name after "*." of a wildcard pattern: the
// pattern matches the names with exactly one more label than it.
func (p HostPattern) WildcardParent() (string, bool) { return p.name, p.kind == kindWildcard }
