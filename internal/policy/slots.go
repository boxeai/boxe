package policy

import (
	"cmp"
	"fmt"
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
	// Audit: the slot is decided by accepted Audit policies.
	Audit bool
}

// Slots lists every slot of the policy, sorted by leg, port, then pattern
// (exact names, then wildcards, then "*", each alphabetically). A nil or
// unselected policy has none.
//
// An Audit slot is listed only where no enforcing slot on its leg and port
// covers its pattern (the same pattern, "*.name" over an exact name one
// label below, or "*"): such a slot never decides, because an enforcing
// slot matches every name it would. So a most-specific-entry lookup over
// the list, as Envoy's server-name matcher does, gives Decide's answers.
func (p *Policy) Slots() []Slot {
	if !p.Selected() {
		return nil
	}
	out := make([]Slot, 0, len(p.slots)+len(p.audit))
	for k, s := range p.slots {
		out = append(out, Slot{Pattern: k.pattern, Leg: k.leg, Port: k.port, Verdict: s.verdict, Reason: s.reason, Rule: s.rule})
	}
	for k, s := range p.audit {
		if p.enforcingCovers(k) {
			continue
		}
		out = append(out, Slot{Pattern: k.pattern, Leg: k.leg, Port: k.port, Verdict: s.verdict, Reason: s.reason, Rule: s.rule, Audit: true})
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

// enforcingCovers reports whether an enforcing slot on k's leg and port
// matches every name k's pattern matches.
func (p *Policy) enforcingCovers(k slotKey) bool {
	_, ok := p.coveringSlot(k)
	return ok
}

// coveringSlot is the most specific enforcing slot on k's leg and port
// that matches every name k's pattern matches.
func (p *Policy) coveringSlot(k slotKey) (slot, bool) {
	covering := []HostPattern{k.pattern}
	if k.pattern.kind == kindExact {
		if parent := parentOf(k.pattern.name); parent != "" {
			covering = append(covering, HostPattern{kind: kindWildcard, name: parent})
		}
	}
	if !p.install.inIngressDomain(k.pattern) {
		// "*" matches no name in the ingress domain (Install).
		covering = append(covering, HostPattern{kind: kindAny})
	}
	for _, c := range covering {
		if s, ok := p.slots[slotKey{pattern: c, legPort: k.legPort}]; ok {
			return s, true
		}
	}
	return slot{}, false
}

// Shadow is an Audit rule's host pattern and port that an enforcing rule
// decides instead (D41): the Audit rule has no effect there, neither its
// host verdict nor its routes.
type Shadow struct {
	// Rule is the Audit rule, with the pattern and port shadowed.
	Rule RuleRef
	// By is the enforcing rule that decides instead.
	By RuleRef
	// Rejected: By belongs to a rejected policy, which denies.
	Rejected bool
	// Only is set when By decides only some of the names Rule.Host
	// matches: By.Host's. Empty when By decides all of them.
	Only string
}

func (s Shadow) String() string {
	by := "Enforce rule " + s.By.String()
	if s.Rejected {
		by = "rejected rule " + s.By.String() + ", which denies"
	}
	r := s.Rule
	what := fmt.Sprintf("rules[%d].%s %s:%d", r.Index, r.Kind, r.Host, r.Port)
	if s.Only != "" {
		return fmt.Sprintf("%s is decided for %s by %s", what, s.Only, by)
	}
	return fmt.Sprintf("%s is decided by %s", what, by)
}

// ShadowedAudit lists, sorted, every Audit rule's pattern and port that an
// enforcing slot decides instead, wholly (it covers the pattern) or for
// some names (an exact name under an Audit "*.name", any pattern under an
// Audit "*"). boxe-controller reports them in the Audit policy's
// condition so that an inert Audit rule is never silent.
func (p *Policy) ShadowedAudit() []Shadow {
	if p == nil {
		return nil
	}
	var out []Shadow
	add := func(as slot, by slot, only string) {
		for _, r := range as.rules {
			out = append(out, Shadow{Rule: r, By: by.rule, Rejected: by.reason == ReasonPolicyRejected, Only: only})
		}
	}
	for k, as := range p.audit {
		if cs, ok := p.coveringSlot(k); ok {
			add(as, cs, "")
			continue
		}
		// Partly: enforcing slots on the same leg and port for names the
		// Audit pattern also matches.
		for ek, es := range p.slots {
			if ek.legPort != k.legPort || ek.pattern == k.pattern {
				continue
			}
			switch {
			case k.pattern.kind == kindWildcard && ek.pattern.kind == kindExact && parentOf(ek.pattern.name) == k.pattern.name,
				k.pattern.kind == kindAny && !p.install.inIngressDomain(ek.pattern):
				add(as, es, ek.pattern.String())
			}
		}
	}
	slices.SortFunc(out, func(a, b Shadow) int {
		return cmp.Or(compareRuleRef(a.Rule, b.Rule), cmp.Compare(a.Only, b.Only), compareRuleRef(a.By, b.By))
	})
	return out
}
