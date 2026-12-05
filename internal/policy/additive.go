package policy

// slotID is what Additive compares of a slot: pattern, leg, port, verdict and
// audit. The rule that decides it and its reason are not compared.
type slotID struct {
	pattern HostPattern
	leg     Leg
	port    uint16
	verdict Verdict
	audit   bool
}

func idOf(s Slot) slotID {
	return slotID{pattern: s.Pattern, leg: s.Leg, port: s.Port, verdict: s.Verdict, audit: s.Audit}
}

// Additive reports whether a Sandbox's policy changing from the slots old to
// the slots new only adds: every old slot survives identically, and no
// added slot is a Deny or is more specific than an old slot, on the same leg
// and port, with a different verdict. Any other change narrows the policy,
// and the Tunnel resets the Sandbox's streams.
//
// Only slots are compared, so a change of routes alone is additive: a
// held WebSocket survives a narrowing of its host's routes. That is the accepted residual.
func Additive(in Install, old, new []Slot) bool {
	in = in.OrDefault()
	have := make(map[slotID]bool, len(new))
	for _, s := range new {
		have[idOf(s)] = true
	}
	was := make(map[slotID]bool, len(old))
	for _, s := range old {
		if !have[idOf(s)] {
			return false
		}
		was[idOf(s)] = true
	}
	for _, s := range new {
		if was[idOf(s)] {
			continue
		}
		if s.Verdict == Deny {
			return false
		}
		for _, o := range old {
			if o.Leg == s.Leg && o.Port == s.Port && o.Verdict != s.Verdict && in.moreSpecific(s.Pattern, o.Pattern) {
				return false
			}
		}
	}
	return true
}

// moreSpecific reports whether p is a different pattern from q that q
// matches every name of, so that p, once added, takes those names from q:
// an exact name one label below a wildcard, or any pattern but "*" under
// "*" outside the ingress domain ("*" matches no name in it).
func (in Install) moreSpecific(p, q HostPattern) bool {
	switch q.kind {
	case kindAny:
		return p.kind != kindAny && !in.inIngressDomain(p)
	case kindWildcard:
		return p.kind == kindExact && parentOf(p.name) == q.name
	}
	return false
}
