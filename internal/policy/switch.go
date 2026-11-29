package policy

import (
	"fmt"
	"slices"
	"strings"

	"github.com/samueltorres/boxe/internal/pathmatch"
)

// Change is how two effective policies differ on the destinations one host
// pattern matches on one leg and port (Compare). boxectl's lint uses it for
// what switching an Audit policy to Enforce would change (D41, D47).
type Change struct {
	// Narrows: some request the first policy allows the second denies, or
	// may (a verdict lowered, routes not proven to be kept, a would-deny
	// becoming a deny).
	Narrows bool
	// Widens: some request the first policy denies the second allows, or
	// may.
	Widens bool
	// Credential: the credential injected differs, one with and one
	// without included.
	Credential bool
	// Names are representative destinations whose decision changes.
	Names []string
}

// Same reports whether Compare proved the decisions identical: verdict,
// reason, mode, the routes that add up and the credential.
func (c Change) Same() bool { return !c.Narrows && !c.Widens && !c.Credential }

func (c Change) String() string {
	var parts []string
	switch {
	case c.Narrows && c.Widens:
		parts = append(parts, "narrows and widens")
	case c.Narrows:
		parts = append(parts, "narrows")
	case c.Widens:
		parts = append(parts, "widens")
	}
	if c.Credential {
		parts = append(parts, "changes the credential injected")
	}
	if len(parts) == 0 {
		return "unchanged"
	}
	return strings.Join(parts, " and ")
}

// Compare compares how before and after decide every destination pattern
// matches on leg and port, slot by slot as Decide and DecideRequest find
// them. Destinations are represented by the exact names either policy names
// under pattern, a name under each wildcard pattern either names, a name no
// pattern of either names, and an IP literal for "*". Two slots are the same
// only when proven so: equal verdicts, reasons and modes, routes that cover
// each other (pathmatch.Covers), and the same credential.
func Compare(before, after *Policy, pattern HostPattern, leg Leg, port uint16) Change {
	var out Change
	for _, d := range representatives(before, after, pattern, leg, port) {
		b, bok := before.lookupSelected(d, legPort{leg: leg, port: port})
		a, aok := after.lookupSelected(d, legPort{leg: leg, port: port})
		c := compareSlots(b, bok, a, aok)
		if !c.Same() {
			out.Narrows = out.Narrows || c.Narrows
			out.Widens = out.Widens || c.Widens
			out.Credential = out.Credential || c.Credential
			name := d.name
			if name == "" {
				name = d.ip.String()
			}
			out.Names = append(out.Names, name)
		}
	}
	return out
}

func (p *Policy) lookupSelected(d destination, lp legPort) (slot, bool) {
	if !p.Selected() {
		return slot{}, false
	}
	return p.lookup(d, lp)
}

// representatives lists destinations that pattern matches, at least one for
// every slot of either policy that could decide some of them.
func representatives(before, after *Policy, pattern HostPattern, leg Leg, port uint16) []destination {
	var names []string
	exact, parents := map[string]bool{}, map[string]bool{}
	var wildParents []string
	for _, p := range []*Policy{before, after} {
		if p == nil {
			continue
		}
		for _, m := range []map[slotKey]slot{p.slots, p.audit} {
			for k := range m {
				if k.leg != leg || k.port != port {
					continue
				}
				switch k.pattern.kind {
				case kindExact:
					exact[k.pattern.name] = true
					if pattern.matches(destination{name: k.pattern.name}) {
						names = append(names, k.pattern.name)
					}
				case kindWildcard:
					parents[k.pattern.name] = true
					wildParents = append(wildParents, k.pattern.name)
				}
			}
		}
	}
	fresh := func(parent string) string {
		for i := 0; ; i++ {
			n := fmt.Sprintf("boxe-probe-%d", i)
			if parent != "" {
				n += "." + parent
			} else {
				n += ".invalid-tld"
			}
			// Under a named parent the name must only avoid exact
			// patterns; with none it must avoid every wildcard too.
			if !exact[n] && (parent != "" || !parents[parentOf(n)]) {
				return n
			}
		}
	}
	switch pattern.kind {
	case kindExact:
		names = append(names, pattern.name)
	case kindWildcard:
		names = append(names, fresh(pattern.name))
	case kindAny:
		for _, w := range wildParents {
			names = append(names, fresh(w))
		}
		names = append(names, fresh(""))
	}
	slices.Sort(names)
	names = slices.Compact(names)
	var out []destination
	for _, n := range names {
		d, ok := normalizeHost(n)
		if !ok || !pattern.matches(d) {
			continue
		}
		if pattern.kind == kindAny && (!before.Install().anyMatches(d) || !after.Install().anyMatches(d)) {
			// "*" decides no name in the ingress domain.
			continue
		}
		out = append(out, d)
	}
	if pattern.kind == kindAny {
		d, _ := normalizeHost("192.0.2.1")
		out = append(out, d)
	}
	return out
}

func verdictRank(v Verdict) int {
	switch v {
	case Inspect:
		return 1
	case Passthrough:
		return 2
	}
	return 0
}

func compareSlots(b slot, bok bool, a slot, aok bool) Change {
	if !bok {
		b = slot{verdict: Deny, reason: ReasonNoMatchingRule}
	}
	if !aok {
		a = slot{verdict: Deny, reason: ReasonNoMatchingRule}
	}
	var c Change
	if rb, ra := verdictRank(b.verdict), verdictRank(a.verdict); rb != ra {
		c.Narrows, c.Widens = ra < rb, ra > rb
		if b.verdict == Inspect || a.verdict == Inspect {
			c.Credential = !sameCredential(slotCredential(b), slotCredential(a))
		}
		return c
	}
	if b.verdict != Inspect {
		// Both deny, or both pass through (no routes, no credential).
		return c
	}
	bAny, aAny := anyRequest(b), anyRequest(a)
	switch {
	case bAny && aAny:
	case bAny:
		c.Narrows = true
	case aAny:
		c.Widens = true
	default:
		// Narrows unless after's routes provably keep every route of
		// before's; widens unless before's provably cover after's.
		c.Narrows = !routesCover(a, b)
		c.Widens = !routesCover(b, a)
	}
	// Audit forwards what no route allows (a would-deny); Enforce denies
	// it. Only a slot with routes can produce one.
	if b.isAudit != a.isAudit && !(bAny && aAny) {
		if b.isAudit {
			c.Narrows = true
		} else {
			c.Widens = true
		}
	}
	c.Credential = !sameCredential(slotCredential(b), slotCredential(a))
	return c
}

func slotCredential(s slot) *Credential {
	if len(s.alts) == 0 {
		return nil
	}
	return s.alts[0].cred
}

func anyRequest(s slot) bool {
	return slices.ContainsFunc(s.alts, func(a alt) bool { return a.routes == nil })
}

// routesCover reports whether every route of y's rules is covered by some
// route of x's: proven, never assumed.
func routesCover(x, y slot) bool {
	for _, ya := range y.alts {
		for _, yr := range ya.routes.list {
			covered := false
			for _, xa := range x.alts {
				for _, xr := range xa.routes.list {
					if routeCovers(xr, yr) {
						covered = true
					}
				}
			}
			if !covered {
				return false
			}
		}
	}
	return true
}

func routeCovers(x, y route) bool {
	if y.methods&^x.methods != 0 {
		return false
	}
	if x.paths == nil {
		return true
	}
	if y.paths == nil {
		return false
	}
	for _, yp := range y.paths {
		if !slices.ContainsFunc(x.paths, func(xp *pathmatch.Template) bool { return xp.Covers(yp) }) {
			return false
		}
	}
	return true
}
