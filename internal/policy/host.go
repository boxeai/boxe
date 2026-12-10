package policy

import (
	"fmt"
	"net/netip"
	"strings"
)

// patternKind ranks host patterns, most specific first.
type patternKind uint8

const (
	kindExact patternKind = iota
	kindWildcard
	kindAny
)

// HostPattern is one parsed entry of a rule's hosts.
type HostPattern struct {
	kind patternKind
	// name is the exact name, or the suffix after "*." for a wildcard.
	name string
}

// ParseHostPattern parses a hosts entry exactly as the CRD schema validates
// it: "*", or a lowercase DNS-1123 subdomain of at most 253 characters,
// optionally prefixed by "*.", whose last label is not all digits. Anything
// else is an error: IP literals, ports, URLs, uppercase, trailing dots, and
// "*" anywhere but alone or as the whole leftmost label.
func ParseHostPattern(raw string) (HostPattern, error) {
	if raw == "*" {
		return HostPattern{kind: kindAny}, nil
	}
	if len(raw) > maxHostLen {
		return HostPattern{}, fmt.Errorf("host %q is longer than %d characters", raw, maxHostLen)
	}
	name, wildcard := strings.CutPrefix(raw, "*.")
	if !isHostname(name) {
		return HostPattern{}, fmt.Errorf("host %q is not an exact name, *.name or *", raw)
	}
	if wildcard {
		return HostPattern{kind: kindWildcard, name: name}, nil
	}
	return HostPattern{kind: kindExact, name: name}, nil
}

// String returns the pattern as written.
func (p HostPattern) String() string {
	switch p.kind {
	case kindAny:
		return "*"
	case kindWildcard:
		return "*." + p.name
	case kindExact:
		return p.name
	}
	return p.name
}

// matches reports whether a destination matches the pattern. d must be
// normalized (see normalizeHost); an IP literal destination has an empty
// name and is matched by "*" alone.
func (p HostPattern) matches(d destination) bool {
	switch p.kind {
	case kindAny:
		return true
	case kindExact:
		return d.name != "" && d.name == p.name
	case kindWildcard:
		return d.name != "" && parentOf(d.name) == p.name
	}
	return false
}

// MoreSpecificThan reports whether p is a different pattern from q that q
// matches every name of, so that p, where both apply, takes those names from
// q: an exact name one label below a wildcard, or any pattern but "*" under
// "*".
func (p HostPattern) MoreSpecificThan(q HostPattern) bool {
	switch q.kind {
	case kindAny:
		return p.kind != kindAny
	case kindWildcard:
		return p.kind == kindExact && parentOf(p.name) == q.name
	case kindExact:
		return false
	}
	return false
}

// Matches reports whether host, a DNS name or IP literal as a client would
// send it, matches the pattern. "*.example.com" matches "api.example.com"
// but neither "example.com" nor "a.b.example.com"; an IP literal matches only
// "*". A host that is neither a valid name nor an IP literal matches nothing.
func (p HostPattern) Matches(host string) bool {
	d, ok := normalizeHost(host)
	return ok && p.matches(d)
}

// parentOf strips the leftmost label: the name a "*.name" pattern would need
// to match host. Empty for a single-label name.
func parentOf(name string) string {
	_, parent, found := strings.Cut(name, ".")
	if !found {
		return ""
	}
	return parent
}

// destination is a normalized host: a DNS name, or an IP literal (ip set and
// name empty).
type destination struct {
	name string
	ip   netip.Addr
}

// normalizeHost turns a server name or the host part of a Host/:authority
// (no port) into a destination: IP literals (IPv6 optionally bracketed, no
// zone) become addresses; names are lowercased in ASCII only, lose one
// trailing dot and must pass isHostname. Anything else fails, and the caller
// denies.
func normalizeHost(raw string) (destination, bool) {
	host := raw
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if addr.Zone() != "" {
			return destination{}, false
		}
		return destination{ip: addr.Unmap()}, true
	}
	if host != raw {
		return destination{}, false // brackets around something not an IPv6 address
	}
	name := lowerASCII(strings.TrimSuffix(raw, "."))
	if len(name) > maxHostLen || !isHostname(name) {
		return destination{}, false
	}
	return destination{name: name}, true
}

const (
	maxHostLen  = 253
	maxLabelLen = 63
)

// isHostname reports whether name is a lowercase DNS-1123 subdomain whose
// last label is not all digits. The last-label rule keeps dotted-decimal
// spellings that netip refuses but resolvers accept ("01.2.3.4", "1.2.3")
// from passing as names. It is the CRD's pattern plus its CEL rule; the
// fuzz test holds the two together.
func isHostname(name string) bool {
	if name == "" || len(name) > maxHostLen {
		return false
	}
	var last string
	for label := range strings.SplitSeq(name, ".") {
		if !isLabel(label) {
			return false
		}
		last = label
	}
	return !allDigits(last)
}

func isLabel(l string) bool {
	if l == "" || len(l) > maxLabelLen || l[0] == '-' || l[len(l)-1] == '-' {
		return false
	}
	for i := 0; i < len(l); i++ {
		c := l[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}

func allDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// lowerASCII folds A-Z and nothing else. Unicode case folding could map a
// non-ASCII letter onto an ASCII one (KELVIN SIGN U+212A to "k"), letting a
// different spelling match a pattern; such names stay invalid instead.
func lowerASCII(s string) string {
	return strings.Map(func(r rune) rune {
		if 'A' <= r && r <= 'Z' {
			return r + ('a' - 'A')
		}
		return r
	}, s)
}
