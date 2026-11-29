package egress

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/samueltorres/boxe/internal/policy"
)

// Chain names in mitm_listener (mitm_listener.yaml). boxe-extproc tells the
// legs apart by xds.filter_chain_name, which Envoy asserts.
const (
	ChainConnect       = "egress"
	ChainMITM          = "egress_tls_mitm"
	ChainCleartext     = "egress_cleartext"
	ChainPassthrough   = "egress_passthrough"
	ChainDenyTLS       = "deny_tls"
	ChainSNIMissing    = "deny_sni_missing"
	ChainProtocol      = "deny_protocol_unsupported"
	ChainPolicyUnknown = "deny_policy_unknown"
)

// Table is one effective policy's server-name table: what Envoy's
// filter_chain_matcher does with a TLS connection, per dialed port, for every
// Sandbox whose policy has this Key. Only the TLS leg is in it; cleartext
// requests are decided by the ext_proc.
type Table struct {
	// Key identifies the table's content (and so the deciding rules): equal
	// keys give equal answers. It is the policy key the CONNECT leg returns
	// and Envoy stores as dev.boxe.policy.
	Key   string
	Ports []PortTable
}

// PortTable is the table for one dialed port, looked up in this order:
// Exact by the whole server name, then Wildcards by regular expression, in
// order (at most one of the policy's own can match; the ingress-domain
// exclusion comes last), then Any. Nothing matched is deny_tls.
type PortTable struct {
	Port      uint16
	Exact     map[string]string
	Wildcards []RegexEntry
	// Any is the "*" slot's chain, with AnyRegex as its guard; "" if none.
	Any string
}

// RegexEntry is a wildcard pattern's expression (RE2, matched against the
// whole server name, as Envoy's safe_regex does) and its chain.
type RegexEntry struct {
	Pattern string
	Regex   string
	Chain   string
}

// The expressions mirror policy's name rules for lowercase names, so that
// Envoy never allows a server name Decide would deny:
//   - label: a DNS-1123 label (length is not checked; resolvers refuse
//     labels over 63 bytes);
//   - lastLabel: a label that is not all digits;
//   - ipv4: dotted decimal without leading zeros, as netip accepts it.
//
// Upper case and trailing dots match nothing (Decide would normalise them):
// Envoy denies them, which is the safe direction.
const (
	label     = `[a-z0-9](?:[a-z0-9-]*[a-z0-9])?`
	lastLabel = `(?:[a-z]|[a-z][a-z0-9-]*[a-z0-9]|[a-z0-9][a-z0-9-]*[a-z]|[a-z0-9][a-z0-9-]*[a-z-][a-z0-9-]*[a-z0-9])`
	octet     = `(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])`
	// AnyRegex guards the "*" slot: any valid name or IPv4 literal.
	AnyRegex = `(?:(?:` + label + `\.)*` + lastLabel + `|` + octet + `(?:\.` + octet + `){3})`
	// SNIPresent is the guard that separates TLS with a server name from TLS
	// without one (Envoy's ServerNameInput gives no value for the latter).
	SNIPresent = `.+`
)

// IngressDomainRegex matches the ingress domain and every name under it.
func IngressDomainRegex(domain string) string {
	return `(?:` + label + `\.)*` + regexp.QuoteMeta(domain)
}

// wildcardRegex is the expression of "*.<parent>".
func wildcardRegex(parent string) string {
	return label + `\.` + regexp.QuoteMeta(parent)
}

// chainFor is the chain a slot selects.
func chainFor(s policy.Slot) string {
	switch s.Verdict {
	case policy.Inspect:
		return ChainMITM
	case policy.Passthrough:
		return ChainPassthrough
	}
	return ChainDenyTLS
}

// NewTable builds the server-name table of an effective policy. Its key is
// a digest of every TLS slot, deciding rule included, so two policies with
// the same key produce the same decisions and the same decision events.
func NewTable(p *policy.Policy) Table {
	h := sha256.New()
	byPort := map[uint16]*PortTable{}
	for _, s := range p.Slots() {
		if s.Leg != policy.LegTLS {
			continue
		}
		fmt.Fprintf(h, "%d\x00%s\x00%s\x00%s\x00%s\x00%d\x00%s\x00%s\x00%t\n", s.Port, s.Pattern, s.Verdict, s.Reason,
			s.Rule.Policy, s.Rule.Index, s.Rule.Kind, s.Rule.Host, s.Audit)
		pt := byPort[s.Port]
		if pt == nil {
			pt = &PortTable{Port: s.Port, Exact: map[string]string{}}
			byPort[s.Port] = pt
		}
		chain := chainFor(s)
		if name, ok := s.Pattern.ExactName(); ok {
			pt.Exact[name] = chain
		} else if parent, ok := s.Pattern.WildcardParent(); ok {
			pt.Wildcards = append(pt.Wildcards, RegexEntry{Pattern: s.Pattern.String(), Regex: wildcardRegex(parent), Chain: chain})
		} else if s.Pattern.IsAny() {
			pt.Any = chain
		}
	}
	// "*" never matches a name in the ingress domain (policy.Install): on a
	// port with a "*" slot, such names that no exact or wildcard entry
	// claims are denied ahead of it. Envoy's matcher list takes the first
	// match, so the entry goes after the policy's own wildcards.
	domain := p.Install().IngressDomain
	fmt.Fprintf(h, "ingress\x00%s\n", domain)
	for _, pt := range byPort {
		if pt.Any != "" && domain != "" {
			pt.Wildcards = append(pt.Wildcards, RegexEntry{Pattern: "ingress domain " + domain, Regex: IngressDomainRegex(domain), Chain: ChainDenyTLS})
		}
	}
	t := Table{Key: "p-" + hex.EncodeToString(h.Sum(nil))[:32]}
	for _, pt := range byPort {
		t.Ports = append(t.Ports, *pt)
	}
	slices.SortFunc(t.Ports, func(a, b PortTable) int { return int(a.Port) - int(b.Port) })
	return t
}

var regexCache sync.Map // expression -> *regexp.Regexp

func fullMatch(expr, s string) bool {
	re, ok := regexCache.Load(expr)
	if !ok {
		re, _ = regexCache.LoadOrStore(expr, regexp.MustCompile(`^(?:`+expr+`)$`))
	}
	return re.(*regexp.Regexp).MatchString(s)
}

// Lookup evaluates the table the way the generated Envoy matcher does, for
// a TLS connection with server name sni (empty when there was none) on the
// dialed port. It exists so tests can hold the matcher and policy.Decide
// together; it is not on any request path.
func (t Table) Lookup(sni string, port uint16) string {
	if !fullMatch(SNIPresent, sni) {
		return ChainSNIMissing
	}
	for _, pt := range t.Ports {
		if pt.Port != port {
			continue
		}
		if c, ok := pt.Exact[sni]; ok {
			return c
		}
		for _, w := range pt.Wildcards {
			if fullMatch(w.Regex, sni) {
				return w.Chain
			}
		}
		if pt.Any != "" && fullMatch(AnyRegex, sni) {
			return pt.Any
		}
	}
	return ChainDenyTLS
}

// portString is how the dialed port appears in dev.boxe.connect.port.
func portString(p uint16) string { return strconv.Itoa(int(p)) }

// splitIdentityKey parses dev.boxe.identity: "<spiffeID> <sandboxUID> <podUID>".
func splitIdentityKey(s string) (spiffeID, sandboxUID, podUID string, ok bool) {
	parts := strings.Split(s, " ")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return "", "", "", false
	}
	return parts[0], parts[1], parts[2], true
}
