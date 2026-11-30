package policy

import (
	"fmt"
	"strings"
)

// Install is what the compiler needs to know about the install it runs in
// (P4.6): the ingress domain whose hostnames reach other Sandboxes through
// the Ingress Gateway, and the audience of the Sandbox Tokens that gateway
// accepts (D65: one install setting, shared by both gateways).
//
// DECISION(P4.6): the ingress domain is reserved for the sandboxToken
// credential, beyond D65 (docs/reference/egresspolicy.md, "The ingress
// domain"):
//
//   - A sandboxToken rule is https, names the install's audience exactly,
//     and every one of its host patterns lies in the ingress domain: an
//     exact name at least two labels below it (the scheme's hostnames,
//     <port>-<claim>.<ns>.<domain> or <port>-<name>.direct.<ns>.<domain>),
//     or "*.<parent>" with parent at least one label below it.
//   - Any other rule naming a pattern in the ingress domain (an exact name
//     or a wildcard at or under it) is Invalid.
//   - "*" never matches a name in the ingress domain, on any leg.
//
// So every request to an ingress hostname is decided by a sandboxToken rule
// or denied, and the Egress Gateway never sends one to boxe-ingress without
// the token (nor lets a Guest reach boxe-ingress by passthrough).
type Install struct {
	// IngressDomain is the ingress domain, lower case, no trailing dot.
	// Empty means no ingress domain is known: every sandboxToken rule is
	// Invalid.
	IngressDomain string
	// IngressAudience is the only audience a sandboxToken rule may name.
	// Empty means none: every sandboxToken rule is Invalid.
	IngressAudience string
}

// Defaults of an install, as boxe-ingress's own (--ingress-domain,
// --token-audience) and architecture section 8.
const (
	DefaultIngressDomain   = "sandboxes.internal"
	DefaultIngressAudience = "boxe-ingress"
)

// DefaultInstall is the install Compile and CompileChecked assume.
func DefaultInstall() Install {
	return Install{IngressDomain: DefaultIngressDomain, IngressAudience: DefaultIngressAudience}
}

// OrDefault is in, or DefaultInstall when in is the zero value (a caller
// that sets no install).
func (in Install) OrDefault() Install {
	if in == (Install{}) {
		return DefaultInstall()
	}
	return in
}

// Validate checks an install's settings: a lower-case DNS name of at least
// two labels for the domain, an audience as CheckAudience.
func (in Install) Validate() error {
	if !isHostname(in.IngressDomain) || !strings.Contains(in.IngressDomain, ".") {
		return fmt.Errorf("ingress domain %q: want a lower-case DNS name with at least two labels", in.IngressDomain)
	}
	if err := CheckAudience(in.IngressAudience); err != nil {
		return fmt.Errorf("ingress audience %q: %w", in.IngressAudience, err)
	}
	return nil
}

// SandboxTokenHeader is the request header the sandboxToken effect owns
// (D52: reserved from header credentials, as every boxe- header is). The
// Egress Gateway removes it from every request the Guest sends, to every
// destination, and sets it exactly once on a request a sandboxToken rule
// allows.
const SandboxTokenHeader = "boxe-sandbox-token"

// InDomain reports whether name (normalized: lower case, no trailing dot)
// is the domain or a name under it.
func InDomain(name, domain string) bool {
	return domain != "" && (name == domain || strings.HasSuffix(name, "."+domain))
}

// labelsBelow is how many labels name has below domain (InDomain(name,
// domain) must hold): 0 for the domain itself.
func labelsBelow(name, domain string) int {
	if name == domain {
		return 0
	}
	return strings.Count(strings.TrimSuffix(name, "."+domain), ".") + 1
}

// inIngressDomain reports whether pattern names, or matches, a name in the
// ingress domain: an exact name in it, or a wildcard whose parent is in it.
// "*" is not: it never matches such a name (anyMatches).
func (in Install) inIngressDomain(p HostPattern) bool {
	return p.kind != kindAny && InDomain(p.name, in.IngressDomain)
}

// anyMatches reports whether "*" matches d under this install: every
// destination except a name in the ingress domain.
func (in Install) anyMatches(d destination) bool {
	return d.name == "" || !InDomain(d.name, in.IngressDomain)
}

// IsIngressName reports whether name (normalized) is in the policy's
// ingress domain.
func (p *Policy) IsIngressName(name string) bool {
	return p != nil && InDomain(name, p.install.IngressDomain)
}

// Install returns the install the policy was compiled for.
func (p *Policy) Install() Install {
	if p == nil {
		return Install{}
	}
	return p.install
}

// checkIngressHosts holds a rule's patterns to the ingress-domain
// reservation. cred is the rule's compiled credential (nil for none).
func (in Install) checkIngressHosts(field string, cred *Credential, patterns []HostPattern) []string {
	var errs []string
	if cred != nil && cred.Type == CredentialSandboxToken {
		if in.IngressDomain == "" {
			errs = append(errs, field+".effects.sandboxToken: this install has no ingress domain")
		}
		if in.IngressAudience == "" || cred.Audience != in.IngressAudience {
			errs = append(errs, fmt.Sprintf("%s.effects.sandboxToken.audience: %q is not this install's ingress audience %q", field, cred.Audience, in.IngressAudience))
		}
		for _, p := range patterns {
			switch {
			case in.IngressDomain == "":
			case !in.inIngressDomain(p):
				errs = append(errs, fmt.Sprintf("%s.hosts: %s is not in the ingress domain %s: a Sandbox Token is attached only for hostnames of the ingress domain", field, p, in.IngressDomain))
			case p.kind == kindExact && labelsBelow(p.name, in.IngressDomain) < 2,
				p.kind == kindWildcard && labelsBelow(p.name, in.IngressDomain) < 1:
				errs = append(errs, fmt.Sprintf("%s.hosts: %s matches no hostname of the ingress scheme (<port>-<sandbox>.<namespace>.%s, or <port>-<sandbox>.direct.<namespace>.%s)", field, p, in.IngressDomain, in.IngressDomain))
			}
		}
		return errs
	}
	for _, p := range patterns {
		if in.inIngressDomain(p) {
			errs = append(errs, fmt.Sprintf("%s.hosts: %s is in the ingress domain %s, which is reached only through an https rule with effects.sandboxToken", field, p, in.IngressDomain))
		}
	}
	return errs
}
