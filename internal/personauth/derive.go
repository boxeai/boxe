// Package personauth authenticates People at the Ingress Gateway (P4.5):
// OIDC login for browsers (authorization code flow with PKCE, a sealed
// session cookie per hostname) and bearer tokens for CLIs, against one
// configured issuer (docs/dev/contracts/ingress-gateway.md#people).
//
// It derives from a verified token the ingresspolicy.Person the engine
// decides on, including the Kubernetes username the API server would give
// the same token (D2), which is what creator: {} compares with the
// creator stamp.
package personauth

import (
	"errors"
	"strings"

	"github.com/samueltorres/boxe/internal/ingresspolicy"
)

// Mapping is how a verified token's claims become a Person. It mirrors the
// API server's claim mapping for the same issuer (D2): one username claim
// and an explicit prefix, never defaulted.
type Mapping struct {
	// UsernameClaim is the claim the API server's username comes from
	// (claimMappings.username.claim). Required.
	UsernameClaim string
	// UsernamePrefix is prepended to it (claimMappings.username.prefix).
	// Explicit: the empty string means no prefix, and the caller must have
	// been told it on purpose (no `<issuer>#` defaulting).
	UsernamePrefix string
	// GroupsClaim is the claim groups are read from; empty means none.
	//
	// DECISION(P4.5): groups are compared as the claim carries them, with
	// no prefix, as IngressPolicy authors write them (architecture section
	// 8: groups: [research-team]); the API server's groups prefix is for
	// RBAC and plays no part in ingress.
	GroupsClaim string
	// EmailsVerified is the install-level setting of D6 for an issuer that
	// never sends email_verified: its emails count as verified when the
	// claim is absent. A present email_verified that is not JSON true still
	// means unverified.
	EmailsVerified bool
}

// Validate checks the mapping is complete.
func (m Mapping) Validate() error {
	if m.UsernameClaim == "" {
		return errors.New("the username claim is required")
	}
	if strings.HasPrefix(m.UsernamePrefix, "system:") {
		return errors.New("a username prefix starting with system: maps every Person into the reserved namespace")
	}
	return nil
}

// emailVerified reports whether the claims say the email is verified:
// email_verified is JSON true, or it is absent and the install declares
// the issuer's emails verified (D6). A string "true" is not true.
func (m Mapping) emailVerified(claims map[string]any) bool {
	v, present := claims["email_verified"]
	if !present {
		return m.EmailsVerified
	}
	b, ok := v.(bool)
	return ok && b
}

// Derive maps verified claims to a Person. It never fails: anything that
// cannot be derived is left empty, so it matches nothing (D2):
//
//   - Issuer and Subject are iss and sub (strings, else empty; the engine
//     then refuses the Caller as InvalidInput).
//
//   - Username is UsernamePrefix + the username claim, when that claim is
//     a non-empty JSON string. With the claim email, the email must be
//     verified as for the emails kind (D6, emailVerified).
//
//     DECISION(P4.5): the API server accepts an email username when
//     email_verified is absent (k8s.io/apiserver oidc.go: "if the
//     email_verified claim is present ... it must be true"); the gateway
//     derives none then unless the install declares the issuer's emails
//     verified (--oidc-emails-verified). The mismatch can only refuse a
//     Person the API server would have named, never name one it would not.
//
//   - A username starting with system: is never derived: the API server's
//     reserved names (service accounts, nodes) must never match a stamp
//     through a Person's token.
//
//   - Email is the email claim unchanged; EmailVerified per emailVerified.
//
//   - Groups are the groups claim: an array of strings, or one string (the
//     API server accepts both). Any non-string element drops all of them.
func (m Mapping) Derive(claims map[string]any) ingresspolicy.Person {
	p := ingresspolicy.Person{Issuer: str(claims["iss"]), Subject: str(claims["sub"])}
	p.Email = str(claims["email"])
	p.EmailVerified = p.Email != "" && m.emailVerified(claims)
	if m.UsernameClaim != "" {
		if name := str(claims[m.UsernameClaim]); name != "" {
			if m.UsernameClaim != "email" || m.emailVerified(claims) {
				u := m.UsernamePrefix + name
				if !strings.HasPrefix(u, "system:") {
					p.Username = u
				}
			}
		}
	}
	if m.GroupsClaim != "" {
		p.Groups = groups(claims[m.GroupsClaim])
	}
	return p
}

func str(v any) string {
	s, _ := v.(string)
	return s
}

func groups(v any) []string {
	switch g := v.(type) {
	case string:
		if g == "" {
			return nil
		}
		return []string{g}
	case []any:
		out := make([]string, 0, len(g))
		for _, e := range g {
			s, ok := e.(string)
			if !ok {
				return nil
			}
			out = append(out, s)
		}
		return out
	case []string:
		return append([]string(nil), g...)
	}
	return nil
}
