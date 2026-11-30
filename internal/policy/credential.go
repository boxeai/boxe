package policy

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/samueltorres/boxe/api/v1alpha1"
	"github.com/samueltorres/boxe/internal/credentialuri"
)

// CredentialType is the kind of a rule's effects (D92): one kind per rule.
//
// DECISION(P5.9): never two kinds on one rule
// (docs/reference/egresspolicy.md, "Effect fields"):
// re-signing covers what a header replacement writes, and a sandboxToken
// request reaches another Sandbox, which must never receive a secret.
type CredentialType uint8

const (
	// CredentialReplaceHeaders replaces one or more headers, each with a
	// prefix and a credential: a provider's secret (credentialUri) or a
	// Sandbox Token for an upstream (sandboxJwt). It is the zero value.
	CredentialReplaceHeaders CredentialType = iota
	// CredentialAWSSigV4 re-signs an AWS SigV4 request (P3.4, D93).
	CredentialAWSSigV4
	// CredentialSandboxToken attaches a Sandbox Token naming the calling
	// Sandbox in SandboxTokenHeader, for another Sandbox (P4.6).
	CredentialSandboxToken
)

func (t CredentialType) String() string {
	switch t {
	case CredentialAWSSigV4:
		return "resignAwsSigV4"
	case CredentialSandboxToken:
		return "sandboxToken"
	}
	return "replaceHeaders"
}

// Credential is a rule's compiled effects. Two rules' effects are the same
// exactly when Same says so; the order of replaceHeaders entries is not
// significant (Headers is sorted).
type Credential struct {
	Type CredentialType
	// Headers are the replaceHeaders entries, sorted by header.
	// replaceHeaders only.
	Headers []HeaderEffect
	// URI is a resignAwsSigV4 effect's credentialUri.
	URI string
	// Endpoint is a resignAwsSigV4 rule's expected scope at a custom
	// endpoint; the zero value is none (the hostname is checked).
	Endpoint AWSEndpoint
	// Audience is a sandboxToken rule's token audience, which the
	// compiler holds to the install's ingress audience (D65).
	Audience string
}

// HeaderEffect is one replaceHeaders entry. Exactly one of URI and the JWT
// fields is set.
type HeaderEffect struct {
	// Header is the header to replace, lower-cased (HTTP field names are
	// case-insensitive and Envoy hands them over lower-cased).
	Header string
	// Prefix is written before the credential.
	Prefix string
	// URI is the credentialUri, or "" for a sandboxJwt entry.
	URI string
	// JWTAudience and JWTExpirationSeconds are a sandboxJwt entry's token
	// audience and lifetime (D94).
	JWTAudience          string
	JWTExpirationSeconds int64
}

// IsJWT reports whether the entry puts a Sandbox Token in the header.
func (h HeaderEffect) IsJWT() bool { return h.URI == "" }

func (h HeaderEffect) String() string {
	if h.IsJWT() {
		return fmt.Sprintf("%s from a Sandbox Token (audience %s, %ds)", h.Header, h.JWTAudience, h.JWTExpirationSeconds)
	}
	return fmt.Sprintf("%s from %s", h.Header, h.URI)
}

// AWSEndpoint is a SigV4 credential scope (region and signing name).
type AWSEndpoint struct {
	Region, Service string
}

// IsZero reports whether no endpoint is set.
func (e AWSEndpoint) IsZero() bool { return e == AWSEndpoint{} }

func (c *Credential) String() string {
	if c == nil {
		return "no credential"
	}
	switch c.Type {
	case CredentialSandboxToken:
		return "sandboxToken audience " + c.Audience
	case CredentialAWSSigV4:
		s := "resignAwsSigV4 from " + c.URI
		if !c.Endpoint.IsZero() {
			s += fmt.Sprintf(" (endpoint %s/%s)", c.Endpoint.Region, c.Endpoint.Service)
		}
		return s
	}
	parts := make([]string, len(c.Headers))
	for i, h := range c.Headers {
		parts[i] = h.String()
	}
	return "replaceHeaders " + strings.Join(parts, ", ")
}

// Same reports whether a and b are the same effects; nil is "no
// credential", which differs from every effect.
func Same(a, b *Credential) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Type == b.Type && a.URI == b.URI && a.Endpoint == b.Endpoint && a.Audience == b.Audience &&
		slices.Equal(a.Headers, b.Headers)
}

// sameCredential is Same.
func sameCredential(a, b *Credential) bool { return Same(a, b) }

// MaxPrefixBytes is the longest replaceHeaders prefix. With the longest
// value a provider serves (16384 bytes) the header stays far below Envoy's
// 60 KiB request header limit; the gateway still checks the whole request.
const MaxPrefixBytes = 1024

// reservedHeaders frame, route or identify the request, or belong to the
// gateway: a credential may not be written into them.
var reservedHeaders = map[string]bool{
	"host": true, "content-length": true, "transfer-encoding": true, "connection": true,
	"keep-alive": true, "proxy-connection": true, "proxy-authorization": true, "te": true,
	"trailer": true, "upgrade": true, "expect": true, "http2-settings": true, "x-request-id": true,
	// The SigV4 headers the gateway writes when it re-signs (P3.4).
	// Authorization is not reserved: most header credentials go there.
	"x-amz-date": true, "x-amz-security-token": true, "x-amz-content-sha256": true,
	// SandboxTokenHeader (P4.6, D52) is reserved by the boxe- prefix.
}

// MaxReplaceHeaders is the most headers one rule replaces.
const MaxReplaceHeaders = 8

// MinJWTSeconds and MaxJWTSeconds bound a sandboxJwt lifetime (D94), as
// MintSandboxToken does.
const (
	MinJWTSeconds = 300
	MaxJWTSeconds = 3600
)

// STSAudience is the aws provider's token audience (D29). A sandboxJwt may
// not name it: an upstream given such a token could assume, at AWS STS,
// every role whose trust policy admits the Sandbox.
const STSAudience = "sts.amazonaws.com"

// CheckHeaderName reports why name cannot carry a credential, or nil.
func CheckHeaderName(name string) error {
	if name == "" || len(name) > 256 {
		return errors.New("must be 1 to 256 characters")
	}
	for i := 0; i < len(name); i++ {
		if !isTokenChar(name[i]) {
			return errors.New("must be an HTTP field name (token characters only)")
		}
	}
	l := strings.ToLower(name)
	if reservedHeaders[l] || strings.HasPrefix(l, "boxe-") || strings.HasPrefix(l, "x-envoy-") {
		return fmt.Errorf("%q is reserved: it frames or routes the request, or belongs to the gateway", name)
	}
	return nil
}

func isTokenChar(b byte) bool {
	switch {
	case b >= '0' && b <= '9', b >= 'a' && b <= 'z', b >= 'A' && b <= 'Z':
		return true
	}
	return strings.IndexByte("!#$%&'*+-.^_|~", b) >= 0
}

// CheckPrefix reports why p cannot prefix a credential, or nil: at most
// MaxPrefixBytes of printable ASCII (0x20 to 0x7E), no leading space (a
// parser would trim it), so never CR, LF, tab or a non-ASCII byte (D13).
func CheckPrefix(p string) error {
	if len(p) > MaxPrefixBytes {
		return fmt.Errorf("must be at most %d bytes", MaxPrefixBytes)
	}
	for i := 0; i < len(p); i++ {
		if p[i] < 0x20 || p[i] > 0x7e {
			return errors.New("must be printable ASCII: no control character (CR, LF, tab) and no non-ASCII byte")
		}
	}
	if strings.HasPrefix(p, " ") {
		return errors.New("must not start with a space")
	}
	return nil
}

// compileCredential re-checks what the CRD schema checks, and holds a
// sandboxJwt's audience to the install's reservations. Messages are
// relative to the rule.
func compileCredential(install Install, e *v1alpha1.Effects, kind RuleKind, cleartextOK bool) (*Credential, []string) {
	if e == nil {
		return nil, nil
	}
	if kind == KindHTTP && !cleartextOK {
		return nil, []string{"effects: a credential on an http rule crosses cleartext: set allowCleartextCredential: true to accept that"}
	}
	set := 0
	for _, k := range []bool{e.ReplaceHeaders != nil, e.ResignAWSSigV4 != nil, e.SandboxToken != nil} {
		if k {
			set++
		}
	}
	if set != 1 {
		return nil, []string{"effects: exactly one of replaceHeaders, resignAwsSigV4, sandboxToken must be set"}
	}
	switch {
	case e.SandboxToken != nil:
		if kind != KindHTTPS {
			return nil, []string{"effects.sandboxToken: is for https rules only"}
		}
		a := e.SandboxToken.Audience
		if err := CheckAudience(a); err != nil {
			return nil, []string{"effects.sandboxToken.audience: " + err.Error()}
		}
		// The install's audience and the hosts' domain are checked with
		// the rule's hosts (Install.checkIngressHosts).
		return &Credential{Type: CredentialSandboxToken, Audience: a}, nil
	case e.ResignAWSSigV4 != nil:
		if kind != KindHTTPS {
			return nil, []string{"effects.resignAwsSigV4: is for https rules only"}
		}
		return compileAWSSigV4(e.ResignAWSSigV4)
	}
	return compileReplaceHeaders(install, e.ReplaceHeaders)
}

func compileReplaceHeaders(install Install, rs []v1alpha1.ReplaceHeader) (*Credential, []string) {
	var errs []string
	if len(rs) == 0 || len(rs) > MaxReplaceHeaders {
		errs = append(errs, fmt.Sprintf("effects.replaceHeaders: must have 1 to %d entries", MaxReplaceHeaders))
	}
	c := &Credential{Type: CredentialReplaceHeaders}
	seen := map[string]bool{}
	for i, r := range rs {
		field := fmt.Sprintf("effects.replaceHeaders[%d]", i)
		h := HeaderEffect{Header: strings.ToLower(r.Header), Prefix: r.Prefix}
		if err := CheckHeaderName(r.Header); err != nil {
			errs = append(errs, field+".header: "+err.Error())
		} else if seen[h.Header] {
			errs = append(errs, fmt.Sprintf("%s.header: %s is replaced by another entry too", field, h.Header))
		}
		seen[h.Header] = true
		if err := CheckPrefix(r.Prefix); err != nil {
			errs = append(errs, field+".prefix: "+err.Error())
		}
		switch {
		case (r.CredentialURI != "") == (r.SandboxJWT != nil):
			errs = append(errs, field+": exactly one of credentialUri, sandboxJwt must be set")
		case r.CredentialURI != "":
			if _, err := credentialuri.Parse(r.CredentialURI); err != nil {
				errs = append(errs, field+".credentialUri: "+err.Error())
			}
			h.URI = r.CredentialURI
		default:
			j := r.SandboxJWT
			if len(j.Audiences) != 1 {
				errs = append(errs, field+".sandboxJwt.audiences: must have exactly one audience (a Sandbox Token has one aud)")
			} else {
				h.JWTAudience = j.Audiences[0]
				if err := install.CheckJWTAudience(h.JWTAudience); err != nil {
					errs = append(errs, field+".sandboxJwt.audiences: "+err.Error())
				}
			}
			if j.ExpirationSeconds < MinJWTSeconds || j.ExpirationSeconds > MaxJWTSeconds {
				errs = append(errs, fmt.Sprintf("%s.sandboxJwt.expirationSeconds: must be %d to %d", field, MinJWTSeconds, MaxJWTSeconds))
			}
			h.JWTExpirationSeconds = j.ExpirationSeconds
		}
		c.Headers = append(c.Headers, h)
	}
	if len(errs) > 0 {
		return nil, errs
	}
	slices.SortFunc(c.Headers, func(a, b HeaderEffect) int { return strings.Compare(a.Header, b.Header) })
	return c, nil
}

// DECISION(P5.9): exactly one audience (MintSandboxToken mints one, D29),
// and sts.amazonaws.com reserved (docs/reference/egresspolicy.md, "Effect
// fields").
//
// CheckJWTAudience reports why a sandboxJwt may not name audience a under
// this install, or nil (D94). Beyond CheckAudience, two audiences are
// reserved, compared without regard to case: the install's ingress
// audience, which boxe-ingress accepts from the sandboxToken effect only
// (D65), so that no upstream receives a token it could present to another
// Sandbox; and sts.amazonaws.com, the aws provider's (D29), so that no
// upstream receives a token it could exchange for the Sandbox's roles.
func (in Install) CheckJWTAudience(a string) error {
	if err := CheckAudience(a); err != nil {
		return err
	}
	if in.IngressAudience != "" && strings.EqualFold(a, in.IngressAudience) {
		return fmt.Errorf("%q is the install's ingress audience, reserved for the sandboxToken effect", a)
	}
	if strings.EqualFold(a, STSAudience) {
		return fmt.Errorf("%q is reserved for the aws provider's role exchange", a)
	}
	return nil
}

// CheckAudience reports why a is not a token audience the schema allows, or
// nil: 1 to 256 bytes of printable ASCII without spaces (0x21-0x7E), as
// MintSandboxToken requires.
func CheckAudience(a string) error {
	if a == "" || len(a) > 256 {
		return errors.New("must be 1 to 256 characters")
	}
	for i := 0; i < len(a); i++ {
		if a[i] < 0x21 || a[i] > 0x7e {
			return errors.New("must be printable ASCII without spaces")
		}
	}
	return nil
}

// CheckRoleARN reports why arn cannot name a role, or nil: at most 2048
// characters, the role name (after the last "/") at most 64.
func CheckRoleARN(arn string) error { return credentialuri.CheckRoleARN(arn) }

// isScopeName is a SigV4 scope region or service: 1 to 64 of [a-z0-9-], as
// internal/sigv4 parses them.
func isScopeName(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

func compileAWSSigV4(a *v1alpha1.ResignAWSSigV4) (*Credential, []string) {
	var errs []string
	c := &Credential{Type: CredentialAWSSigV4, URI: a.CredentialURI}
	if _, err := credentialuri.Parse(a.CredentialURI); err != nil {
		errs = append(errs, "effects.resignAwsSigV4.credentialUri: "+err.Error())
	}
	if e := a.Endpoint; e != nil {
		if !isScopeName(e.Region) {
			errs = append(errs, "effects.resignAwsSigV4.endpoint.region: must be 1 to 64 of [a-z0-9-]")
		}
		if !isScopeName(e.Service) {
			errs = append(errs, "effects.resignAwsSigV4.endpoint.service: must be 1 to 64 of [a-z0-9-]")
		}
		c.Endpoint = AWSEndpoint{Region: e.Region, Service: e.Service}
	}
	if len(errs) > 0 {
		return nil, errs
	}
	return c, nil
}
