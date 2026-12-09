package ingress

import (
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/boxeai/boxe/internal/ingresspolicy"
	"github.com/boxeai/boxe/internal/sandboxbinding"
	"github.com/boxeai/boxe/internal/sandboxtoken"
	"github.com/boxeai/boxe/internal/spiffeid"
	"github.com/boxeai/boxe/internal/tlsconfig"
)

// Headers the gateway owns (docs/dev/contracts/ingress-gateway.md).
const (
	// HeaderSandboxToken carries a Sandbox Caller's Sandbox Token, attached
	// by the Egress Gateway. Never forwarded to the Guest.
	HeaderSandboxToken = "boxe-sandbox-token"
	// HeaderCaller names the verified Caller to the Guest. Set by the
	// gateway on every forwarded request; any copy from the Caller is
	// removed first.
	HeaderCaller = "boxe-caller"
	// HeaderDenyReason carries the reason on every refusal.
	HeaderDenyReason = "boxe-deny-reason"
	// HeaderRequestID is the gateway's request ID, forwarded to the Guest
	// and named in the decision event (Envoy's own x-request-id; the
	// Caller's is dropped before anything reads it).
	HeaderRequestID = "x-request-id"
)

// DefaultAudience is the audience a Sandbox Token must carry to be accepted
// by the Ingress Gateway.
const DefaultAudience = "boxe-ingress"

// strippedPrefixes and strippedHeaders are the request headers removed from
// every forwarded request: anything in boxe's own namespace (so the Guest
// can trust every boxe- header it sees), and the identity headers common
// proxies and auth gateways set, which an application might otherwise
// believe. Matching is on lower-cased names.
var (
	strippedPrefixes = []string{"boxe-", "x-boxe-", "x-auth-request-", "x-remote-", "x-ssl-client-", "x-forwarded-client-"}
	strippedHeaders  = map[string]bool{
		"x-forwarded-client-cert": true, "x-forwarded-user": true, "x-forwarded-email": true,
		"x-forwarded-groups": true, "x-forwarded-preferred-username": true, "x-forwarded-access-token": true,
		"x-client-cert": true, "x-client-verify": true, "x-spiffe-id": true, "x-user": true, "x-email": true,
		"x-userinfo": true, "remote-user": true, "x-authenticated-user": true, "x-authenticated-userid": true,
		"x-jwt-payload": true, "x-jwt-claims": true, "x-amzn-oidc-identity": true, "x-amzn-oidc-data": true,
		"x-amzn-oidc-accesstoken": true, "x-goog-authenticated-user-email": true, "x-goog-authenticated-user-id": true,
		"x-ms-client-principal": true, "x-ms-client-principal-id": true, "x-ms-client-principal-name": true,
	}
)

// Stripped reports whether a request header is removed before forwarding.
func Stripped(name string) bool {
	n := strings.ToLower(name)
	if strippedHeaders[n] {
		return true
	}
	for _, p := range strippedPrefixes {
		if strings.HasPrefix(n, p) {
			return true
		}
	}
	return false
}

// Caller is a verified Caller: the engine's input, the event's record and
// the value of the boxe-caller header.
type Caller struct {
	Policy ingresspolicy.Caller
	Event  *EventCaller
	Header string
	// stripAuthorization: the Caller authenticated with its Authorization
	// header (a Person's bearer token), which is then not forwarded.
	stripAuthorization bool
}

// sfString is an RFC 8941 sf-string.
func sfString(s string) string {
	return strconv.Quote(s) // the values are SPIFFE IDs and UIDs: printable ASCII, no escapes needed beyond quotes
}

// ServiceCaller is a Service authenticated by its component certificate.
func ServiceCaller(id spiffeid.ID) *Caller {
	s := id.String()
	return &Caller{
		Policy: ingresspolicy.Caller{Service: &ingresspolicy.Service{SPIFFEID: s}},
		Event:  &EventCaller{Kind: "service", SPIFFEID: s},
		Header: "kind=service, spiffe-id=" + sfString(s),
	}
}

// SandboxCaller is a Sandbox authenticated by its token and resolved to b.
func SandboxCaller(b sandboxbinding.Binding) *Caller {
	return &Caller{
		Policy: ingresspolicy.Caller{Sandbox: &ingresspolicy.SandboxCaller{
			SPIFFEID: b.SPIFFEID, Namespace: b.Namespace, SandboxName: b.SandboxName,
			SandboxUID: string(b.SandboxUID), PodUID: string(b.PodUID), Labels: b.SelectionLabels,
		}},
		Event: &EventCaller{Kind: "sandbox", SPIFFEID: b.SPIFFEID, Namespace: b.Namespace,
			SandboxName: b.SandboxName, SandboxUID: string(b.SandboxUID), PodUID: string(b.PodUID)},
		Header: "kind=sandbox, spiffe-id=" + sfString(b.SPIFFEID) + ", sandbox-uid=" + sfString(string(b.SandboxUID)),
	}
}

const maxPeerChainLen = 8

// ParsePeerCert reads the peer chain Envoy's Lua filter copies from the TLS
// connection (urlEncodedPemEncodedPeerCertificateChain: URL-encoded PEM of
// the chain the Caller presented and Envoy verified in the handshake, leaf
// first: the leaf and its intermediate). It returns the chain and what an
// event may record of the leaf, or nil when there is none.
func ParsePeerCert(encoded string) ([]*x509.Certificate, *EventPeer, error) {
	if encoded == "" {
		return nil, nil, nil
	}
	text, err := url.PathUnescape(encoded)
	if err != nil {
		return nil, nil, errors.New("peer certificate is not URL-encoded")
	}
	var chain []*x509.Certificate
	var peer *EventPeer
	rest := []byte(text)
	for len(strings.TrimSpace(string(rest))) > 0 {
		if len(chain) >= maxPeerChainLen {
			return nil, peer, fmt.Errorf("peer certificate chain exceeds %d certificates", maxPeerChainLen)
		}
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" {
			return nil, peer, errors.New("peer certificate chain is not PEM certificates")
		}
		if peer == nil {
			sum := sha256.Sum256(block.Bytes)
			peer = &EventPeer{CertSHA256: hex.EncodeToString(sum[:])}
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, peer, err
		}
		if len(chain) == 0 && len(cert.URIs) > 0 {
			peer.URISAN = guestName(cert.URIs[0].String())
		}
		chain = append(chain, cert)
	}
	if len(chain) == 0 {
		return nil, nil, errors.New("peer certificate chain is empty")
	}
	return chain, peer, nil
}

// AuthenticateService verifies a client certificate chain (leaf first) as a
// Service Caller: the leaf chains, through the presented intermediates, to
// the component trust bundle (never the Sandbox identity CA:
// a Sandbox Certificate is not a Service), is valid now for clientAuth,
// and its single URI SAN is a component SPIFFE ID of this trust domain,
// spiffe://<td>/ns/<namespace>/sa/<service-account>, exactly.
func AuthenticateService(chain []*x509.Certificate, roots *x509.CertPool, trustDomain string, now time.Time) (spiffeid.ID, error) {
	if roots == nil {
		return spiffeid.ID{}, errors.New("component trust bundle not loaded")
	}
	id, err := tlsconfig.Verify(chain, roots, x509.ExtKeyUsageClientAuth, now)
	if err != nil {
		return spiffeid.ID{}, err
	}
	if id.TrustDomain != trustDomain {
		return spiffeid.ID{}, errors.New("certificate of another trust domain")
	}
	segs := strings.Split(strings.TrimPrefix(id.Path, "/"), "/")
	if len(segs) != 4 || segs[0] != "ns" || segs[2] != "sa" {
		return spiffeid.ID{}, errors.New("not a component SPIFFE ID")
	}
	want, err := spiffeid.Component(trustDomain, segs[1], segs[3])
	if err != nil || want.String() != id.String() {
		return spiffeid.ID{}, errors.New("not a component SPIFFE ID")
	}
	return id, nil
}

// TokenSubject is what a verified Sandbox Token names: the Sandbox's
// SPIFFE ID split into its parts, and the claim's Sandbox fields.
type TokenSubject struct {
	SPIFFEID  string
	Namespace string
	Name      string // identity name
	Claims    sandboxtoken.SandboxClaim
}

// VerifyToken checks a Sandbox Token for this gateway: signature against
// keys, issuer, audience, validity (sandboxtoken.Verify), then that sub is
// a Sandbox SPIFFE ID of this trust domain consistent with the Sandbox
// claim: the namespace, and the claim's name and UID.
func VerifyToken(token string, keys map[string]*rsa.PublicKey, issuer, audience, trustDomain string, now time.Time) (*TokenSubject, Reason, error) {
	c, err := sandboxtoken.Verify(token, keys, issuer, audience, now)
	switch {
	case errors.Is(err, sandboxtoken.ErrExpired):
		return nil, ReasonTokenExpired, err
	case errors.Is(err, sandboxtoken.ErrAudience):
		return nil, ReasonTokenWrongAudience, err
	case errors.Is(err, sandboxtoken.ErrUnknownKey):
		return nil, ReasonTokenInvalid, err
	case err != nil:
		return nil, ReasonTokenInvalid, err
	}
	id, err := spiffeid.Parse(c.Subject)
	if err != nil || id.TrustDomain != trustDomain {
		return nil, ReasonTokenInvalid, errors.New("sub is not a SPIFFE ID of this trust domain")
	}
	segs := strings.Split(strings.TrimPrefix(id.Path, "/"), "/")
	if len(segs) != 4 || segs[0] != "ns" || segs[2] != "sandbox" {
		return nil, ReasonTokenInvalid, errors.New("sub is not a Sandbox SPIFFE ID")
	}
	s := &TokenSubject{SPIFFEID: c.Subject, Namespace: segs[1], Name: segs[3], Claims: c.Sandbox}
	switch {
	case c.Sandbox.Namespace != s.Namespace:
		return nil, ReasonTokenInvalid, errors.New("sub and the Sandbox claim name different namespaces")
	case c.Sandbox.ClaimName != s.Name || c.Sandbox.ClaimUID == "":
		return nil, ReasonTokenInvalid, errors.New("a claimed sub must name the claim")
	}
	return s, "", nil
}

// ResolveSandboxCaller finds the live Sandbox a verified token names: the
// Sandbox object with the claim's name and UID, its pod, and a binding with
// an identity (Claimed, active) equal to the token's: the same SPIFFE ID
// and the same claim UID. A deleted Sandbox, a
// re-created one (new UID) and one without an identity are refused, so a
// token outliving its Sandbox (no revocation, sandbox-token.md) admits
// nobody.
func ResolveSandboxCaller(c Cluster, s *TokenSubject, trustDomain string) (sandboxbinding.Binding, Reason) {
	sbx := c.Sandbox(s.Namespace, s.Claims.SandboxName)
	if sbx == nil {
		return sandboxbinding.Binding{}, ReasonCallerSandboxNotFound
	}
	if string(sbx.UID) != s.Claims.SandboxUID {
		return sandboxbinding.Binding{}, ReasonCallerSandboxUIDMismatch
	}
	pod := c.Pod(s.Namespace, s.Claims.SandboxName)
	if pod == nil {
		return sandboxbinding.Binding{}, ReasonCallerSandboxNoIdentity
	}
	b := sandboxbinding.Compute(pod, sbx, trustDomain)
	if !b.State.HasIdentity() || !b.Active {
		return b, ReasonCallerSandboxNoIdentity
	}
	if b.SPIFFEID != s.SPIFFEID || string(b.ClaimUID) != s.Claims.ClaimUID {
		return b, ReasonCallerSandboxUIDMismatch
	}
	return b, ""
}

// sfStringStrict is an RFC 8941 sf-string of s, or false when s holds a
// byte an sf-string cannot carry (outside 0x20-0x7E).
func sfStringStrict(s string) (string, bool) {
	var b strings.Builder
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c > 0x7e {
			return "", false
		}
		if c == '"' || c == '\\' {
			b.WriteByte('\\')
		}
		b.WriteByte(c)
	}
	b.WriteByte('"')
	return b.String(), true
}

// PersonCaller is a Person authenticated by the gateway's session cookie
// or a bearer token. Its boxe-caller value names the issuer, subject and,
// when derived, username; the email with whether it is verified;
// and the groups. A member whose value an sf-string cannot carry is left
// out; issuer and subject are required, so a Person without them in
// printable ASCII is refused (false).
func PersonCaller(p *ingresspolicy.Person) (*Caller, bool) {
	iss, ok1 := sfStringStrict(p.Issuer)
	sub, ok2 := sfStringStrict(p.Subject)
	if !ok1 || !ok2 || p.Issuer == "" || p.Subject == "" {
		return nil, false
	}
	h := "kind=person, issuer=" + iss + ", subject=" + sub
	if v, ok := sfStringStrict(p.Username); ok && p.Username != "" {
		h += ", username=" + v
	}
	if v, ok := sfStringStrict(p.Email); ok && p.Email != "" {
		h += ", email=" + v
		if p.EmailVerified {
			h += ", email-verified=?1"
		} else {
			h += ", email-verified=?0"
		}
	}
	var gs []string
	for _, g := range p.Groups {
		if v, ok := sfStringStrict(g); ok {
			gs = append(gs, v)
		}
	}
	if len(gs) > 0 {
		h += ", groups=(" + strings.Join(gs, " ") + ")"
	}
	return &Caller{
		Policy: ingresspolicy.Caller{Person: p},
		Event:  &EventCaller{Kind: "person", Issuer: guestName(p.Issuer), Subject: guestName(p.Subject), Username: guestName(p.Username)},
		Header: h,
	}, true
}
