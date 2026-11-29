package policy

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"k8s.io/apimachinery/pkg/util/validation"

	"github.com/samueltorres/boxe/api/v1alpha1"
)

// CredentialType is the kind of a credential effect.
type CredentialType uint8

const (
	// CredentialHeader overwrites one header with prefix + a Secret key
	// (P2.4). It is the zero value.
	CredentialHeader CredentialType = iota
	// CredentialAWSSigV4 re-signs an AWS SigV4 request (P3.4).
	CredentialAWSSigV4
	// CredentialSandboxToken attaches a Sandbox Token naming the calling
	// Sandbox in SandboxTokenHeader (P4.6).
	CredentialSandboxToken
)

func (t CredentialType) String() string {
	switch t {
	case CredentialAWSSigV4:
		return "awsSigV4"
	case CredentialSandboxToken:
		return "sandboxToken"
	}
	return "header"
}

// Credential is a compiled credential effect (P2.4, P3.4). Two effects are
// the same exactly when their Credentials are equal (==), so a header
// credential never equals an awsSigV4 one.
type Credential struct {
	Type CredentialType
	// Header is the header to overwrite, lower-cased (HTTP field names are
	// case-insensitive and Envoy hands them over lower-cased). Header only.
	Header string
	// Prefix is written before the secret value. Header only.
	Prefix string
	// Secret is the Secret key, in the namespace of the policy that names
	// it (decision D15: secretRef has no namespace of its own). For an
	// awsSigV4 static-key reference Key is empty: the provider reads the
	// fixed keys AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY (D37).
	Secret SecretRef
	// RoleARN is the role of an awsSigV4 role reference; empty for static
	// keys.
	RoleARN string
	// Endpoint is an awsSigV4 rule's expected scope at a custom endpoint;
	// the zero value is none (the hostname is checked).
	Endpoint AWSEndpoint
	// Audience is a sandboxToken rule's token audience, which the
	// compiler holds to the install's ingress audience (D65).
	Audience string
}

// AWSEndpoint is a SigV4 credential scope (region and signing name).
type AWSEndpoint struct {
	Region, Service string
}

// IsZero reports whether no endpoint is set.
func (e AWSEndpoint) IsZero() bool { return e == AWSEndpoint{} }

// SecretRef names one key of a Secret.
type SecretRef struct {
	Namespace, Name, Key string
}

func (r SecretRef) String() string { return r.Namespace + "/" + r.Name + "[" + r.Key + "]" }

func (c *Credential) String() string {
	if c == nil {
		return "no credential"
	}
	if c.Type == CredentialSandboxToken {
		return "sandboxToken audience " + c.Audience
	}
	if c.Type == CredentialAWSSigV4 {
		var s string
		if c.RoleARN != "" {
			s = "awsSigV4 role " + c.RoleARN
		} else {
			s = "awsSigV4 static keys from " + c.Secret.Namespace + "/" + c.Secret.Name
		}
		if !c.Endpoint.IsZero() {
			s += fmt.Sprintf(" (endpoint %s/%s)", c.Endpoint.Region, c.Endpoint.Service)
		}
		return s
	}
	return fmt.Sprintf("header %s from %s", c.Header, c.Secret)
}

// sameCredential reports whether a and b are the same effect; nil is "no
// credential", which differs from every credential.
func sameCredential(a, b *Credential) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

// MaxPrefixBytes is the longest credential.header.prefix. With the longest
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

// compileCredential re-checks what the CRD schema checks. field is the
// rule's path, for messages.
func compileCredential(ns string, c *v1alpha1.Credential, kind RuleKind, cleartextOK bool) (*Credential, []string) {
	if c == nil {
		return nil, nil
	}
	if kind == KindHTTP && !cleartextOK {
		return nil, []string{"credential: a credential on an http rule crosses cleartext: set allowCleartextCredential: true to accept that"}
	}
	set := 0
	for _, k := range []bool{c.Header != nil, c.AWSSigV4 != nil, c.SandboxToken != nil} {
		if k {
			set++
		}
	}
	if set != 1 {
		return nil, []string{"credential: exactly one of header, awsSigV4, sandboxToken must be set"}
	}
	if c.SandboxToken != nil {
		if kind != KindHTTPS {
			return nil, []string{"credential.sandboxToken: is for https rules only"}
		}
		a := c.SandboxToken.Audience
		if err := CheckAudience(a); err != nil {
			return nil, []string{"credential.sandboxToken.audience: " + err.Error()}
		}
		// The install's audience and the hosts' domain are checked with
		// the rule's hosts (Install.checkIngressHosts).
		return &Credential{Type: CredentialSandboxToken, Audience: a}, nil
	}
	if c.AWSSigV4 != nil {
		if kind != KindHTTPS {
			return nil, []string{"credential.awsSigV4: is for https rules only"}
		}
		return compileAWSSigV4(ns, c.AWSSigV4)
	}
	h := c.Header
	var errs []string
	if err := CheckHeaderName(h.Name); err != nil {
		errs = append(errs, "credential.header.name: "+err.Error())
	}
	if err := CheckPrefix(h.Prefix); err != nil {
		errs = append(errs, "credential.header.prefix: "+err.Error())
	}
	if len(validation.IsDNS1123Subdomain(h.SecretRef.Name)) != 0 {
		errs = append(errs, "credential.header.secretRef.name: must be a DNS-1123 subdomain")
	}
	if len(validation.IsConfigMapKey(h.SecretRef.Key)) != 0 {
		errs = append(errs, "credential.header.secretRef.key: must be a valid Secret key")
	}
	if len(errs) > 0 {
		return nil, errs
	}
	return &Credential{
		Header: strings.ToLower(h.Name),
		Prefix: h.Prefix,
		Secret: SecretRef{Namespace: ns, Name: h.SecretRef.Name, Key: h.SecretRef.Key},
	}, nil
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

// roleARNRe is the shape of an IAM role ARN, as the aws provider checks it
// (internal/credprovider) and the CRD schema refuses others.
var roleARNRe = regexp.MustCompile(`^arn:aws(-[a-z]+)*:iam::[0-9]{12}:role(/[A-Za-z0-9+=,.@_-]+)+$`)

// CheckRoleARN reports why arn cannot name a role, or nil: at most 2048
// characters, the role name (after the last "/") at most 64.
func CheckRoleARN(arn string) error {
	if len(arn) > 2048 || !roleARNRe.MatchString(arn) {
		return errors.New("must be an IAM role ARN, arn:<partition>:iam::<12 digits>:role/<path/name>, at most 2048 characters")
	}
	if len(arn[strings.LastIndexByte(arn, '/')+1:]) > 64 {
		return errors.New("the role name must be at most 64 characters")
	}
	return nil
}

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

func compileAWSSigV4(ns string, a *v1alpha1.AWSSigV4Credential) (*Credential, []string) {
	var errs []string
	c := &Credential{Type: CredentialAWSSigV4}
	switch {
	case (a.RoleARN != "") == (a.SecretRef != nil):
		errs = append(errs, "credential.awsSigV4: exactly one of roleArn, secretRef must be set")
	case a.RoleARN != "":
		if err := CheckRoleARN(a.RoleARN); err != nil {
			errs = append(errs, "credential.awsSigV4.roleArn: "+err.Error())
		}
		c.RoleARN = a.RoleARN
	default:
		if len(validation.IsDNS1123Subdomain(a.SecretRef.Name)) != 0 {
			errs = append(errs, "credential.awsSigV4.secretRef.name: must be a DNS-1123 subdomain")
		}
		c.Secret = SecretRef{Namespace: ns, Name: a.SecretRef.Name}
	}
	if e := a.Endpoint; e != nil {
		if !isScopeName(e.Region) {
			errs = append(errs, "credential.awsSigV4.endpoint.region: must be 1 to 64 of [a-z0-9-]")
		}
		if !isScopeName(e.Service) {
			errs = append(errs, "credential.awsSigV4.endpoint.service: must be 1 to 64 of [a-z0-9-]")
		}
		c.Endpoint = AWSEndpoint{Region: e.Region, Service: e.Service}
	}
	if len(errs) > 0 {
		return nil, errs
	}
	return c, nil
}
