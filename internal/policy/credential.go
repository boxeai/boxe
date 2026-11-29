package policy

import (
	"errors"
	"fmt"
	"strings"

	"k8s.io/apimachinery/pkg/util/validation"

	"github.com/samueltorres/boxe/api/v1alpha1"
)

// Credential is a compiled credential effect (P2.4). Two effects are the
// same exactly when their Credentials are equal (==).
type Credential struct {
	// Header is the header to overwrite, lower-cased (HTTP field names are
	// case-insensitive and Envoy hands them over lower-cased).
	Header string
	// Prefix is written before the secret value.
	Prefix string
	// Secret is the Secret key, in the namespace of the policy that names
	// it (decision D15: secretRef has no namespace of its own).
	Secret SecretRef
}

// SecretRef names one key of a Secret.
type SecretRef struct {
	Namespace, Name, Key string
}

func (r SecretRef) String() string { return r.Namespace + "/" + r.Name + "[" + r.Key + "]" }

func (c *Credential) String() string {
	if c == nil {
		return "no credential"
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
	h := c.Header
	if h == nil {
		return nil, []string{"credential: exactly one of header must be set"}
	}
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
