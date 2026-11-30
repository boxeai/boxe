// Package credentialuri is the credential URI of D90:
// boxe-secret://<provider>/<path>, the way an Egress Policy names a
// credential. The host names the Credential Provider registered under that
// name (internal/installsettings), which alone interprets the path.
//
// The syntax follows Agent Substrate's ate-secret:// URIs
// (docs/guides/egress-credential-injection.md there): the host is a
// lower-case DNS-1123 subdomain; the path has at least two non-empty
// segments; there is no port, userinfo, query, fragment, percent-encoding or
// trailing slash. boxe is stricter in two ways, so that no provider has to
// decide what an unusual URI means: a segment holds only RFC 3986 pchar
// characters without "%" (letters, digits and -._~!$&'()*+,;=:@), and is
// never "." or "..". The CRD schema checks the same grammar (Pattern), and
// TestPatternMatchesParse holds the two together. DECISION(P5.9): the
// stricter segment rules (docs/dev/contracts/credential-provider.md).
package credentialuri

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"k8s.io/apimachinery/pkg/util/validation"
)

// Scheme is the only scheme a credential URI has.
const Scheme = "boxe-secret"

// MaxLength is the longest credential URI: room for a role ARN (2048
// characters) under the aws provider's prefix.
const MaxLength = 4096

// The bundled providers' names (D90, D93).
const (
	ProviderK8s = "k8s.boxe.dev"
	ProviderAWS = "aws.boxe.dev"
)

// segment is one path segment: pchar without "%", not "." or "..".
const segment = `([.]*[A-Za-z0-9_~!$&'()*+,;=:@-][A-Za-z0-9._~!$&'()*+,;=:@-]*|[.][.][.]+)`

// Pattern is the whole grammar as one regular expression, for the CRD
// schema (an OpenAPI pattern costs nothing against the CEL budget). Parse
// also checks the host's length, which a pattern cannot.
const Pattern = `^boxe-secret://[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*(/` + segment + `){2,}$`

var patternRE = regexp.MustCompile(Pattern)

// URI is a parsed credential URI.
type URI struct {
	// Provider is the host: the registered provider's name.
	Provider string
	// Segments are the path's segments, at least two, none empty.
	Segments []string
	raw      string
}

// String is the URI as written.
func (u URI) String() string { return u.raw }

// Path is the path without its leading slash.
func (u URI) Path() string { return strings.Join(u.Segments, "/") }

// Parse checks raw against the grammar and splits it. The error says what
// is wrong; it quotes nothing from raw but the scheme and host, so it is
// safe in a status message.
func Parse(raw string) (URI, error) {
	if raw == "" {
		return URI{}, errors.New("is empty")
	}
	if len(raw) > MaxLength {
		return URI{}, fmt.Errorf("is longer than %d characters", MaxLength)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return URI{}, errors.New("is not a URI")
	}
	switch {
	case u.Scheme != Scheme:
		return URI{}, fmt.Errorf("must have scheme %s://", Scheme)
	case u.Opaque != "":
		return URI{}, fmt.Errorf("must be %s://<provider>/<path>", Scheme)
	case u.User != nil:
		return URI{}, errors.New("must not have userinfo")
	case u.Port() != "" || strings.Contains(u.Host, ":"):
		return URI{}, errors.New("must not have a port")
	case u.RawQuery != "" || u.ForceQuery || strings.Contains(raw, "?"):
		return URI{}, errors.New("must not have a query")
	case u.Fragment != "" || strings.Contains(raw, "#"):
		return URI{}, errors.New("must not have a fragment")
	case strings.Contains(raw, "%"):
		return URI{}, errors.New("must not contain percent-encoding")
	case len(validation.IsDNS1123Subdomain(u.Host)) != 0:
		return URI{}, errors.New("provider (the host) must be a lower-case DNS-1123 subdomain")
	case strings.HasSuffix(raw, "/"):
		return URI{}, errors.New("must not end in a slash")
	}
	segs := strings.Split(strings.TrimPrefix(u.Path, "/"), "/")
	if !strings.HasPrefix(u.Path, "/") || len(segs) < 2 {
		return URI{}, errors.New("must have a path of at least two segments: <provider>/<a>/<b>")
	}
	for _, s := range segs {
		if s == "" {
			return URI{}, errors.New("must not have an empty path segment")
		}
		if s == "." || s == ".." {
			return URI{}, errors.New("must not have a dot segment")
		}
	}
	// The character set, and anything url.Parse let through that the
	// grammar does not have (for example "[" in the path).
	if !patternRE.MatchString(raw) {
		return URI{}, errors.New("path segments may hold only letters, digits and -._~!$&'()*+,;=:@")
	}
	return URI{Provider: u.Host, Segments: segs, raw: raw}, nil
}

// K8sSecretKey is the path of a k8s.boxe.dev URI for FetchSecret:
// <namespace>/<secret>/<key>.
type K8sSecretKey struct {
	Namespace, Name, Key string
}

// ParseK8sSecretKey parses a k8s.boxe.dev URI naming one key of a Secret.
func ParseK8sSecretKey(u URI) (K8sSecretKey, error) {
	if u.Provider != ProviderK8s {
		return K8sSecretKey{}, fmt.Errorf("names provider %s, not %s", u.Provider, ProviderK8s)
	}
	if len(u.Segments) != 3 {
		return K8sSecretKey{}, fmt.Errorf("must be %s://%s/<namespace>/<secret>/<key>", Scheme, ProviderK8s)
	}
	r := K8sSecretKey{Namespace: u.Segments[0], Name: u.Segments[1], Key: u.Segments[2]}
	return r, checkK8s(r.Namespace, r.Name, &r.Key)
}

// K8sSecret is the path of a k8s.boxe.dev URI for FetchAWSCredentials
// (static keys, D93): <namespace>/<secret>. The Secret holds the fixed keys
// AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY.
type K8sSecret struct {
	Namespace, Name string
}

// ParseK8sSecret parses a k8s.boxe.dev URI naming a whole Secret.
func ParseK8sSecret(u URI) (K8sSecret, error) {
	if u.Provider != ProviderK8s {
		return K8sSecret{}, fmt.Errorf("names provider %s, not %s", u.Provider, ProviderK8s)
	}
	if len(u.Segments) != 2 {
		return K8sSecret{}, fmt.Errorf("static AWS keys must be %s://%s/<namespace>/<secret>", Scheme, ProviderK8s)
	}
	r := K8sSecret{Namespace: u.Segments[0], Name: u.Segments[1]}
	return r, checkK8s(r.Namespace, r.Name, nil)
}

func checkK8s(ns, name string, key *string) error {
	if len(validation.IsDNS1123Label(ns)) != 0 {
		return errors.New("the namespace segment is not a DNS-1123 label")
	}
	if len(validation.IsDNS1123Subdomain(name)) != 0 {
		return errors.New("the Secret segment is not a DNS-1123 subdomain")
	}
	if key != nil && len(validation.IsConfigMapKey(*key)) != 0 {
		return errors.New("the key segment is not a valid Secret key")
	}
	return nil
}

// roleARNRe is an IAM role ARN, as the aws provider and the compiler check
// it.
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

// AWSRolePrefix is the path prefix of an aws.boxe.dev URI.
const AWSRolePrefix = "role/"

// ParseAWSRole parses an aws.boxe.dev URI, role/<role ARN>, and returns the
// ARN.
func ParseAWSRole(u URI) (string, error) {
	if u.Provider != ProviderAWS {
		return "", fmt.Errorf("names provider %s, not %s", u.Provider, ProviderAWS)
	}
	p := u.Path()
	if !strings.HasPrefix(p, AWSRolePrefix) {
		return "", fmt.Errorf("must be %s://%s/%s<role ARN>", Scheme, ProviderAWS, AWSRolePrefix)
	}
	arn := strings.TrimPrefix(p, AWSRolePrefix)
	if err := CheckRoleARN(arn); err != nil {
		return "", err
	}
	return arn, nil
}

// AWSRole is the aws.boxe.dev URI of a role ARN.
func AWSRole(arn string) string { return Scheme + "://" + ProviderAWS + "/" + AWSRolePrefix + arn }

// K8s is the k8s.boxe.dev URI of the path segments given.
func K8s(segments ...string) string {
	return Scheme + "://" + ProviderK8s + "/" + strings.Join(segments, "/")
}
