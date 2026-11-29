package sigv4

import (
	"strings"
	"time"
)

// Algorithm names as they appear at the start of an Authorization header.
const (
	AlgorithmHMAC  = "AWS4-HMAC-SHA256"
	AlgorithmECDSA = "AWS4-ECDSA-P256-SHA256" // SigV4A; always rejected
)

const (
	scopeTerminator = "aws4_request"
	dateLayout      = "20060102"
	timeLayout      = "20060102T150405Z"

	// maxAuthorization bounds the header we parse; real ones are a few
	// hundred bytes even with dozens of signed headers.
	maxAuthorization = 16 << 10
)

// Scope is the credential scope of a SigV4 signature.
type Scope struct {
	Date    string // YYYYMMDD
	Region  string
	Service string // the signing name, for example "s3" or "sts"
}

func (s Scope) String() string {
	return s.Date + "/" + s.Region + "/" + s.Service + "/" + scopeTerminator
}

// Authorization is a parsed SigV4 Authorization header.
type Authorization struct {
	Algorithm     string
	AccessKeyID   string // the Guest's, normally a Placeholder
	Scope         Scope
	SignedHeaders []string // lowercase, sorted, unique
	Signature     string   // 64 lowercase hex digits
}

// ParseAuthorization parses an Authorization header value of the form
//
//	AWS4-HMAC-SHA256 Credential=AKID/20150830/us-east-1/iam/aws4_request, SignedHeaders=host;x-amz-date, Signature=<64 hex>
//
// SigV4A headers fail with ErrSigV4A, other schemes with ErrAlgorithm, and
// anything not exactly of this shape with ErrMalformedAuthorization.
func ParseAuthorization(v string) (Authorization, error) {
	var a Authorization
	if len(v) > maxAuthorization {
		return a, errorf(ErrMalformedAuthorization, "longer than %d bytes", maxAuthorization)
	}
	alg, rest, _ := strings.Cut(v, " ")
	switch alg {
	case AlgorithmHMAC:
	case AlgorithmECDSA:
		return a, errorf(ErrSigV4A, "multi-region (SigV4A) signatures cannot be re-signed in v1")
	default:
		return a, errorf(ErrAlgorithm, "scheme %q; only %s is supported", truncate(alg, 32), AlgorithmHMAC)
	}
	a.Algorithm = alg

	var cred, signed, sig string
	var seen [3]bool
	for part := range strings.SplitSeq(rest, ",") {
		part = strings.Trim(part, " ")
		k, val, ok := strings.Cut(part, "=")
		if !ok {
			return a, errorf(ErrMalformedAuthorization, "component without '='")
		}
		var i int
		switch k {
		case "Credential":
			i, cred = 0, val
		case "SignedHeaders":
			i, signed = 1, val
		case "Signature":
			i, sig = 2, val
		default:
			return a, errorf(ErrMalformedAuthorization, "unknown component %q", truncate(k, 32))
		}
		if seen[i] {
			return a, errorf(ErrMalformedAuthorization, "component %s repeated", k)
		}
		seen[i] = true
	}
	if !seen[0] || !seen[1] || !seen[2] {
		return a, errorf(ErrMalformedAuthorization, "needs Credential, SignedHeaders and Signature")
	}

	parts := strings.Split(cred, "/")
	if len(parts) != 5 {
		return a, errorf(ErrMalformedAuthorization, "credential has %d parts, want 5", len(parts))
	}
	if !isAccessKeyID(parts[0]) {
		return a, errorf(ErrMalformedAuthorization, "bad access key ID")
	}
	if _, err := time.Parse(dateLayout, parts[1]); err != nil || len(parts[1]) != 8 {
		return a, errorf(ErrMalformedAuthorization, "bad credential date")
	}
	if !isScopeName(parts[2]) || !isScopeName(parts[3]) {
		return a, errorf(ErrMalformedAuthorization, "bad region or service in the credential scope")
	}
	if parts[4] != scopeTerminator {
		return a, errorf(ErrMalformedAuthorization, "credential scope does not end in %s", scopeTerminator)
	}
	a.AccessKeyID = parts[0]
	a.Scope = Scope{Date: parts[1], Region: parts[2], Service: parts[3]}

	if signed == "" {
		return a, errorf(ErrMalformedAuthorization, "no signed headers")
	}
	a.SignedHeaders = strings.Split(signed, ";")
	for i, h := range a.SignedHeaders {
		if !isLowerToken(h) {
			return a, errorf(ErrMalformedAuthorization, "signed header %q is not a lowercase header name", truncate(h, 64))
		}
		if i > 0 && a.SignedHeaders[i-1] >= h {
			return a, errorf(ErrMalformedAuthorization, "signed headers are not sorted and unique")
		}
		if h == "authorization" {
			return a, errorf(ErrMalformedAuthorization, "authorization cannot be a signed header")
		}
	}
	if !isLowerHex(sig, 64) {
		return a, errorf(ErrMalformedAuthorization, "signature is not 64 lowercase hex digits")
	}
	a.Signature = sig
	return a, nil
}

// isAccessKeyID accepts printable ASCII without separators. Real access key
// IDs are [A-Z0-9]{16,128}; Placeholders are whatever the platform set.
func isAccessKeyID(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= ' ' || c >= 0x7f || c == '/' || c == ',' || c == '=' || c == ';' {
			return false
		}
	}
	return true
}

// isScopeName accepts region and service names: lowercase letters, digits
// and dashes.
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

// isLowerToken accepts an RFC 9110 token without uppercase letters.
func isLowerToken(s string) bool {
	if s == "" || len(s) > 256 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0:
		default:
			return false
		}
	}
	return true
}

func isLowerHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}
