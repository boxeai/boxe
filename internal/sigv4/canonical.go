package sigv4

import (
	"fmt"
	"sort"
	"strings"
)

const upperhex = "0123456789ABCDEF"

func isUnreserved(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' ||
		c == '-' || c == '_' || c == '.' || c == '~'
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func unhex(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	default:
		return c - 'A' + 10
	}
}

// uriEncode applies the SigV4 URI encoding: every byte except the unreserved
// characters becomes %XX with uppercase hex. keepSlash leaves '/' alone, for
// paths. A '%' is encoded like any other byte, which is what makes the
// non-S3 path "encoded twice".
func uriEncode(s string, keepSlash bool) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if isUnreserved(c) || keepSlash && c == '/' {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(upperhex[c>>4])
		b.WriteByte(upperhex[c&15])
	}
	return b.String()
}

// percentDecode decodes %XX escapes strictly. '+' is a literal plus, not a
// space.
func percentDecode(s string) (string, bool) {
	if strings.IndexByte(s, '%') < 0 {
		return s, true
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c != '%' {
			b.WriteByte(c)
			continue
		}
		if i+2 >= len(s) || !isHex(s[i+1]) || !isHex(s[i+2]) {
			return "", false
		}
		b.WriteByte(unhex(s[i+1])<<4 | unhex(s[i+2]))
		i += 2
	}
	return b.String(), true
}

// canonicalURI returns the canonical URI for a raw origin-form path (the part
// of :path before '?').
//
// For S3 (normalize false) the path is kept as sent: valid %XX escapes are
// copied, unreserved bytes and '/' are copied, anything else is encoded. SDKs
// send S3 keys already encoded this way, so their wire path is their
// canonical path.
//
// For every other service the path is normalised (empty and "." segments
// removed, ".." resolved, a trailing slash kept) and then URI-encoded as a
// whole, which encodes any existing escape a second time.
func canonicalURI(path string, normalize bool) (string, error) {
	if path == "" {
		return "/", nil
	}
	if path[0] != '/' {
		return "", errorf(ErrPath, "path does not start with /")
	}
	if !normalize {
		var b strings.Builder
		b.Grow(len(path))
		for i := 0; i < len(path); i++ {
			c := path[i]
			switch {
			case c == '%':
				if i+2 >= len(path) || !isHex(path[i+1]) || !isHex(path[i+2]) {
					return "", errorf(ErrPath, "invalid percent escape in path")
				}
				b.WriteString(path[i : i+3])
				i += 2
			case isUnreserved(c) || c == '/':
				b.WriteByte(c)
			default:
				b.WriteByte('%')
				b.WriteByte(upperhex[c>>4])
				b.WriteByte(upperhex[c&15])
			}
		}
		return b.String(), nil
	}
	return uriEncode(normalizePath(path), true), nil
}

// normalizePath removes empty and dot segments the way the AWS SDKs do for
// non-S3 services (RFC 3986 section 5.2.4, plus collapsing "//").
func normalizePath(path string) string {
	segs := strings.Split(path[1:], "/")
	out := make([]string, 0, len(segs))
	for _, s := range segs {
		switch s {
		case "", ".":
		case "..":
			if len(out) > 0 {
				out = out[:len(out)-1]
			}
		default:
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		return "/"
	}
	last := segs[len(segs)-1]
	p := "/" + strings.Join(out, "/")
	if last == "" || last == "." || last == ".." {
		p += "/"
	}
	return p
}

type queryParam struct{ key, value string }

// presignParams are query parameters that carry query-string authentication.
var presignParams = map[string]bool{
	"x-amz-algorithm":      true,
	"x-amz-credential":     true,
	"x-amz-signature":      true,
	"x-amz-signedheaders":  true,
	"x-amz-security-token": true,
	"x-amz-date":           true,
	"x-amz-expires":        true,
}

// canonicalQuery returns the canonical query string for a raw query (the part
// of :path after '?'): parameters split on '&' and on the first '=', each
// part decoded and re-encoded with the SigV4 rules, sorted by encoded key and
// then encoded value. Repeated keys are kept, empty parameters dropped, a key
// without '=' gets an empty value.
//
// A raw '+' in the query is refused (decision D9): aws-c-auth reads it as a
// plus, botocore signs it raw and Go's url.ParseQuery reads a space, so no
// re-signing could be faithful to every client, and anything else in the
// gateway that parses the query could disagree with AWS. The SDKs never send
// one: they encode a space as %20 and a plus as %2B.
func canonicalQuery(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	if strings.ContainsRune(raw, '+') {
		return "", fmt.Errorf("%w: raw '+' in the query is ambiguous; send a space as %%20 and a plus as %%2B", ErrPath)
	}
	var params []queryParam
	for p := range strings.SplitSeq(raw, "&") {
		if p == "" {
			continue
		}
		k, v, _ := strings.Cut(p, "=")
		dk, ok1 := percentDecode(k)
		dv, ok2 := percentDecode(v)
		if !ok1 || !ok2 {
			return "", errorf(ErrPath, "invalid percent escape in query")
		}
		if presignParams[strings.ToLower(dk)] {
			return "", errorf(ErrPresigned, "query parameter %s", truncate(dk, 32))
		}
		params = append(params, queryParam{uriEncode(dk, false), uriEncode(dv, false)})
	}
	sort.Slice(params, func(i, j int) bool {
		if params[i].key != params[j].key {
			return params[i].key < params[j].key
		}
		return params[i].value < params[j].value
	})
	var b strings.Builder
	for i, p := range params {
		if i > 0 {
			b.WriteByte('&')
		}
		b.WriteString(p.key)
		b.WriteByte('=')
		b.WriteString(p.value)
	}
	return b.String(), nil
}

// canonicalHeaderValue trims a header value and collapses runs of
// ASCII whitespace (folded lines included) to one space.
func canonicalHeaderValue(v string) string {
	return strings.Join(strings.FieldsFunc(v, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '\r' || r == '\n' || r == '\v' || r == '\f'
	}), " ")
}
