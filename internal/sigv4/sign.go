package sigv4

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
	"time"
)

// Payload hash literals for x-amz-content-sha256.
const (
	UnsignedPayload                 = "UNSIGNED-PAYLOAD"
	StreamingUnsignedPayloadTrailer = "STREAMING-UNSIGNED-PAYLOAD-TRAILER"
	// EmptySHA256 is the SHA-256 of the empty string.
	EmptySHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
)

// Header names this package reads or writes, lowercase.
const (
	hAuthorization = "authorization"
	hDate          = "x-amz-date"
	hToken         = "x-amz-security-token"
	hContentSHA256 = "x-amz-content-sha256"
	hHost          = "host"
)

// Header is one header field. Names compare case-insensitively.
type Header struct {
	Name  string
	Value string
}

// Request is the gateway's view of a request's headers.
type Request struct {
	Method string
	// Authority is :authority (HTTP/2) or Host (HTTP/1.1). If empty, the
	// single host entry in Headers is used.
	Authority string
	// Path is :path, the request target exactly as sent: an origin-form
	// path with an optional ?query, still percent-encoded.
	Path string
	// Headers are the regular headers in the order received, one entry per
	// field line; repeated names appear as separate entries. Pseudo-headers
	// (":method" and so on) are ignored.
	Headers []Header
}

// BodyMode says what the caller must do with the request body.
type BodyMode int

const (
	// BodyStream: sign now with Sign; the body passes through unread.
	BodyStream BodyMode = iota + 1
	// BodyBuffer: buffer the whole body, then sign with SignBody.
	BodyBuffer
)

func (m BodyMode) String() string {
	switch m {
	case BodyStream:
		return "stream"
	case BodyBuffer:
		return "buffer"
	}
	return "invalid"
}

// Options control Parse.
type Options struct {
	// EndOfStream is true when the headers ended the request (no body
	// follows). A request with no payload hash header then streams, signed
	// with the hash of the empty body, instead of asking for a buffer.
	EndOfStream bool
	// Endpoint, when set, is the scope expected at a custom endpoint; the
	// hostname is then not checked. When nil the hostname must be a
	// recognised AWS endpoint for the scope (see CheckHost).
	Endpoint *Endpoint
}

// Inbound is a parsed, checked request ready to be re-signed.
type Inbound struct {
	// Auth is the Guest's Authorization header.
	Auth Authorization
	// Body is what the caller must do with the body.
	Body BodyMode
	// PayloadHash is the payload hash Sign uses: the x-amz-content-sha256
	// value, or EmptySHA256 for a request without a body. Empty when Body
	// is BodyBuffer.
	PayloadHash string

	method    string
	host      string
	uri       string // canonical
	query     string // canonical
	headers   map[string][]string
	normalize bool
}

// Parse reads a signed request's Authorization header, decides its body
// mode and checks its scope against the hostname. The returned error wraps
// one of the Err values; every error denies the request.
func Parse(req Request, opts Options) (*Inbound, error) {
	headers := make(map[string][]string, len(req.Headers))
	for _, h := range req.Headers {
		if strings.HasPrefix(h.Name, ":") {
			continue
		}
		name := strings.ToLower(h.Name)
		if !isLowerToken(name) {
			return nil, errorf(ErrHeader, "invalid header name")
		}
		headers[name] = append(headers[name], h.Value)
	}

	host := req.Authority
	switch hv := headers[hHost]; {
	case len(hv) > 1:
		return nil, errorf(ErrHeader, "host repeated")
	case len(hv) == 1 && host == "":
		host = hv[0]
	case len(hv) == 1 && !strings.EqualFold(hv[0], host):
		return nil, errorf(ErrHeader, "host header and :authority differ")
	}
	if host == "" || !isHeaderValue(host) || strings.ContainsAny(host, " /?#@") {
		return nil, errorf(ErrHeader, "missing or invalid host")
	}

	av := headers[hAuthorization]
	switch len(av) {
	case 0:
		return nil, ErrNoAuthorization
	case 1:
	default:
		return nil, errorf(ErrHeader, "authorization repeated")
	}
	auth, err := ParseAuthorization(av[0])
	if err != nil {
		return nil, err
	}

	in := &Inbound{
		Auth:      auth,
		method:    req.Method,
		host:      host,
		headers:   headers,
		normalize: auth.Scope.Service != "s3",
	}
	if !isLowerToken(strings.ToLower(req.Method)) {
		return nil, errorf(ErrHeader, "invalid method")
	}

	path, query, _ := strings.Cut(req.Path, "?")
	if strings.ContainsAny(req.Path, "#") || !isHeaderValue(req.Path) {
		return nil, errorf(ErrPath, "invalid characters in request target")
	}
	if in.uri, err = canonicalURI(path, in.normalize); err != nil {
		return nil, err
	}
	if in.query, err = canonicalQuery(query); err != nil {
		return nil, err
	}

	switch hv := headers[hContentSHA256]; {
	case len(hv) > 1:
		return nil, errorf(ErrHeader, "x-amz-content-sha256 repeated")
	case len(hv) == 0:
		if opts.EndOfStream {
			in.Body, in.PayloadHash = BodyStream, EmptySHA256
		} else {
			in.Body = BodyBuffer
		}
	default:
		v := hv[0]
		switch {
		case isLowerHex(v, 64), v == UnsignedPayload, v == StreamingUnsignedPayloadTrailer:
			in.Body, in.PayloadHash = BodyStream, v
		case strings.HasPrefix(v, "STREAMING-AWS4-HMAC-SHA256-"):
			return nil, errorf(ErrStreamingSigned, "%s: the chunk signatures chain from the Guest's signature", truncate(v, 64))
		case strings.HasPrefix(v, "STREAMING-AWS4-ECDSA-P256-SHA256-"):
			return nil, errorf(ErrSigV4A, "%s is a SigV4A chunk-signed payload", truncate(v, 64))
		default:
			return nil, errorf(ErrPayloadHash, "%q", truncate(v, 64))
		}
	}

	if opts.Endpoint != nil {
		if auth.Scope.Region != opts.Endpoint.Region || auth.Scope.Service != opts.Endpoint.Service {
			return nil, errorf(ErrHostMismatch, "scope %s/%s, endpoint expects %s/%s",
				auth.Scope.Region, auth.Scope.Service, opts.Endpoint.Region, opts.Endpoint.Service)
		}
	} else if err := CheckHost(host, auth.Scope); err != nil {
		return nil, err
	}

	for _, name := range auth.SignedHeaders {
		if name == hHost || name == hDate || name == hToken || neverSign[name] {
			continue
		}
		if _, ok := headers[name]; !ok {
			return nil, errorf(ErrHeader, "signed header %s is not in the request", name)
		}
	}
	return in, nil
}

// neverSign are headers a proxy may add, change or drop in transit. They are
// never signed, even if the Guest signed them; no AWS SDK does.
var neverSign = map[string]bool{
	"expect":              true,
	"transfer-encoding":   true,
	"connection":          true,
	"keep-alive":          true,
	"proxy-connection":    true,
	"proxy-authorization": true,
	"te":                  true,
	"trailer":             true,
	"upgrade":             true,
}

// Credentials are the keys the gateway signs with. String and GoString
// redact the secret and the session token, so a Credentials value can be
// logged by accident without leaking them.
type Credentials struct {
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string
}

func (c Credentials) String() string {
	tok := "none"
	if c.SessionToken != "" {
		tok = "[redacted]"
	}
	return "sigv4.Credentials{AccessKeyID: " + c.AccessKeyID + ", SecretAccessKey: [redacted], SessionToken: " + tok + "}"
}

func (c Credentials) GoString() string { return c.String() }

// Validate reports why c cannot sign (Sign and SignBody check the same), or
// nil. The error never contains the secret or the session token.
func (c Credentials) Validate() error { return c.validate() }

func (c Credentials) validate() error {
	if !isAccessKeyID(c.AccessKeyID) {
		return errorf(ErrCredentials, "missing or invalid access key ID")
	}
	if c.SecretAccessKey == "" {
		return errorf(ErrCredentials, "missing secret access key")
	}
	if !isHeaderValue(c.SessionToken) || strings.TrimSpace(c.SessionToken) != c.SessionToken {
		return errorf(ErrCredentials, "session token is not a valid header value")
	}
	return nil
}

// Mutation is the header change that re-signs a request. Each Set entry
// replaces every existing value of that header (Envoy:
// OVERWRITE_IF_EXISTS_OR_ADD); each Remove name is deleted. Names are
// lowercase.
type Mutation struct {
	Set    []Header
	Remove []string
}

// Apply returns headers with m applied: every field named in Set or Remove
// dropped, then the Set fields appended. It is the reference for what the
// caller's header mutation must do.
func (m Mutation) Apply(headers []Header) []Header {
	drop := map[string]bool{}
	for _, h := range m.Set {
		drop[h.Name] = true
	}
	for _, n := range m.Remove {
		drop[n] = true
	}
	out := make([]Header, 0, len(headers)+len(m.Set))
	for _, h := range headers {
		if !drop[strings.ToLower(h.Name)] {
			out = append(out, h)
		}
	}
	return append(out, m.Set...)
}

// Sign re-signs a BodyStream request with c at time now.
func (in *Inbound) Sign(c Credentials, now time.Time) (Mutation, error) {
	if in.Body != BodyStream {
		return Mutation{}, errorf(ErrBodyMode, "body mode is %s; use SignBody", in.Body)
	}
	m, _, err := in.sign(c, now, in.PayloadHash)
	return m, err
}

// SignBody re-signs a BodyBuffer request with c at time now, over body, the
// complete request body.
func (in *Inbound) SignBody(c Credentials, now time.Time, body []byte) (Mutation, error) {
	if in.Body != BodyBuffer {
		return Mutation{}, errorf(ErrBodyMode, "body mode is %s; use Sign", in.Body)
	}
	m, _, err := in.sign(c, now, hexSHA256(body))
	return m, err
}

func hexSHA256(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// signed holds the intermediate values of a signature, for tests.
type signed struct {
	canonicalRequest string
	stringToSign     string
	signature        string
}

func (in *Inbound) sign(c Credentials, now time.Time, payloadHash string) (Mutation, signed, error) {
	if err := c.validate(); err != nil {
		return Mutation{}, signed{}, err
	}
	now = now.UTC()
	amzDate := now.Format(timeLayout)
	scope := Scope{Date: now.Format(dateLayout), Region: in.Auth.Scope.Region, Service: in.Auth.Scope.Service}

	names := []string{hHost, hDate}
	if c.SessionToken != "" {
		names = append(names, hToken)
	}
	for _, n := range in.Auth.SignedHeaders {
		if n != hHost && n != hDate && n != hToken && !neverSign[n] {
			names = append(names, n)
		}
	}
	slices.Sort(names)

	var b strings.Builder
	b.WriteString(in.method)
	b.WriteByte('\n')
	b.WriteString(in.uri)
	b.WriteByte('\n')
	b.WriteString(in.query)
	b.WriteByte('\n')
	for _, n := range names {
		b.WriteString(n)
		b.WriteByte(':')
		switch n {
		case hHost:
			b.WriteString(canonicalHeaderValue(in.host))
		case hDate:
			b.WriteString(amzDate)
		case hToken:
			b.WriteString(c.SessionToken)
		default:
			for i, v := range in.headers[n] {
				if i > 0 {
					b.WriteByte(',')
				}
				b.WriteString(canonicalHeaderValue(v))
			}
		}
		b.WriteByte('\n')
	}
	b.WriteByte('\n')
	signedHeaders := strings.Join(names, ";")
	b.WriteString(signedHeaders)
	b.WriteByte('\n')
	b.WriteString(payloadHash)
	canonical := b.String()

	crHash := sha256.Sum256([]byte(canonical))
	sts := AlgorithmHMAC + "\n" + amzDate + "\n" + scope.String() + "\n" + hex.EncodeToString(crHash[:])

	key := hmacSHA256([]byte("AWS4"+c.SecretAccessKey), scope.Date)
	key = hmacSHA256(key, scope.Region)
	key = hmacSHA256(key, scope.Service)
	key = hmacSHA256(key, scopeTerminator)
	sig := hex.EncodeToString(hmacSHA256(key, sts))

	m := Mutation{Set: []Header{
		{Name: hAuthorization, Value: AlgorithmHMAC + " Credential=" + c.AccessKeyID + "/" + scope.String() +
			", SignedHeaders=" + signedHeaders + ", Signature=" + sig},
		{Name: hDate, Value: amzDate},
	}}
	if c.SessionToken != "" {
		m.Set = append(m.Set, Header{Name: hToken, Value: c.SessionToken})
	} else {
		m.Remove = []string{hToken}
	}
	return m, signed{canonicalRequest: canonical, stringToSign: sts, signature: sig}, nil
}

func hmacSHA256(key []byte, data string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(data))
	return h.Sum(nil)
}

// isHeaderValue rejects control characters other than tab, so nothing this
// package reads or writes can split a header.
func isHeaderValue(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < ' ' && c != '\t' || c == 0x7f {
			return false
		}
	}
	return true
}
