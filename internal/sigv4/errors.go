package sigv4

import (
	"errors"
	"fmt"
)

// Errors returned by Parse, Sign and SignBody. Every one denies the request;
// the distinct values say which rule fired. Returned errors wrap one of these
// with detail, so test them with errors.Is.
var (
	// ErrNoAuthorization: the request has no Authorization header.
	ErrNoAuthorization = errors.New("sigv4: request has no Authorization header")
	// ErrSigV4A: the Guest signed with SigV4A (AWS4-ECDSA-P256-SHA256), used
	// for multi-region access points. Not supported in v1.
	ErrSigV4A = errors.New("sigv4: SigV4A (AWS4-ECDSA-P256-SHA256) is not supported")
	// ErrAlgorithm: the Authorization header uses a scheme other than
	// AWS4-HMAC-SHA256 or AWS4-ECDSA-P256-SHA256 (for example SigV2).
	ErrAlgorithm = errors.New("sigv4: unsupported signing algorithm")
	// ErrMalformedAuthorization: the Authorization header is not a well-formed
	// SigV4 header.
	ErrMalformedAuthorization = errors.New("sigv4: malformed Authorization header")
	// ErrStreamingSigned: a chunk-signed streaming upload
	// (STREAMING-AWS4-HMAC-SHA256-PAYLOAD and its variants). Every chunk's
	// signature chains from the seed signature the gateway replaces, so the
	// body would have to be re-signed chunk by chunk. Not supported in v1.
	ErrStreamingSigned = errors.New("sigv4: chunk-signed streaming payloads are not supported")
	// ErrPayloadHash: x-amz-content-sha256 is neither a SHA-256 hex digest nor
	// a supported literal.
	ErrPayloadHash = errors.New("sigv4: invalid x-amz-content-sha256")
	// ErrPresigned: the request carries query-string authentication
	// (X-Amz-Signature and friends). Presigned URLs made inside the Guest are
	// not supported in v1.
	ErrPresigned = errors.New("sigv4: presigned (query-string) authentication is not supported")
	// ErrHeader: a header the signature depends on is missing, repeated where
	// it must be unique, or malformed.
	ErrHeader = errors.New("sigv4: bad request header")
	// ErrPath: the request target is not an origin-form path with a
	// well-formed query.
	ErrPath = errors.New("sigv4: bad request target")
	// ErrHostMismatch: the credential scope's region or service does not
	// belong to the hostname, or the hostname is not a known AWS endpoint
	// and no Options.Endpoint names it.
	ErrHostMismatch = errors.New("sigv4: credential scope does not match the host")
	// ErrBodyMode: Sign was called for a request that needs its body, or
	// SignBody for one that streams.
	ErrBodyMode = errors.New("sigv4: wrong signing call for the body mode")
	// ErrCredentials: the credentials to sign with are incomplete or contain
	// characters that cannot go in a header.
	ErrCredentials = errors.New("sigv4: invalid credentials")
)

func errorf(base error, format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{base}, args...)...)
}
