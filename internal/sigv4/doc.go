// Package sigv4 re-signs AWS Signature Version 4 requests that a Guest signed
// with Placeholder keys, so that the Egress Gateway can send them on with
// real, short-lived credentials (architecture section 6, "AWS SigV4").
//
// The package is pure: it does no I/O, keeps no state and reads no clock.
// The caller hands it the request's headers (and, when needed, its body) and
// the time to sign at, and gets back the header mutation to apply.
//
// # What it does
//
//   - Parse reads the Guest's Authorization header (algorithm, credential
//     scope, signed headers), decides how the body is handled from
//     x-amz-content-sha256, and checks the scope's region and service
//     against the hostname. Anything it cannot re-sign faithfully is an
//     error: SigV4A, chunk-signed streaming uploads, presigned URLs,
//     malformed or ambiguous headers, a scope that does not match the host.
//   - Inbound.Sign and Inbound.SignBody compute a fresh signature with the
//     given Credentials over the same signed headers the Guest chose, and
//     return a Mutation that replaces, never merges, Authorization,
//     X-Amz-Date and X-Amz-Security-Token.
//
// Because the signature covers the same headers, path, query and payload
// hash the Guest's SDK signed, the result is byte for byte what that SDK
// would have sent had it held the real keys at the signing time.
//
// # Call sequence in the gateway's ext_proc
//
// The ext_proc runs headers-only by default (docs/dev/architecture.md
// section 5). Signing must be the
// last header mutation, so the caller applies every other change to its view
// of the headers before step 1.
//
//  1. Request headers arrive. Build a Request from :method, :authority, :path
//     and the regular headers, then call
//     Parse(req, Options{EndOfStream: <headers ended the stream>,
//     Endpoint: <rule's custom endpoint, or nil>}).
//     An error denies the request; errors.Is against the Err values says
//     why (all of them are client errors, 400 or 403).
//  2. Apply policy to Inbound.Auth.Scope (region and service) if the rule
//     restricts them, and ask the credential provider for Credentials.
//  3. If Inbound.Body is BodyStream: m, err := in.Sign(creds, time.Now()).
//     Return m in the HeadersResponse (Set entries with
//     OVERWRITE_IF_EXISTS_OR_ADD, Remove entries as headers_to_remove) and
//     let the body stream through untouched.
//  4. If Inbound.Body is BodyBuffer: answer the headers with no mutation and
//     a mode override of request_body_mode BUFFERED (Envoy enforces the size
//     cap and answers 413 above it). When the RequestBody message arrives
//     with the whole body, m, err := in.SignBody(creds, time.Now(), body),
//     and return m as the header mutation of the BodyResponse. The body
//     itself is not changed, so Content-Length stays valid.
//
// The Inbound value carries the parsed headers between steps 1 and 4; it is
// immutable after Parse and safe to use from one goroutine at a time.
//
// # Body modes
//
//	x-amz-content-sha256               Body        Payload hash signed
//	64 lowercase hex digits            BodyStream  the header's value
//	UNSIGNED-PAYLOAD                   BodyStream  UNSIGNED-PAYLOAD
//	STREAMING-UNSIGNED-PAYLOAD-TRAILER BodyStream  the header's value; the
//	                                               trailer checksum is not
//	                                               signed, so chunks pass
//	                                               through unchanged
//	absent, request has no body        BodyStream  SHA-256 of the empty string
//	absent, request has a body         BodyBuffer  SHA-256 of the body
//	STREAMING-AWS4-HMAC-SHA256-*,      rejected    chunk signatures chain from
//	STREAMING-AWS4-ECDSA-P256-SHA256-*             the seed signature, which
//	                                               the gateway replaces
//	anything else                      rejected
//
// # Hostnames
//
// The region and service come from the Guest's credential scope, never from
// configuration, and must agree with the hostname: standard
// (sts.us-east-1.amazonaws.com), FIPS (sts-fips.…), dual-stack
// (s3.dualstack.…, ….api.aws), virtual-hosted and path-style S3
// (bucket.s3.…, s3.…/bucket), S3 access points and S3 Control, VPC
// interface endpoints (vpce-….s3.….vpce.amazonaws.com), the global
// endpoints listed in globalEndpoints (sts.amazonaws.com, iam.amazonaws.com,
// s3.amazonaws.com, …), and the services whose endpoint prefix differs from
// their signing name (endpointPrefixes). Any other hostname, including
// custom endpoints such as an S3-compatible store, a simulator, or a VPC
// endpoint reached through a private DNS name of the operator's choosing, is
// refused unless the caller names the expected scope in Options.Endpoint;
// then the scope must equal it exactly and the hostname is not inspected.
//
// # Signing rules
//
// The canonical request follows the AWS specification as the SDKs implement
// it. For every service but S3 the path is normalised (empty and dot
// segments removed) and encoded a second time; for S3 the path is kept as
// sent, only encoding bytes that are not already valid in it. Query
// parameters are decoded and re-encoded with the AWS rules and sorted by key
// and then value, so repeated and unordered parameters canonicalise the way
// AWS does; a raw '+' in the query is refused rather than guessed (D9). Header values are trimmed with inner whitespace collapsed, and
// repeated headers are joined with commas in the order received.
//
// The signed header set is the Guest's, with three changes: host and
// x-amz-date are always signed; x-amz-security-token is signed exactly when
// the new credentials have a session token; and headers that a proxy may
// change or drop in transit (expect, transfer-encoding, connection and other
// hop-by-hop headers) are never signed. No SDK signs those, so round trips
// are unaffected, and Expect: 100-continue uploads keep working when Envoy
// answers the 100 itself.
package sigv4
