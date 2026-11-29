package egress

import (
	"context"
	"errors"
	"log/slog"
	"strconv"
	"strings"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extprocfilterv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_proc/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"

	credproviderv1 "github.com/samueltorres/boxe/api/proto/boxe/credprovider/v1"
	"github.com/samueltorres/boxe/internal/credprovider"
	"github.com/samueltorres/boxe/internal/policy"
	"github.com/samueltorres/boxe/internal/sigv4"
)

// DefaultSigV4BodyLimit is the default cap on a request body the gateway
// buffers to sign (a SigV4 request without a payload hash header). Envoy's
// inner listener buffers at most this much per connection
// (per_connection_buffer_limit_bytes) and answers 413 above it; the
// gateway answers 413 itself, with an event, when Content-Length already
// says so.
const DefaultSigV4BodyLimit = 1 << 20

// Gateway-side SigV4 failures in credential.failure: the sigv4 package's
// refusals (all 400, D9), and a body the gateway will not buffer (413).
const (
	failureBodyTooLarge    = "BODY_TOO_LARGE"
	failureSandboxIdentity = "SANDBOX_IDENTITY_MISSING"
)

// sigv4Failures names every sigv4.Parse refusal, in errors.Is order.
var sigv4Failures = []struct {
	err  error
	name string
}{
	{sigv4.ErrNoAuthorization, "SIGV4_NO_AUTHORIZATION"},
	{sigv4.ErrSigV4A, "SIGV4_SIGV4A"},
	{sigv4.ErrAlgorithm, "SIGV4_ALGORITHM"},
	{sigv4.ErrMalformedAuthorization, "SIGV4_MALFORMED_AUTHORIZATION"},
	{sigv4.ErrStreamingSigned, "SIGV4_STREAMING_SIGNED"},
	{sigv4.ErrPayloadHash, "SIGV4_PAYLOAD_HASH"},
	{sigv4.ErrPresigned, "SIGV4_PRESIGNED"},
	{sigv4.ErrHeader, "SIGV4_HEADER"},
	{sigv4.ErrPath, "SIGV4_PATH"},
	{sigv4.ErrHostMismatch, "SIGV4_HOST_MISMATCH"},
}

// sigv4Failure names a Parse error from a closed set. An error the sigv4
// package does not document is still refused, as SIGV4_INVALID.
func sigv4Failure(err error) string {
	for _, f := range sigv4Failures {
		if errors.Is(err, f.err) {
			return f.name
		}
	}
	return "SIGV4_INVALID"
}

// pendingSign is an allowed awsSigV4 request whose body Envoy buffers for
// the gateway: the parsed request, the credentials obtained when its headers
// arrived, and its event, emitted once the request is signed or refused.
type pendingSign struct {
	cred  *policy.Credential
	in    *sigv4.Inbound
	creds AWSCredentials
	ev    *Event
	st    headerStats
	limit int
}

// bufferedBodyMode is the one mode override the gateway sends: the request
// body, buffered whole. Every other mode is left as configured.
var bufferedBodyMode = &extprocfilterv3.ProcessingMode{RequestBodyMode: extprocfilterv3.ProcessingMode_BUFFERED}

func (s *Server) bodyLimit() int {
	if s.SigV4BodyLimit > 0 {
		return s.SigV4BodyLimit
	}
	return DefaultSigV4BodyLimit
}

// sigv4Request is the request as it leaves the gateway, minus the
// signature: x-request-id, which the gateway removes, is left out, so a
// Guest that signed it is refused (signed header missing) instead of being
// forwarded with a signature the upstream would reject.
func sigv4Request(hdrs map[string]string, list []sigv4.Header) sigv4.Request {
	r := sigv4.Request{Method: hdrs[":method"], Authority: hdrs[":authority"], Path: hdrs[":path"]}
	for _, h := range list {
		// The gateway removes x-request-id and any Guest-sent
		// boxe-sandbox-token (P4.6) before the upstream, so the signature
		// cannot cover them: a Guest that signed one is refused.
		if strings.HasPrefix(h.Name, ":") || strings.EqualFold(h.Name, "x-request-id") || strings.EqualFold(h.Name, policy.SandboxTokenHeader) {
			continue
		}
		r.Headers = append(r.Headers, h)
	}
	return r
}

// awsSigV4 applies an awsSigV4 credential to an allowed request (P3.4,
// architecture section 6). It returns the signing mutation for a request
// that streams; or a pendingSign for one whose body must be buffered first;
// or a non-zero status and reason to refuse with. The order is: parse and
// check the Guest's signature (400 on any refusal, D9, D10), refuse a body
// over the cap (413), obtain credentials (cache, then the aws provider),
// then sign. No provider call is made for a request refused before.
func (s *Server) awsSigV4(ctx context.Context, c *policy.Credential, ev *Event, req sigv4.Request, eos bool, st headerStats) (*sigv4.Mutation, *pendingSign, int, Reason) {
	opts := sigv4.Options{EndOfStream: eos}
	if !c.Endpoint.IsZero() {
		opts.Endpoint = &sigv4.Endpoint{Region: c.Endpoint.Region, Service: c.Endpoint.Service}
	}
	in, err := sigv4.Parse(req, opts)
	if err != nil {
		failure := sigv4Failure(err)
		if failure == "SIGV4_NO_AUTHORIZATION" && presigned(req.Path) {
			// Query-string authentication carries no Authorization header;
			// name it for what it is (not supported in v1).
			failure = "SIGV4_PRESIGNED"
		}
		ev.Credential.Failure = failure
		s.CredentialMetrics.count(failure)
		// The error's text may quote Guest-sent values; only the closed
		// failure name is logged.
		s.Log.Info("SigV4 request refused", "failure", failure, "credential", c.String(), "tunnel_id", ev.TunnelID, "request_id", ev.RequestID)
		return nil, nil, 400, ReasonSigV4Invalid
	}
	ev.Credential.Body = in.Body.String()
	limit := s.bodyLimit()
	if in.Body == sigv4.BodyBuffer {
		if cl, ok := st.contentLength(); ok && cl > int64(limit) {
			ev.Credential.Failure = failureBodyTooLarge
			s.CredentialMetrics.count(failureBodyTooLarge)
			return nil, nil, 413, ReasonBodyTooLarge
		}
	}
	creds, status, reason := s.awsCredentials(ctx, c, ev)
	if status != 0 {
		return nil, nil, status, reason
	}
	if in.Body == sigv4.BodyBuffer {
		return nil, &pendingSign{cred: c, in: in, creds: creds, ev: ev, st: st, limit: limit}, 0, ""
	}
	m, err := in.Sign(creds.Keys, s.now())
	if err != nil {
		status, reason := s.signFailed(ctx, c, ev, err)
		return nil, nil, status, reason
	}
	if status, reason := s.checkSignedSize(c, ev, st, m); status != 0 {
		return nil, nil, status, reason
	}
	ev.Credential.Injected = true
	return &m, nil, 0, ""
}

// awsCredentials returns credentials for the request's Sandbox: from the
// cache, or one FetchAWSCredentials call.
func (s *Server) awsCredentials(ctx context.Context, c *policy.Credential, ev *Event) (AWSCredentials, int, Reason) {
	sbx := ev.Sandbox
	if sbx == nil || sbx.SPIFFEID == "" || sbx.SandboxName == "" || sbx.SandboxUID == "" {
		// The CONNECT leg always sets them; without them there is nothing
		// attested to ask for.
		ev.Credential.Failure = failureSandboxIdentity
		s.CredentialMetrics.count(failureSandboxIdentity)
		s.Log.Error("SigV4 request refused: the tunnel carries no Sandbox identity", "tunnel_id", ev.TunnelID, "request_id", ev.RequestID)
		return AWSCredentials{}, 503, ReasonCredentialUnavailable
	}
	r := AWSRequest{RoleARN: c.RoleARN, Secret: c.Secret,
		SandboxSPIFFEID: sbx.SPIFFEID, SandboxName: sbx.SandboxName, SandboxUID: sbx.SandboxUID}
	if creds, ok := s.AWSCache.get(r, s.now()); ok {
		ev.Credential.Cached = true
		return creds, 0, ""
	}
	var creds AWSCredentials
	var err error
	if s.Credentials == nil {
		err = errNoProvider
	} else {
		start := time.Now()
		creds, err = s.Credentials.FetchAWS(ctx, r)
		outcome := "ok"
		if err != nil {
			outcome = strconv.Itoa(credprovider.HTTPStatus(err))
		}
		s.CredentialMetrics.observe(outcome, time.Since(start))
	}
	if err == nil {
		if verr := creds.Keys.Validate(); verr != nil {
			// The gateway's own check of what it signs with, as CheckValue
			// for header values: a provider bug, refused as VALUE_INVALID.
			err = credprovider.Refuse(credproviderv1.FailureReason_VALUE_INVALID, "served AWS credentials cannot sign").AWSStatus(nil)
		}
	}
	if err != nil {
		failure := failureOf(err)
		ev.Credential.Failure = failure
		s.CredentialMetrics.count(failure)
		code := credprovider.HTTPStatus(err)
		if code == 403 {
			s.AWSCache.evict(r, sandboxRefusal(err))
		}
		level := slog.LevelInfo
		if failure == credproviderv1.FailureReason_CALLER_NOT_EGRESS_GATEWAY.String() || failure == failureProviderNotConfig {
			level = slog.LevelError
		}
		// The reference and the reason only: never the credentials, and not
		// the provider's message either.
		s.Log.Log(ctx, level, "AWS credentials not obtained; request refused", "failure", failure, "grpc_code", grpcCode(err).String(),
			"credential", c.String(), "status", code, "tunnel_id", ev.TunnelID, "request_id", ev.RequestID)
		if code == 403 {
			return AWSCredentials{}, 403, ReasonCredentialRefused
		}
		return AWSCredentials{}, 503, ReasonCredentialUnavailable
	}
	s.CredentialMetrics.count("ok")
	s.AWSCache.put(r, creds, s.now())
	return creds, 0, ""
}

// sandboxRefusal reports whether a provider refusal is about the Sandbox
// rather than the reference, so every cached entry of the Sandbox goes.
func sandboxRefusal(err error) bool {
	switch credprovider.Reason(err) {
	case credproviderv1.FailureReason_SANDBOX_NOT_ELIGIBLE, credproviderv1.FailureReason_SANDBOX_MISMATCH,
		credproviderv1.FailureReason_SANDBOX_ID_INVALID, credproviderv1.FailureReason_SESSION_NAME_INVALID:
		return true
	}
	return false
}

// signFailed refuses a request the signer would not sign with valid
// credentials: only a body-mode mismatch, which is a gateway bug.
func (s *Server) signFailed(ctx context.Context, c *policy.Credential, ev *Event, err error) (int, Reason) {
	failure := sigv4Failure(err)
	ev.Credential.Failure = failure
	s.CredentialMetrics.count(failure)
	s.Log.Log(ctx, slog.LevelError, "SigV4 signing failed; request refused", "failure", failure, "credential", c.String(),
		"tunnel_id", ev.TunnelID, "request_id", ev.RequestID)
	return 503, ReasonCredentialUnavailable
}

// checkSignedSize refuses a request whose headers would pass Envoy's limit
// once signed (the session token is long), as for header credentials.
func (s *Server) checkSignedSize(c *policy.Credential, ev *Event, st headerStats, m sigv4.Mutation) (int, Reason) {
	n := st.bytes
	drop := func(name string) {
		n -= st.valueBytes[name] + st.count[name]*len(name)
	}
	drop("x-request-id")
	for _, h := range m.Set {
		drop(h.Name)
		n += len(h.Name) + len(h.Value)
	}
	for _, name := range m.Remove {
		drop(name)
	}
	if n <= MaxRequestHeaderBytes {
		return 0, ""
	}
	ev.Credential.Failure = failureHeaderTooLarge
	s.CredentialMetrics.count(failureHeaderTooLarge)
	s.Log.Info("SigV4 request refused: signed headers would exceed Envoy's limit", "credential", c.String(),
		"tunnel_id", ev.TunnelID, "request_id", ev.RequestID)
	return 403, ReasonCredentialRefused
}

// signMutation is a sigv4.Mutation as Envoy header options: each Set
// overwrites every value of its header, each Remove deletes it.
func signMutation(m *sigv4.Mutation, into *extprocv3.HeaderMutation) {
	for _, h := range m.Set {
		into.SetHeaders = append(into.SetHeaders, &corev3.HeaderValueOption{
			Header:       &corev3.HeaderValue{Key: h.Name, RawValue: []byte(h.Value)},
			AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD,
		})
	}
	into.RemoveHeaders = append(into.RemoveHeaders, m.Remove...)
}

// signBody signs a buffered request over its whole body and answers the
// body message with the signature as a header mutation. The body itself is
// unchanged, so Content-Length stays valid; nothing else is mutated after.
func (s *Server) signBody(ctx context.Context, p *pendingSign, body *extprocv3.HttpBody) *extprocv3.ProcessingResponse {
	ev := p.ev
	refuse := func(status int, reason Reason) *extprocv3.ProcessingResponse {
		ev.Decision, ev.Reason = "deny", reason
		s.Events.Emit(ev)
		return refuseBody(status, reason)
	}
	if !body.GetEndOfStream() || len(body.GetBody()) > p.limit {
		// Envoy hands a buffered body over whole, within its own limit, so
		// this is only reached if that limit is above the gateway's.
		ev.Credential.Failure = failureBodyTooLarge
		s.CredentialMetrics.count(failureBodyTooLarge)
		return refuse(413, ReasonBodyTooLarge)
	}
	cred := p.cred
	m, err := p.in.SignBody(p.creds.Keys, s.now(), body.GetBody())
	if err != nil {
		return refuse(s.signFailed(ctx, cred, ev, err))
	}
	if status, reason := s.checkSignedSize(cred, ev, p.st, m); status != 0 {
		return refuse(status, reason)
	}
	ev.Credential.Injected = true
	ev.Decision, ev.Reason = "allow", ReasonRuleMatched
	s.Events.Emit(ev)
	mut := &extprocv3.HeaderMutation{}
	signMutation(&m, mut)
	return &extprocv3.ProcessingResponse{
		Response: &extprocv3.ProcessingResponse_RequestBody{RequestBody: &extprocv3.BodyResponse{
			Response: &extprocv3.CommonResponse{HeaderMutation: mut},
		}},
	}
}

// abandoned is a buffered request whose stream ended before its body
// arrived: the Guest went away, or Envoy refused the body as over its limit
// (Envoy then writes the body_too_large event itself). Nothing was
// forwarded; the gateway only logs it.
func (s *Server) abandoned(p *pendingSign) {
	s.Log.Info("SigV4 request ended before its body was buffered; not forwarded",
		"tunnel_id", p.ev.TunnelID, "request_id", p.ev.RequestID)
}

func refuseBody(status int, reason Reason) *extprocv3.ProcessingResponse {
	// An ImmediateResponse answers any phase the same way.
	return refuse(status, reason)
}

// contentLength is the request's single, well-formed Content-Length.
func (st *headerStats) contentLength() (int64, bool) {
	if st.count["content-length"] != 1 {
		return 0, false
	}
	v := st.contentLen
	if v == "" || len(v) > 18 || strings.TrimLeft(v, "0123456789") != "" {
		return 0, false
	}
	n, err := strconv.ParseInt(v, 10, 64)
	return n, err == nil
}

// presigned reports whether a request target carries SigV4 query-string
// authentication.
func presigned(target string) bool {
	_, q, _ := strings.Cut(target, "?")
	for _, kv := range strings.Split(q, "&") {
		k, _, _ := strings.Cut(kv, "=")
		if strings.EqualFold(k, "X-Amz-Signature") || strings.EqualFold(k, "X-Amz-Credential") {
			return true
		}
	}
	return false
}
