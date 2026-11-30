package egress

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"maps"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"google.golang.org/protobuf/types/known/structpb"

	credproviderv1 "github.com/samueltorres/boxe/api/proto/boxe/credprovider/v1"
	"github.com/samueltorres/boxe/internal/credprovider"
	"github.com/samueltorres/boxe/internal/policy"
	"github.com/samueltorres/boxe/internal/sandboxbinding"
	"github.com/samueltorres/boxe/internal/sigv4"
)

// MetadataNamespace is the dynamic-metadata namespace Envoy accepts from the
// ext_proc (metadata_options.receiving_namespaces).
const MetadataNamespace = "dev.boxe.egress"

// DenyReasonHeader carries the reason on every refusal.
const DenyReasonHeader = "boxe-deny-reason"

// deniedDetails is the response-code detail of every refusal, so Envoy's
// access log can tell a refusal from its own ext_proc_error_* failures.
const deniedDetails = "boxe_denied"

// tableWait bounds how long a CONNECT waits for Envoy to acknowledge a
// listener holding its policy's table.
const tableWait = 5 * time.Second

// Server is boxe-extproc's ext_proc in egress mode. One gRPC stream is one
// HTTP request; the leg is told apart by xds.filter_chain_name, which Envoy
// asserts.
type Server struct {
	extprocv3.UnimplementedExternalProcessorServer
	Auth   *Authenticator
	Tables *Tables
	Events *Events
	Log    *slog.Logger
	Now    func() time.Time
	// TableWait bounds how long a CONNECT waits for Envoy to acknowledge a
	// listener holding its table (default tableWait).
	TableWait time.Duration
	// Credentials serves the credential effects of rules (P2.4). Nil
	// refuses every request that needs one with 503.
	Credentials Credentials
	// CredentialMetrics counts credential fetches by result.
	CredentialMetrics *CredentialMetrics
	// AWSCache holds role credentials between requests (P3.4); nil caches
	// nothing.
	AWSCache *AWSCache
	// SigV4BodyLimit caps a body buffered for signing (default
	// DefaultSigV4BodyLimit). It must equal the inner listener's
	// per_connection_buffer_limit_bytes (Tables.BodyLimit).
	SigV4BodyLimit int
	// Tokens mints and caches the Sandbox Tokens of sandboxToken rules
	// (P4.6). Nil refuses every request that needs one with 503.
	Tokens *Tokens
	// IngressLimiter is the per-Sandbox limit on new ingress hostnames
	// (D67); nil limits nothing.
	IngressLimiter *IngressLimiter
}

// stripGuestHeaders are removed from every request the gateway forwards, to
// every destination: Envoy's own x-request-id (generated for this request)
// and any boxe-sandbox-token the Guest sent (P4.6, D61), so the only token
// that ever leaves is the one the gateway attaches.
var stripGuestHeaders = []string{"x-request-id", policy.SandboxTokenHeader}

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Process answers the request headers, and the buffered body of an
// awsSigV4 request whose headers asked for it (mode override): every other
// processing mode is off.
func (s *Server) Process(stream extprocv3.ExternalProcessor_ProcessServer) error {
	var pending *pendingSign
	defer func() {
		if pending != nil {
			s.abandoned(pending)
		}
	}()
	for {
		req, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		var resp *extprocv3.ProcessingResponse
		switch r := req.GetRequest().(type) {
		case *extprocv3.ProcessingRequest_RequestHeaders:
			if pending != nil {
				return errors.New("request headers while a body is pending")
			}
			h := r.RequestHeaders
			resp, pending = s.handleHeaders(stream.Context(), attributes(req), headerMap(h), headerStatsOf(h), headerList(h), h.GetEndOfStream())
		case *extprocv3.ProcessingRequest_RequestBody:
			if pending == nil {
				// Asked for by no headers response: a bug in the Envoy
				// config. Fail the stream so Envoy denies.
				return errors.New("unexpected ext_proc body message")
			}
			resp, pending = s.signBody(stream.Context(), pending, r.RequestBody), nil
		default:
			// Not configured; answering anything else would be a bug in the
			// Envoy config. Fail the stream so Envoy denies.
			return errors.New("unexpected ext_proc message")
		}
		if err := stream.Send(resp); err != nil {
			return err
		}
	}
}

// headerStats is what the credential step needs to know about the request's
// headers beyond their first values.
type headerStats struct {
	// count is how many times each (lower-cased) name occurs.
	count map[string]int
	// valueBytes is the length of each name's values, summed.
	valueBytes map[string]int
	// bytes is the sum of every name's and value's length, as Envoy counts
	// against max_request_headers_kb.
	bytes int
	// contentLen is the (first) Content-Length value.
	contentLen string
}

func (st *headerStats) add(name, value string) {
	if st.count == nil {
		st.count, st.valueBytes = map[string]int{}, map[string]int{}
	}
	name = strings.ToLower(name)
	if name == "content-length" && st.count[name] == 0 {
		st.contentLen = value
	}
	st.count[name]++
	st.valueBytes[name] += len(value)
	st.bytes += len(name) + len(value)
}

func headerValue(kv *corev3.HeaderValue) string {
	if len(kv.GetRawValue()) > 0 {
		return string(kv.GetRawValue())
	}
	return kv.GetValue()
}

func headerStatsOf(h *extprocv3.HttpHeaders) headerStats {
	var st headerStats
	for _, kv := range h.GetHeaders().GetHeaders() {
		st.add(kv.GetKey(), headerValue(kv))
	}
	return st
}

// headerList is every header field in the order received, repeats kept.
func headerList(h *extprocv3.HttpHeaders) []sigv4.Header {
	var out []sigv4.Header
	for _, kv := range h.GetHeaders().GetHeaders() {
		out = append(out, sigv4.Header{Name: strings.ToLower(kv.GetKey()), Value: headerValue(kv)})
	}
	return out
}

// handle is handleHeaders for headers that each occur once, sorted by
// name, with a body to follow.
func (s *Server) handle(ctx context.Context, attrs map[string]string, hdrs map[string]string) *extprocv3.ProcessingResponse {
	var st headerStats
	var list []sigv4.Header
	for _, k := range slices.Sorted(maps.Keys(hdrs)) {
		st.add(k, hdrs[k])
		list = append(list, sigv4.Header{Name: k, Value: hdrs[k]})
	}
	resp, _ := s.handleHeaders(ctx, attrs, hdrs, st, list, false)
	return resp
}

func (s *Server) handleHeaders(ctx context.Context, attrs map[string]string, hdrs map[string]string, st headerStats, list []sigv4.Header, eos bool) (*extprocv3.ProcessingResponse, *pendingSign) {
	switch chain := attrs["xds.filter_chain_name"]; chain {
	case ChainConnect:
		return s.connect(ctx, attrs, hdrs), nil
	case ChainMITM, ChainCleartext:
		return s.request(ctx, chain, attrs, hdrs, st, list, eos)
	default:
		s.Log.Error("ext_proc called from an unknown filter chain; refusing", "chain", chain)
		return refuse(403, ReasonRequestMalformed), nil
	}
}

// connect is the CONNECT leg: tunnel steps 2 to 13, then the policy key
// once Envoy holds its table.
func (s *Server) connect(ctx context.Context, attrs, hdrs map[string]string) *extprocv3.ProcessingResponse {
	r := ConnectRequest{
		Method: hdrs[":method"], Protocol: hdrs[":protocol"], Authority: hdrs[":authority"],
		Path:     hdrs[":path"],
		PeerCert: attrs["filter_state['dev.boxe.peer_cert']"], Now: s.now(),
	}
	tunnelID := hdrs["x-request-id"]
	ok, ref := s.Auth.Authenticate(r)
	var table Table
	if ref == nil {
		table = NewTable(ok.Policy)
		wait := s.TableWait
		if wait == 0 {
			wait = tableWait
		}
		wctx, cancel := context.WithTimeout(ctx, wait)
		err := s.Tables.Ensure(wctx, table, ok.Policy)
		cancel()
		if err != nil {
			sbx := ok.Sandbox
			ref = &Refusal{Status: 503, Reason: ReasonPolicyUnknown, Detail: err.Error(), Sandbox: &sbx}
		}
	}
	if ref != nil {
		ev := s.Events.newEvent(StageConnect, "deny", ref.Reason)
		ev.TunnelID = tunnelID
		ev.Peer, ev.Sandbox = ref.Peer, ref.Sandbox
		ev.Destination = &EventDestination{Authority: guestName(r.Authority)}
		if port, ok := parseAuthority(r.Authority); ok {
			ev.Destination.Port = int(port)
		}
		s.Events.Emit(ev)
		s.Log.Info("CONNECT refused", "reason", ref.Reason, "status", ref.Status, "detail", ref.Detail, "tunnel_id", tunnelID,
			"method", r.Method, "protocol", r.Protocol, "path", r.Path)
		return refuse(ref.Status, ref.Reason)
	}
	s.Log.Debug("CONNECT accepted", "tunnel_id", tunnelID, "spiffe_id", ok.Sandbox.SPIFFEID, "policy", table.Key)
	// The accepted CONNECT is a decision too: the tunnel's identity and
	// dialed address, before any byte inside it is decided.
	ev := s.Events.newEvent(StageConnect, "allow", ReasonConnectAccepted)
	ev.TunnelID = tunnelID
	sbx := ok.Sandbox
	ev.Sandbox = &sbx
	ev.Destination = &EventDestination{Authority: guestName(r.Authority), Port: int(ok.Port)}
	s.Events.Emit(ev)
	sbxJSON, _ := json.Marshal(ok.Sandbox)
	return &extprocv3.ProcessingResponse{
		Response: &extprocv3.ProcessingResponse_RequestHeaders{RequestHeaders: &extprocv3.HeadersResponse{}},
		DynamicMetadata: egressMetadata(map[string]any{
			"identity":    ok.Identity,
			"sandbox":     string(sbxJSON),
			"policy":      table.Key,
			"dialed_port": portString(ok.Port),
		}),
	}
}

// request decides one HTTP request inside an inspected TLS connection
// (ChainMITM) or a cleartext one: its Host against the policy and, for TLS,
// against the server name.
func (s *Server) request(ctx context.Context, chain string, attrs, hdrs map[string]string, st headerStats, list []sigv4.Header, eos bool) (*extprocv3.ProcessingResponse, *pendingSign) {
	tls := chain == ChainMITM
	ev := s.Events.newEvent(StageRequest, "deny", ReasonRequestMalformed)
	ev.TunnelID = attrs["filter_state['dev.boxe.tunnel_id']"]
	ev.RequestID = hdrs["x-request-id"]
	authority := attrs["filter_state['dev.boxe.connect.authority']"]
	port, portOK := parsePort(attrs["filter_state['dev.boxe.connect.port']"])
	sni := strings.ToLower(attrs["connection.requested_server_name"])
	ev.Destination = &EventDestination{Authority: guestName(authority), Port: int(port), Transport: "cleartext"}
	if tls {
		ev.Destination.Transport = "tls"
		ev.Destination.SNI = guestName(sni)
	}
	var sbx EventSandbox
	if err := json.Unmarshal([]byte(attrs["filter_state['dev.boxe.sandbox']"]), &sbx); err == nil && sbx.SPIFFEID != "" {
		ev.Sandbox = &sbx
	}
	method, rawPath := hdrs[":method"], hdrs[":path"]
	path, query, _ := strings.Cut(rawPath, "?")
	path, _, _ = strings.Cut(path, "#")
	p, truncated := guestString(path, maxPath)
	ev.Request = &EventRequest{Method: guestName(method), Path: p, PathTruncated: truncated, QueryPresent: query != "" || strings.Contains(rawPath, "?")}
	if up := hdrs["upgrade"]; up != "" {
		ev.Request.Upgrade = guestName(strings.ToLower(up))
	}
	denyStatus := func(status int, reason Reason) *extprocv3.ProcessingResponse {
		ev.Reason = reason
		if ev.Verdict == "" {
			ev.Verdict = policy.Deny.String()
		}
		s.Events.Emit(ev)
		return refuse(status, reason)
	}
	deny := func(reason Reason) *extprocv3.ProcessingResponse { return denyStatus(403, reason) }

	host := hostOf(hdrs[":authority"])
	norm := strings.ToLower(strings.TrimSuffix(host, "."))
	ev.Destination.Host = guestName(norm)
	if method == "" || method == "CONNECT" || host == "" || !portOK {
		return deny(ReasonRequestMalformed), nil
	}
	pol, err := s.policyOf(ev.Sandbox, attrs["filter_state['dev.boxe.identity']"])
	if err != nil {
		s.Log.Info("request refused: policy unknown", "err", err, "tunnel_id", ev.TunnelID)
		return deny(ReasonPolicyUnknown), nil
	}
	leg := policy.LegCleartext
	if tls {
		leg = policy.LegTLS
	}
	d := pol.Decide(policy.Input{Leg: leg, Host: host, Port: port})
	ev.Verdict = d.Verdict.String()
	ev.setMode(d.Audit)
	if tls && norm != strings.TrimSuffix(sni, ".") {
		return deny(ReasonHostSNIMismatch), nil
	}
	switch {
	case d.Verdict == policy.Inspect:
	case d.Reason == policy.ReasonPolicyRejected:
		ev.setRule(d.Rule, true)
		return deny(ReasonPolicyRejected), nil
	case d.Reason == policy.ReasonInvalidHost || d.Reason == policy.ReasonNoServerName:
		return deny(ReasonRequestMalformed), nil
	default:
		// No rule, or the host is now a passthrough host: either way no
		// rule lets this request be inspected.
		return deny(ReasonNotCovered), nil
	}
	// The host is inspected; its rules' routes decide the request. The
	// event keeps the host verdict (Inspect) and names, on a route denial,
	// the first rule covering the host.
	rd := pol.DecideRequest(policy.Request{Input: policy.Input{Leg: leg, Host: host, Port: port}, Method: method, Path: rawPath})
	ev.setMode(rd.Audit)
	switch {
	case rd.WouldDeny && rd.Verdict == policy.Inspect && rd.Audit &&
		(rd.Reason == policy.ReasonNoMatchingRoute || rd.Reason == policy.ReasonPathNotCanonical):
		// Audit (D40): the request is allowed, and the event says what it
		// would have been denied for. Nothing a matched route grants, such
		// as a credential, applies to it.
		ev.Decision, ev.WouldDeny = "allow", true
		ev.Reason = ReasonRouteNotMatched
		if rd.Reason == policy.ReasonPathNotCanonical {
			ev.Reason = ReasonPathNotCanonical
		}
		ev.setRule(rd.Rule, false)
		s.Events.Emit(ev)
		return forwardAudited(norm, pol.IsIngressName(norm)), nil
	case rd.WouldDeny:
		// Any other would-deny shape is a bug in the engine: deny.
		s.Log.Error("request decision is an unexpected would-deny; refusing", "reason", rd.Reason, "tunnel_id", ev.TunnelID)
		return deny(ReasonNotCovered), nil
	case rd.Verdict == policy.Inspect:
	case rd.Reason == policy.ReasonPathNotCanonical:
		ev.setRule(rd.Rule, false)
		return deny(ReasonPathNotCanonical), nil
	case rd.Reason == policy.ReasonNoMatchingRoute:
		ev.setRule(rd.Rule, false)
		return deny(ReasonRouteNotMatched), nil
	default:
		// Decide said Inspect and DecideRequest disagrees on the host,
		// which one immutable Policy cannot do: deny.
		s.Log.Error("request decision disagrees with the host decision; refusing", "reason", rd.Reason, "tunnel_id", ev.TunnelID)
		return deny(ReasonNotCovered), nil
	}
	ev.setRule(rd.Rule, false)
	mutation := &extprocv3.HeaderMutation{RemoveHeaders: slices.Clone(stripGuestHeaders)}
	var pending *pendingSign
	ingressHost := pol.IsIngressName(norm)
	if c := rd.Credential; ingressHost && (c == nil || c.Type != policy.CredentialSandboxToken) {
		// The compiler reserves the ingress domain for sandboxToken rules
		// and "*" never matches it, so this cannot happen; never send a
		// request to boxe-ingress without the Sandbox's token.
		s.Log.Error("ingress hostname allowed without a sandboxToken credential; refusing", "host", ev.Destination.Host, "tunnel_id", ev.TunnelID)
		return deny(ReasonIngressTokenRequired), nil
	}
	if c := rd.Credential; c != nil && c.Type == policy.CredentialSandboxToken && !ingressHost {
		s.Log.Error("sandboxToken credential on a hostname outside the ingress domain; refusing", "host", ev.Destination.Host, "tunnel_id", ev.TunnelID)
		return deny(ReasonIngressTokenRequired), nil
	}
	// The credential of the rule that allowed the request (D19, D20), only
	// now that it is allowed.
	if c := rd.Credential; c != nil && !rd.WouldDeny {
		switch c.Type {
		case policy.CredentialSandboxToken:
			ev.Credential = &EventCredential{Type: c.Type.String(), Header: policy.SandboxTokenHeader, Audience: c.Audience}
			set, status, reason := s.sandboxToken(ctx, c, ev, norm, pol.Install().IngressDomain, st)
			if status != 0 {
				return denyStatus(status, reason), nil
			}
			mutation.SetHeaders = []*corev3.HeaderValueOption{set}
		case policy.CredentialAWSSigV4:
			ev.Credential = &EventCredential{Type: c.Type.String(), CredentialURI: c.URI, Provider: ProviderOf(c.URI)}
			// Signing is the last mutation: the signature covers the
			// request as it leaves, with x-request-id (the only other
			// change) already gone.
			m, p, status, reason := s.awsSigV4(ctx, c, ev, sigv4Request(hdrs, list), eos, st)
			if status != 0 {
				return denyStatus(status, reason), nil
			}
			if m != nil {
				signMutation(m, mutation)
			}
			pending = p
		default:
			ev.Credential = eventReplaceHeaders(c)
			set, status, reason := s.replaceHeaders(ctx, c, ev, st)
			if status != 0 {
				return denyStatus(status, reason), nil
			}
			mutation.SetHeaders = set
		}
	}
	resp := &extprocv3.ProcessingResponse{
		// The route matches on dev.boxe.egress:host, so it must be
		// recomputed now that the metadata is set. Envoy clears the route
		// cache only for a response that mutates headers; removing Envoy's
		// own x-request-id (generated for this request, never the Guest's)
		// is that mutation, and keeps it from the upstream.
		Response: &extprocv3.ProcessingResponse_RequestHeaders{RequestHeaders: &extprocv3.HeadersResponse{
			Response: &extprocv3.CommonResponse{
				ClearRouteCache: true,
				HeaderMutation:  mutation,
			},
		}},
		DynamicMetadata: forwardMetadata(norm, ingressHost),
	}
	if pending != nil {
		// The body is signed when it arrives (signBody), which also writes
		// the event.
		resp.ModeOverride = bufferedBodyMode
		// Fail closed should Envoy not honour the override: the Guest's
		// signature does not leave with the headers.
		mutation.RemoveHeaders = append(mutation.RemoveHeaders, "authorization", "x-amz-date", "x-amz-security-token")
		return resp, pending
	}
	ev.Decision, ev.Reason = "allow", ReasonRuleMatched
	s.Events.Emit(ev)
	return resp, nil
}

// eventReplaceHeaders is a replaceHeaders effect as the event names it:
// each entry's URI and provider, or its token's audience and lifetime.
func eventReplaceHeaders(c *policy.Credential) *EventCredential {
	ec := &EventCredential{Type: c.Type.String(), Headers: map[string]*EventHeader{}}
	for _, h := range c.Headers {
		if h.IsJWT() {
			ec.Headers[h.Header] = &EventHeader{Audience: h.JWTAudience, ExpirationSeconds: h.JWTExpirationSeconds}
		} else {
			ec.Headers[h.Header] = &EventHeader{CredentialURI: h.URI, Provider: ProviderOf(h.URI)}
		}
	}
	return ec
}

// replaceHeaders applies a replaceHeaders effect to an allowed request (D92,
// docs/dev/architecture.md section 8). In order, each step before the next:
//
//  1. every entry whose header the request carries more than once refuses
//     the request (HEADER_REPEATED, D54), before any fetch;
//  2. entries whose header the request does not carry are skipped: nothing
//     to replace, so no Placeholder, no injection and no fetch;
//  3. each present entry, in header order, gets its credential: a
//     credentialUri from the provider its host names (an unregistered host
//     is credential_provider_unknown, a provider that does not serve
//     FetchSecret credential_refused, both without a call), the value
//     re-checked with CheckValue; a sandboxJwt from the token cache or
//     boxe-identity. The first failure refuses the request; later entries
//     are not fetched;
//  4. the request's headers, every value replaced, must stay within
//     Envoy's limit (HEADER_TOO_LARGE).
//
// It returns the headers to overwrite (none for a request that carries no
// entry's header, which is forwarded as it is), or a non-zero status and the
// reason to refuse with, after which the request is never forwarded. The
// Guest's values are never read, and no credential is logged, counted or
// put in the event.
func (s *Server) replaceHeaders(ctx context.Context, c *policy.Credential, ev *Event, st headerStats) ([]*corev3.HeaderValueOption, int, Reason) {
	for _, h := range c.Headers {
		if st.count[h.Header] > 1 {
			// Which of several values an upstream reads is its choice;
			// refuse rather than depend on how Envoy overwrites a repeated
			// header.
			ev.Credential.Headers[h.Header].Failure = failureHeaderRepeated
			ev.Credential.Failure = failureHeaderRepeated
			s.CredentialMetrics.count(failureHeaderRepeated)
			return nil, 403, ReasonCredentialRefused
		}
	}
	var set []*corev3.HeaderValueOption
	total := st.bytes
	for _, h := range c.Headers {
		if st.count[h.Header] == 0 {
			continue
		}
		eh := ev.Credential.Headers[h.Header]
		var value []byte
		var code int
		var reason Reason
		if h.IsJWT() {
			value, code, reason = s.sandboxJWT(ctx, h, ev, eh)
		} else {
			value, code, reason = s.fetchSecret(ctx, h, ev, eh)
		}
		if code != 0 {
			return nil, code, reason
		}
		// The Guest's value is replaced: only its length is used, to keep
		// the request within Envoy's header limit.
		total += len(h.Prefix) + len(value) - st.valueBytes[h.Header]
		raw := make([]byte, 0, len(h.Prefix)+len(value))
		raw = append(append(raw, h.Prefix...), value...)
		set = append(set, &corev3.HeaderValueOption{
			Header:       &corev3.HeaderValue{Key: h.Header, RawValue: raw},
			AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD,
		})
		eh.Injected = true
	}
	if total > MaxRequestHeaderBytes {
		ev.Credential.Failure = failureHeaderTooLarge
		for _, eh := range ev.Credential.Headers {
			if eh.Injected {
				eh.Injected, eh.Failure = false, failureHeaderTooLarge
			}
		}
		s.CredentialMetrics.count(failureHeaderTooLarge)
		s.Log.Info("credentials not applied: request headers would exceed Envoy's limit; request refused",
			"credential", c.String(), "tunnel_id", ev.TunnelID, "request_id", ev.RequestID)
		return nil, 403, ReasonCredentialRefused
	}
	if len(set) > 0 {
		ev.Credential.Injected = true
	}
	return set, 0, ""
}

// fetchSecret is one credentialUri entry: one FetchSecret call to the
// provider the URI names, the value re-checked before it is written.
func (s *Server) fetchSecret(ctx context.Context, h policy.HeaderEffect, ev *Event, eh *EventHeader) ([]byte, int, Reason) {
	sbx := ""
	if ev.Sandbox != nil {
		sbx = ev.Sandbox.SPIFFEID
	}
	var value []byte
	var err error
	if s.Credentials == nil {
		err = errNoProvider
	} else {
		start := time.Now()
		value, err = s.Credentials.Fetch(ctx, h.URI, sbx)
		if !errors.Is(err, errProviderUnknown) && !errors.Is(err, errProviderRPC) {
			outcome := "ok"
			if err != nil {
				outcome = strconv.Itoa(credprovider.HTTPStatus(err))
			}
			s.CredentialMetrics.observe(outcome, time.Since(start))
		}
	}
	if err == nil {
		// The provider checks the value (D13); so does the gateway, which
		// writes it into a header. Never trimmed.
		if r := credprovider.CheckValue(value); r != nil {
			err = r.Status(h.URI)
		}
	}
	if err != nil {
		failure := failureOf(err)
		eh.Failure, ev.Credential.Failure = failure, failure
		s.CredentialMetrics.count(failure)
		code, reason := refusalOf(err)
		level := slog.LevelInfo
		if failure == credproviderv1.FailureReason_CALLER_NOT_EGRESS_GATEWAY.String() || failure == failureProviderNotConfig || failure == failureProviderNotRegistr {
			// A deployment fault, or a policy naming a provider the
			// install does not have: not a fact about this request alone.
			level = slog.LevelError
		}
		// The URI and the reason only: never the value, and not the error
		// text either, which a provider other than ours might fill.
		s.Log.Log(ctx, level, "credential not applied; request refused", "failure", failure, "grpc_code", grpcCode(err).String(),
			"credential_uri", h.URI, "header", h.Header, "status", code, "tunnel_id", ev.TunnelID, "request_id", ev.RequestID)
		return nil, code, reason
	}
	s.CredentialMetrics.count("ok")
	return value, 0, ""
}

// forwardAudited lets an Audit would-deny request through to host, as the
// allow path does, and adds nothing else: no credential is injected on a
// request no route allowed.
func forwardAudited(norm string, ingressHost bool) *extprocv3.ProcessingResponse {
	return &extprocv3.ProcessingResponse{
		Response: &extprocv3.ProcessingResponse_RequestHeaders{RequestHeaders: &extprocv3.HeadersResponse{
			Response: &extprocv3.CommonResponse{
				ClearRouteCache: true,
				HeaderMutation:  &extprocv3.HeaderMutation{RemoveHeaders: slices.Clone(stripGuestHeaders)},
			},
		}},
		DynamicMetadata: forwardMetadata(norm, ingressHost),
	}
}

// forwardMetadata is an allowed request's dynamic metadata: the host to
// dial and, for an ingress hostname, ingress, which routes it to the
// Ingress Gateway (cluster egress_ingress) instead of the forward proxy.
func forwardMetadata(norm string, ingressHost bool) *structpb.Struct {
	m := map[string]any{"host": norm}
	if ingressHost {
		m["ingress"] = true
	}
	return egressMetadata(m)
}

// policyOf is the live effective policy of the tunnel's Sandbox: the same
// pod (by UID) still bound to the same Sandbox. Policy changes apply to new
// requests on open tunnels.
func (s *Server) policyOf(sbx *EventSandbox, identity string) (*policy.Policy, error) {
	_, sandboxUID, podUID, ok := splitIdentityKey(identity)
	if !ok || sbx == nil {
		return nil, errors.New("tunnel carries no identity")
	}
	c := s.Auth.Cluster
	if err := c.Ready(); err != nil {
		return nil, err
	}
	pod, ok := c.PodByUID(podUID)
	if !ok || pod.DeletionTimestamp != nil {
		return nil, errors.New("the tunnel's pod is gone")
	}
	sb, ok := c.Sandbox(pod.Namespace, pod.Name)
	if !ok || string(sb.UID) != sandboxUID {
		return nil, errors.New("the tunnel's Sandbox is gone")
	}
	b := sandboxbinding.Compute(pod, sb, s.Auth.TrustDomain)
	if !b.State.HasIdentity() || b.SPIFFEID != sbx.SPIFFEID {
		return nil, errors.New("the tunnel's Sandbox no longer has its identity")
	}
	return s.Auth.Policies.Policy(b.Namespace, b.SelectionLabels)
}

// hostOf is the host part of a Host or :authority: no port, IPv6 brackets
// kept for policy's IP literal parsing.
func hostOf(authority string) string {
	if h, _, err := net.SplitHostPort(authority); err == nil {
		if strings.Contains(h, ":") {
			return "[" + h + "]"
		}
		return h
	}
	return authority
}

func parsePort(s string) (uint16, bool) {
	n, err := strconv.ParseUint(s, 10, 16)
	return uint16(n), err == nil && n > 0
}

func refuse(status int, reason Reason) *extprocv3.ProcessingResponse {
	set := []*corev3.HeaderValueOption{{
		Header:       &corev3.HeaderValue{Key: DenyReasonHeader, RawValue: []byte(reason)},
		AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD,
	}}
	if status == 429 {
		// The D67 limit refills one new hostname per 1/rate seconds.
		set = append(set, &corev3.HeaderValueOption{
			Header:       &corev3.HeaderValue{Key: "retry-after", RawValue: []byte(retryAfter)},
			AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD,
		})
	}
	return &extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_ImmediateResponse{
		ImmediateResponse: &extprocv3.ImmediateResponse{
			Status:  &typev3.HttpStatus{Code: typev3.StatusCode(status)},
			Headers: &extprocv3.HeaderMutation{SetHeaders: set},
			Details: deniedDetails,
		},
	}}
}

// DECISION(P4.6): the D67 refusal is 429, not 503 (docs/dev/architecture.md
// section 8, "Sandbox Tokens as credentials").
// retryAfter is the Retry-After of an ingress_rate_limited refusal, the
// default limit's refill interval.
const retryAfter = "10"

func egressMetadata(fields map[string]any) *structpb.Struct {
	inner, err := structpb.NewStruct(fields)
	if err != nil {
		panic(err)
	}
	return &structpb.Struct{Fields: map[string]*structpb.Value{MetadataNamespace: structpb.NewStructValue(inner)}}
}

// attributes flattens the request attributes (keyed by filter name, then by
// attribute) into one map of strings.
func attributes(req *extprocv3.ProcessingRequest) map[string]string {
	out := map[string]string{}
	for _, st := range req.GetAttributes() {
		for k, v := range st.GetFields() {
			switch x := v.GetKind().(type) {
			case *structpb.Value_StringValue:
				out[k] = x.StringValue
			case *structpb.Value_NumberValue:
				out[k] = strconv.FormatFloat(x.NumberValue, 'f', -1, 64)
			}
		}
	}
	return out
}

// headerMap lower-cases header names; a repeated header keeps its first
// value (pseudo-headers are never repeated).
func headerMap(h *extprocv3.HttpHeaders) map[string]string {
	out := map[string]string{}
	for _, kv := range h.GetHeaders().GetHeaders() {
		v := kv.GetValue()
		if len(kv.GetRawValue()) > 0 {
			v = string(kv.GetRawValue())
		}
		k := strings.ToLower(kv.GetKey())
		if _, seen := out[k]; !seen {
			out[k] = v
		}
	}
	return out
}
