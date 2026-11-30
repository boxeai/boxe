package ingress

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/samueltorres/boxe/internal/ingresspolicy"
	"github.com/samueltorres/boxe/internal/personauth"
	"github.com/samueltorres/boxe/internal/policyschema"
	"github.com/samueltorres/boxe/internal/sandboxport"
	"github.com/samueltorres/boxe/internal/sandboxtoken"
)

// MetadataNamespace is the dynamic-metadata namespace Envoy accepts from the
// ext_proc (metadata_options.receiving_namespaces). The route to the
// delivery leg matches only when its key "node" is present, so a request
// the ext_proc did not allow has no route.
const MetadataNamespace = "dev.boxe.ingress"

// Envoy request attributes the ext_proc reads.
const (
	AttrSNI      = "connection.requested_server_name"
	AttrPeerCert = "filter_state['dev.boxe.ingress.peer_cert']"
)

// deniedDetails is the response-code detail of every refusal, so Envoy's
// access log can tell a refusal from its own ext_proc_error_* failures.
const deniedDetails = "boxe_denied"

// HeaderAuthorization and HeaderCookie are the request headers a Person's
// credential travels in (P4.5).
const (
	HeaderAuthorization = "authorization"
	HeaderCookie        = "cookie"
)

// Server is the Ingress Gateway's ext_proc: one gRPC stream per Caller
// request, request headers only. It authenticates the Caller, resolves the
// target from the hostname, decides with ingresspolicy.Decide and, on
// allow, rewrites the identity headers and hands Envoy the delivery target
// (docs/dev/contracts/ingress-gateway.md). Every refusal is an immediate
// response: no node is contacted.
type Server struct {
	extprocv3.UnimplementedExternalProcessorServer
	TrustDomain string
	// Domain is the ingress domain.
	Domain string
	// Issuer and Audience are what a Sandbox Token must carry.
	Issuer, Audience string
	Cluster          Cluster
	Policies         Policies
	// Roots is the component trust bundle (Service Callers).
	Roots func() *x509.CertPool
	// Keys are the token issuer's keys, nil until loaded; UnknownKey asks
	// for a refetch.
	Keys       func() map[string]*rsa.PublicKey
	UnknownKey func()
	// People authenticates People and runs the browser login (P4.5). nil
	// when no issuer is configured: a request with no certificate and no
	// Sandbox Token is then refused as unauthenticated, and Authorization
	// and Cookie are never the gateway's.
	People *personauth.Authenticator
	Events *Events
	Log    *slog.Logger
	Now    func() time.Time
}

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Process answers the request headers and nothing else: every other
// processing mode is off.
func (s *Server) Process(stream extprocv3.ExternalProcessor_ProcessServer) error {
	for {
		req, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		h, ok := req.GetRequest().(*extprocv3.ProcessingRequest_RequestHeaders)
		if !ok {
			return errors.New("unexpected ext_proc message")
		}
		if err := stream.Send(s.Handle(attributes(req), headerValues(h.RequestHeaders))); err != nil {
			return err
		}
	}
}

// refusal statuses.
var statusOf = map[Reason]int{
	ReasonRequestMalformed:         400,
	ReasonHostSNIMismatch:          421,
	ReasonHostUnknown:              404,
	ReasonCallerUnauthenticated:    401,
	ReasonCallerAmbiguous:          401,
	ReasonCertificateInvalid:       401,
	ReasonTokenInvalid:             401,
	ReasonTokenExpired:             401,
	ReasonTokenWrongAudience:       401,
	ReasonTokenKeysUnavailable:     503,
	ReasonCallerSandboxNotFound:    403,
	ReasonCallerSandboxUIDMismatch: 403,
	ReasonCallerSandboxNoIdentity:  403,
	ReasonIdentityStateUnknown:     503,
	ReasonSandboxNotFound:          403,
	ReasonSandboxNotClaimed:        403,
	ReasonBindingAmbiguous:         403,
	ReasonPodNotActive:             403,
	ReasonPolicyUnknown:            503,
	ReasonNoIngressPolicy:          403,
	ReasonCallerNotAllowed:         403,
	ReasonIngressPolicyInvalid:     403,
	ReasonIngressPolicyUntrusted:   403,
	ReasonPortNotExposed:           403,
	ReasonSandboxUnreachable:       503,
	ReasonLoginRequired:            302,
	ReasonLoginCallback:            302,
	ReasonSessionStarted:           302,
	ReasonLoginFailed:              401,
	ReasonSessionInvalid:           401,
	ReasonSessionExpired:           401,
	ReasonPersonTokenInvalid:       401,
	ReasonPersonTokenExpired:       401,
	ReasonPersonTokenWrongAudience: 401,
	ReasonOIDCUnavailable:          503,
}

// WireNotAllowed is the one reason a Caller is told for every refusal
// between its authentication and its admission (D66): whether the hostname
// names a live Sandbox, whether that Sandbox has an identity, and whether a
// policy exists or admits the Caller are not distinguishable on the wire.
// The decision event, log line and metrics keep the precise Reason.
const WireNotAllowed = "not_allowed"

// notAllowed are the reasons sent to the Caller as WireNotAllowed.
var notAllowed = map[Reason]bool{
	ReasonSandboxNotFound: true, ReasonSandboxNotClaimed: true, ReasonBindingAmbiguous: true, ReasonPodNotActive: true,
	ReasonNoIngressPolicy: true, ReasonCallerNotAllowed: true, ReasonIngressPolicyInvalid: true,
	ReasonIngressPolicyUntrusted: true,
}

// WireReason is the reason a refusal carries in boxe-deny-reason and its
// body: r itself, except WireNotAllowed for the pre-admission target and
// policy refusals (D66).
func WireReason(r Reason) string {
	if notAllowed[r] {
		return WireNotAllowed
	}
	return string(r)
}

// Status is the HTTP status of a refusal.
func Status(r Reason) int {
	if s, ok := statusOf[r]; ok {
		return s
	}
	return 403
}

// Handle decides one request. attrs are Envoy's request attributes, hdrs
// the request headers by lower-case name.
func (s *Server) Handle(attrs map[string]string, hdrs map[string][]string) *extprocv3.ProcessingResponse {
	ev := s.Events.newEvent("deny", "")
	ev.RequestID = first(hdrs, HeaderRequestID)
	sni := strings.ToLower(attrs[AttrSNI])
	method, rawPath, authority := first(hdrs, ":method"), first(hdrs, ":path"), first(hdrs, ":authority")
	path, query, _ := strings.Cut(rawPath, "?")
	p, truncated := guestString(path, maxPath)
	ev.Request = &EventRequest{Method: guestName(method), Path: p, PathTruncated: truncated, QueryPresent: query != "" || strings.Contains(rawPath, "?")}
	host := strings.ToLower(hostOf(authority))
	ev.Destination = &EventDestination{Host: guestName(host), SNI: guestName(sni)}
	// creatorView: the Caller is a Person whose derived username equals
	// the resolved target's creator stamp (D66): only it is told the
	// precise pre-admission reason.
	creatorView := false
	deny := func(r Reason, detail string) *extprocv3.ProcessingResponse {
		ev.Decision, ev.Reason = "deny", r
		s.Events.Emit(ev)
		if s.Log != nil {
			s.Log.Info("ingress request refused", "reason", r, "detail", detail, "request_id", ev.RequestID,
				"host", ev.Destination.Host)
		}
		wire := WireReason(r)
		if creatorView && notAllowed[r] {
			wire = string(r)
		}
		var extra [][2]string
		if s.People != nil && Status(r) == 401 {
			extra = append(extra, [2]string{"www-authenticate", `Bearer realm="boxe"`})
		}
		return refuse(Status(r), wire, extra...)
	}
	// answer is a response the gateway gives itself on the login path.
	//
	// DECISION(P4.5): its event has decision deny (nothing was forwarded)
	// with its own reason (login_required, login_callback,
	// session_started), so allow keeps meaning "delivered to a Guest".
	answer := func(r Reason, rep personauth.Reply, detail string) *extprocv3.ProcessingResponse {
		ev.Decision, ev.Reason = "deny", r
		s.Events.Emit(ev)
		if s.Log != nil {
			s.Log.Debug("ingress login step", "reason", r, "detail", detail, "request_id", ev.RequestID, "host", ev.Destination.Host)
		}
		return reply(rep, r)
	}

	// 1. The request itself.
	if method == "" || method == "CONNECT" || authority == "" || len(hdrs[":authority"]) != 1 {
		return deny(ReasonRequestMalformed, "method or authority")
	}
	if host != sni {
		return deny(ReasonHostSNIMismatch, "")
	}

	// 1b. The gateway's own login endpoints (P4.5): the callback on the
	// login host, and the landing path on any ingress hostname. Both are
	// answered by the gateway before anything about a target is looked up.
	if s.People != nil {
		if host == s.People.LoginHost() {
			if method != "GET" || path != personauth.CallbackPath {
				return deny(ReasonHostUnknown, "login host")
			}
			q, _ := url.ParseQuery(query)
			rep, p, err := s.People.Callback(context.Background(), q)
			switch {
			case errors.Is(err, personauth.ErrUnavailable):
				return deny(ReasonOIDCUnavailable, err.Error())
			case err != nil:
				return deny(ReasonLoginFailed, err.Error())
			}
			if c, ok := PersonCaller(p); ok {
				ev.Caller = c.Event
			}
			return answer(ReasonLoginCallback, rep, "")
		}
		if path == personauth.LandingPath {
			if method != "GET" {
				return deny(ReasonLoginFailed, "landing: method")
			}
			q, _ := url.ParseQuery(query)
			_, logins, _, _ := personauth.Cookies(hdrs[HeaderCookie])
			login := ""
			if len(logins) == 1 {
				login = logins[0]
			}
			rep, p, err := s.People.Landing(host, q, login)
			if err != nil {
				return deny(ReasonLoginFailed, err.Error())
			}
			if c, ok := PersonCaller(p); ok {
				ev.Caller = c.Event
			}
			return answer(ReasonSessionStarted, rep, "")
		}
	}

	// 2. The Caller, before anything about the target is looked up, so an
	// unauthenticated Caller learns nothing about Sandboxes or ports.
	caller, r, detail, login := s.authenticate(attrs, hdrs, host, method, rawPath, ev)
	if login != nil {
		return answer(ReasonLoginRequired, *login, detail)
	}
	if r != "" {
		return deny(r, detail)
	}
	ev.Caller = caller.Event

	// 3. The target.
	h, err := ParseHost(host, s.Domain)
	if err != nil {
		return deny(ReasonHostUnknown, "")
	}
	ev.Destination.Port = int(h.Port)
	// Both caches before the target is looked up (D66): a 503 never depends
	// on whether the target exists.
	if err := s.Cluster.Ready(); err != nil {
		return deny(ReasonIdentityStateUnknown, err.Error())
	}
	// An IngressPolicy cache that cannot be read is policy_unknown here. One
	// that can be read but is not shown to be decoded under the CRD's
	// current schema (P5.7) refuses at step 8 instead, as
	// ingress_policy_untrusted, so that the Caller gets D66's one answer.
	policyErr := s.Policies.PoliciesReady()
	if policyErr != nil && !errors.Is(policyErr, policyschema.ErrUntrusted) {
		return deny(ReasonPolicyUnknown, policyErr.Error())
	}
	// From here to admission every refusal is WireNotAllowed to the Caller
	// (D66), and each path only reads the in-memory caches: none does I/O
	// another does not.
	t, r := ResolveTarget(s.Cluster, h, s.TrustDomain)
	if r != "" {
		return deny(r, "")
	}
	ev.Sandbox = eventSandbox(t.Binding)
	if p := caller.Policy.Person; p != nil && p.Username != "" && p.Username == t.Creator {
		creatorView = true
	}

	// 4. The Ingress Rules, only from a trusted IngressPolicy cache.
	//
	// DECISION(P5.7): an untrusted cache refuses every decision with the
	// one answer before admission (403 not_allowed, D66), event reason
	// ingress_policy_untrusted; the creator of the target, like for the
	// other step-8 reasons, is told the precise reason. A cache that
	// stops being readable between step 6 and here is refused the same way,
	// never with a 503 that would depend on the target existing.
	if policyErr != nil {
		return deny(ReasonIngressPolicyUntrusted, policyErr.Error())
	}
	policies, err := s.Policies.Policies(h.Namespace)
	if err != nil {
		return deny(ReasonIngressPolicyUntrusted, err.Error())
	}
	d := ingresspolicy.Decide(ingresspolicy.Input{
		Policies: policies,
		Target: ingresspolicy.Target{Namespace: t.Binding.Namespace, Name: t.Binding.SandboxName,
			UID: string(t.Binding.SandboxUID), Labels: t.Binding.SelectionLabels, Creator: t.Creator},
		Port: h.Port, Caller: caller.Policy,
	})
	switch {
	case d.Allowed && d.Reason == ingresspolicy.ReasonAllowed && d.Rule != nil:
	case d.Reason == ingresspolicy.ReasonNoPolicy:
		return deny(ReasonNoIngressPolicy, "")
	case d.Reason == ingresspolicy.ReasonNoMatchingRule:
		return deny(ReasonCallerNotAllowed, "")
	case d.Reason == ingresspolicy.ReasonPolicyInvalid:
		return deny(ReasonIngressPolicyInvalid, "")
	default:
		return deny(ReasonRequestMalformed, "engine: "+string(d.Reason))
	}
	ev.setRule(d.Rule)

	// DECISION(P4.4): the known-port check runs after the engine, not
	// before it, so a port's existence is told only to Callers the rules
	// admit to that port; both orders deny the same requests.
	//
	// 5. The known-port rule (D26), after the Caller is authenticated and
	// allowed, so it reveals nothing to anyone the rules do not admit: an
	// undeclared port is refused even when a rule names it.
	if !sandboxport.Exposes(t.Pod, h.Port) {
		return deny(ReasonPortNotExposed, "")
	}

	// 6. Where to deliver.
	node, ok := s.Cluster.NodeAddress(t.Binding.NodeName)
	if t.Binding.NodeName == "" || !ok {
		return deny(ReasonSandboxUnreachable, "no node address for "+t.Binding.NodeName)
	}
	ev.Decision, ev.Reason, ev.Node = "allow", ReasonRuleMatched, t.Binding.NodeName
	// The allow event is written once the delivery's outcome is known, with
	// the node's delivery_id (deliverylog.go): Envoy carries it to the
	// delivery leg and logs it there.
	evJSON, err := json.Marshal(ev)
	if err != nil {
		return deny(ReasonRequestMalformed, "event: "+err.Error())
	}
	var remove []string
	for name := range hdrs {
		if !strings.HasPrefix(name, ":") && Stripped(name) {
			remove = append(remove, name)
		}
	}
	set := []*corev3.HeaderValueOption{{
		Header:       &corev3.HeaderValue{Key: HeaderCaller, RawValue: []byte(caller.Header)},
		AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD,
	}}
	// A Person's own credential never reaches the Guest, where it could be
	// replayed (to another Sandbox, or to the API server for a bearer
	// token): the bearer token it authenticated with, and the gateway's
	// cookies. Every other Authorization and Cookie passes unchanged (D61).
	if caller.stripAuthorization {
		remove = append(remove, HeaderAuthorization)
	}
	if s.People != nil {
		if _, _, rest, found := personauth.Cookies(hdrs[HeaderCookie]); found {
			if rest == "" {
				remove = append(remove, HeaderCookie)
			} else {
				set = append(set, &corev3.HeaderValueOption{
					Header:       &corev3.HeaderValue{Key: HeaderCookie, RawValue: []byte(rest)},
					AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD,
				})
			}
		}
	}
	sort.Strings(remove)
	if s.Log != nil {
		s.Log.Debug("ingress request allowed", "request_id", ev.RequestID, "caller", caller.Event.SPIFFEID+caller.Event.Username,
			"target", t.Binding.SPIFFEID, "port", h.Port, "rule", d.Rule.String())
	}
	return &extprocv3.ProcessingResponse{
		Response: &extprocv3.ProcessingResponse_RequestHeaders{RequestHeaders: &extprocv3.HeadersResponse{
			Response: &extprocv3.CommonResponse{
				ClearRouteCache: true,
				HeaderMutation: &extprocv3.HeaderMutation{
					RemoveHeaders: remove,
					SetHeaders:    set,
				},
			},
		}},
		DynamicMetadata: ingressMetadata(map[string]any{
			"node":         node.String(),
			"authority":    string(t.Binding.PodUID) + ":" + strconv.Itoa(int(h.Port)),
			"namespace":    t.Binding.Namespace,
			"sandbox_name": t.Binding.SandboxName,
			"sandbox_uid":  string(t.Binding.SandboxUID),
			"event":        string(evJSON),
		}),
	}
}

// DECISION(P4.4): a request with two credentials (a client certificate and
// a Sandbox Token) is refused, not resolved by precedence. Options: refuse
// (chosen; fails closed); prefer the token (P4.6 may want the Egress Gateway
// to present its own certificate as well, which would then need this
// revisited).
//
// authenticate builds the Caller from exactly one credential (D61). The
// gateway's credentials are a client certificate (Service), a Sandbox
// Token (Sandbox), its own session cookie (Person, P4.5), and a bearer
// token (Person), the last only when none of the others is present: with
// one of them, Authorization belongs to the Caller's application and passes
// unchanged, as does every Cookie but the gateway's. Two of the first
// three are refused (caller_ambiguous), never resolved by precedence.
//
// With People configured and no credential, a browser navigation (GET or
// HEAD accepting text/html) gets login (a redirect to the issuer) instead
// of a refusal; so does one whose session cookie is invalid or expired.
func (s *Server) authenticate(attrs map[string]string, hdrs map[string][]string, host, method, rawPath string, ev *Event) (*Caller, Reason, string, *personauth.Reply) {
	tokens := hdrs[HeaderSandboxToken]
	cert, peer, certErr := ParsePeerCert(attrs[AttrPeerCert])
	hasCert := cert != nil || peer != nil || certErr != nil
	var sessions []string
	if s.People != nil {
		sessions, _, _, _ = personauth.Cookies(hdrs[HeaderCookie])
	}
	var present []string
	if hasCert {
		present = append(present, "a client certificate")
	}
	if len(tokens) > 0 {
		present = append(present, "a Sandbox Token")
	}
	if len(sessions) > 0 {
		present = append(present, "a session cookie")
	}
	if len(present) > 1 {
		return nil, ReasonCallerAmbiguous, strings.Join(present, " and "), nil
	}
	switch {
	case hasCert:
		ev.Peer = peer
		if certErr != nil {
			return nil, ReasonCertificateInvalid, certErr.Error(), nil
		}
		var roots *x509.CertPool
		if s.Roots != nil {
			roots = s.Roots()
		}
		id, err := AuthenticateService(cert, roots, s.TrustDomain, s.now())
		if err != nil {
			return nil, ReasonCertificateInvalid, err.Error(), nil
		}
		ev.Peer = nil
		return ServiceCaller(id), "", "", nil
	case len(tokens) > 0:
		if len(tokens) != 1 {
			return nil, ReasonTokenInvalid, "more than one Sandbox Token", nil
		}
		var keys map[string]*rsa.PublicKey
		if s.Keys != nil {
			keys = s.Keys()
		}
		if len(keys) == 0 {
			return nil, ReasonTokenKeysUnavailable, "the issuer's keys are not loaded", nil
		}
		sub, r, err := VerifyToken(tokens[0], keys, s.Issuer, s.Audience, s.TrustDomain, s.now())
		if r != "" {
			if errors.Is(err, sandboxtoken.ErrUnknownKey) && s.UnknownKey != nil {
				s.UnknownKey()
			}
			return nil, r, err.Error(), nil
		}
		if err := s.Cluster.Ready(); err != nil {
			return nil, ReasonIdentityStateUnknown, err.Error(), nil
		}
		b, r := ResolveSandboxCaller(s.Cluster, sub, s.TrustDomain)
		if r != "" {
			return nil, r, sub.SPIFFEID, nil
		}
		return SandboxCaller(b), "", "", nil
	case len(sessions) > 0:
		if len(sessions) != 1 {
			return nil, ReasonSessionInvalid, "more than one session cookie", nil
		}
		p, err := s.People.Session(host, sessions[0])
		if err != nil {
			r := ReasonSessionInvalid
			if errors.Is(err, personauth.ErrSessionExpired) {
				r = ReasonSessionExpired
			}
			if browser(method, hdrs) && s.People.Ready() {
				// The new login's landing replaces the stale cookie (one
				// Set-Cookie per answer: see personauth.Landing).
				if rep, lerr := s.People.Login(host, rawPath); lerr == nil {
					return nil, "", string(r) + ": " + err.Error(), &rep
				}
			}
			return nil, r, err.Error(), nil
		}
		c, ok := PersonCaller(p)
		if !ok {
			return nil, ReasonSessionInvalid, "issuer or subject not printable ASCII", nil
		}
		return c, "", "", nil
	}
	if s.People != nil {
		if auth := hdrs[HeaderAuthorization]; len(auth) > 0 {
			scheme, tok, _ := strings.Cut(auth[0], " ")
			if strings.EqualFold(scheme, "Bearer") || len(auth) > 1 {
				if len(auth) != 1 {
					return nil, ReasonPersonTokenInvalid, "more than one Authorization header", nil
				}
				p, err := s.People.Bearer(context.Background(), strings.TrimSpace(tok))
				switch {
				case errors.Is(err, personauth.ErrUnavailable):
					return nil, ReasonOIDCUnavailable, err.Error(), nil
				case errors.Is(err, personauth.ErrTokenExpired):
					return nil, ReasonPersonTokenExpired, err.Error(), nil
				case errors.Is(err, personauth.ErrTokenAudience):
					return nil, ReasonPersonTokenWrongAudience, err.Error(), nil
				case err != nil:
					return nil, ReasonPersonTokenInvalid, err.Error(), nil
				}
				c, ok := PersonCaller(p)
				if !ok {
					return nil, ReasonPersonTokenInvalid, "issuer or subject not printable ASCII", nil
				}
				c.stripAuthorization = true
				return c, "", "", nil
			}
		}
		// DECISION(P4.5): only a browser navigation (GET or HEAD accepting
		// text/html) is redirected to login; anything else without a
		// credential is 401, so a CLI or a script is never handed an HTML
		// login and a POST is never replayed after one.
		if browser(method, hdrs) {
			rep, err := s.People.Login(host, rawPath)
			if err != nil {
				return nil, ReasonOIDCUnavailable, err.Error(), nil
			}
			return nil, "", "no credential", &rep
		}
	}
	return nil, ReasonCallerUnauthenticated, "no credential", nil
}

// browser reports whether a request is a browser's navigation, which is
// sent to login rather than refused: GET or HEAD, accepting text/html.
func browser(method string, hdrs map[string][]string) bool {
	if method != "GET" && method != "HEAD" {
		return false
	}
	for _, a := range hdrs["accept"] {
		if strings.Contains(strings.ToLower(a), "text/html") {
			return true
		}
	}
	return false
}

// hostOf is the host part of :authority, without a port.
func hostOf(authority string) string {
	if h, _, err := net.SplitHostPort(authority); err == nil {
		return h
	}
	return authority
}

func first(h map[string][]string, k string) string {
	if v := h[k]; len(v) > 0 {
		return v[0]
	}
	return ""
}

func refuse(status int, reason string, extra ...[2]string) *extprocv3.ProcessingResponse {
	set := []*corev3.HeaderValueOption{{
		Header:       &corev3.HeaderValue{Key: HeaderDenyReason, RawValue: []byte(reason)},
		AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD,
	}}
	for _, h := range extra {
		set = append(set, &corev3.HeaderValueOption{Header: &corev3.HeaderValue{Key: h[0], RawValue: []byte(h[1])},
			AppendAction: corev3.HeaderValueOption_APPEND_IF_EXISTS_OR_ADD})
	}
	return &extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_ImmediateResponse{
		ImmediateResponse: &extprocv3.ImmediateResponse{
			Status:  &typev3.HttpStatus{Code: typev3.StatusCode(status)},
			Headers: &extprocv3.HeaderMutation{SetHeaders: set},
			Body:    []byte(string(reason) + "\n"),
			Details: deniedDetails,
		},
	}}
}

// reply is a login step's own answer (a redirect): its headers, Set-Cookie
// appended one per cookie; login_required also carries boxe-deny-reason.
func reply(rep personauth.Reply, r Reason) *extprocv3.ProcessingResponse {
	var set []*corev3.HeaderValueOption
	if r == ReasonLoginRequired {
		set = append(set, &corev3.HeaderValueOption{Header: &corev3.HeaderValue{Key: HeaderDenyReason, RawValue: []byte(r)},
			AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD})
	}
	for _, h := range rep.Headers {
		set = append(set, &corev3.HeaderValueOption{Header: &corev3.HeaderValue{Key: h[0], RawValue: []byte(h[1])},
			AppendAction: corev3.HeaderValueOption_APPEND_IF_EXISTS_OR_ADD})
	}
	return &extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_ImmediateResponse{
		ImmediateResponse: &extprocv3.ImmediateResponse{
			Status:  &typev3.HttpStatus{Code: typev3.StatusCode(rep.Status)},
			Headers: &extprocv3.HeaderMutation{SetHeaders: set},
			Details: deniedDetails,
		},
	}}
}

func ingressMetadata(fields map[string]any) *structpb.Struct {
	inner, err := structpb.NewStruct(fields)
	if err != nil {
		panic(err)
	}
	return &structpb.Struct{Fields: map[string]*structpb.Value{MetadataNamespace: structpb.NewStructValue(inner)}}
}

// attributes flattens the request attributes into one map of strings.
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

// headerValues groups the request headers by lower-case name, keeping
// every value in order.
func headerValues(h *extprocv3.HttpHeaders) map[string][]string {
	out := map[string][]string{}
	for _, kv := range h.GetHeaders().GetHeaders() {
		v := kv.GetValue()
		if len(kv.GetRawValue()) > 0 {
			v = string(kv.GetRawValue())
		}
		k := strings.ToLower(kv.GetKey())
		out[k] = append(out[k], v)
	}
	return out
}
