package ingress

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/samueltorres/boxe/internal/ingresspolicy"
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

// PersonAuthenticator authenticates People (P4.5) from a request's
// headers. It returns (nil, nil) when the request carries no Person
// credential at all.
type PersonAuthenticator interface {
	Authenticate(headers map[string][]string) (*ingresspolicy.Person, error)
}

// Server is the Ingress Gateway's ext_proc: one gRPC stream per Caller
// request, request headers only. It authenticates the Caller, resolves the
// target from the hostname, decides with ingresspolicy.Decide and, on
// allow, rewrites the identity headers and hands Envoy the delivery target
// (docs/contracts/ingress-gateway.md). Every refusal is an immediate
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
	// People authenticates People. nil until P4.5: a request with no
	// certificate and no Sandbox Token is refused as unauthenticated.
	People PersonAuthenticator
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
	ReasonPortNotExposed:           403,
	ReasonSandboxUnreachable:       503,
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
	deny := func(r Reason, detail string) *extprocv3.ProcessingResponse {
		ev.Decision, ev.Reason = "deny", r
		s.Events.Emit(ev)
		if s.Log != nil {
			s.Log.Info("ingress request refused", "reason", r, "detail", detail, "request_id", ev.RequestID,
				"host", ev.Destination.Host)
		}
		return refuse(Status(r), WireReason(r))
	}

	// 1. The request itself.
	if method == "" || method == "CONNECT" || authority == "" || len(hdrs[":authority"]) != 1 {
		return deny(ReasonRequestMalformed, "method or authority")
	}
	if host != sni {
		return deny(ReasonHostSNIMismatch, "")
	}

	// 2. The Caller, before anything about the target is looked up, so an
	// unauthenticated Caller learns nothing about Sandboxes or ports.
	caller, r, detail := s.authenticate(attrs, hdrs, ev)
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
	if err := s.Policies.PoliciesReady(); err != nil {
		return deny(ReasonPolicyUnknown, err.Error())
	}
	// From here to admission every refusal is WireNotAllowed to the Caller
	// (D66), and each path only reads the in-memory caches: none does I/O
	// another does not.
	t, r := ResolveTarget(s.Cluster, h, s.TrustDomain)
	if r != "" {
		return deny(r, "")
	}
	ev.Sandbox = eventSandbox(t.Binding)

	// 4. The Ingress Rules.
	d := ingresspolicy.Decide(ingresspolicy.Input{
		Policies: s.Policies.Policies(h.Namespace),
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
	sort.Strings(remove)
	if s.Log != nil {
		s.Log.Debug("ingress request allowed", "request_id", ev.RequestID, "caller", caller.Event.SPIFFEID,
			"target", t.Binding.SPIFFEID, "port", h.Port, "rule", d.Rule.String())
	}
	return &extprocv3.ProcessingResponse{
		Response: &extprocv3.ProcessingResponse_RequestHeaders{RequestHeaders: &extprocv3.HeadersResponse{
			Response: &extprocv3.CommonResponse{
				ClearRouteCache: true,
				HeaderMutation: &extprocv3.HeaderMutation{
					RemoveHeaders: remove,
					SetHeaders: []*corev3.HeaderValueOption{{
						Header:       &corev3.HeaderValue{Key: HeaderCaller, RawValue: []byte(caller.Header)},
						AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD,
					}},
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
// authenticate builds the Caller from exactly one credential: a client
// certificate (Service), a Sandbox Token (Sandbox), or, from P4.5, a
// Person's login. Two credentials are refused, never resolved by
// precedence.
func (s *Server) authenticate(attrs map[string]string, hdrs map[string][]string, ev *Event) (*Caller, Reason, string) {
	tokens := hdrs[HeaderSandboxToken]
	cert, peer, certErr := ParsePeerCert(attrs[AttrPeerCert])
	hasCert := cert != nil || peer != nil || certErr != nil
	switch {
	case hasCert && len(tokens) > 0:
		return nil, ReasonCallerAmbiguous, "a client certificate and a Sandbox Token"
	case hasCert:
		ev.Peer = peer
		if certErr != nil {
			return nil, ReasonCertificateInvalid, certErr.Error()
		}
		var roots *x509.CertPool
		if s.Roots != nil {
			roots = s.Roots()
		}
		id, err := AuthenticateService(cert, roots, s.TrustDomain, s.now())
		if err != nil {
			return nil, ReasonCertificateInvalid, err.Error()
		}
		ev.Peer = nil
		return ServiceCaller(id), "", ""
	case len(tokens) > 0:
		if len(tokens) != 1 {
			return nil, ReasonTokenInvalid, "more than one Sandbox Token"
		}
		var keys map[string]*rsa.PublicKey
		if s.Keys != nil {
			keys = s.Keys()
		}
		if len(keys) == 0 {
			return nil, ReasonTokenKeysUnavailable, "the issuer's keys are not loaded"
		}
		sub, r, err := VerifyToken(tokens[0], keys, s.Issuer, s.Audience, s.TrustDomain, s.now())
		if r != "" {
			if errors.Is(err, sandboxtoken.ErrUnknownKey) && s.UnknownKey != nil {
				s.UnknownKey()
			}
			return nil, r, err.Error()
		}
		if err := s.Cluster.Ready(); err != nil {
			return nil, ReasonIdentityStateUnknown, err.Error()
		}
		b, r := ResolveSandboxCaller(s.Cluster, sub, s.TrustDomain)
		if r != "" {
			return nil, r, sub.SPIFFEID
		}
		return SandboxCaller(b), "", ""
	}
	if s.People != nil {
		p, err := s.People.Authenticate(hdrs)
		if err != nil {
			return nil, ReasonCallerUnauthenticated, err.Error()
		}
		if p != nil {
			return &Caller{Policy: ingresspolicy.Caller{Person: p}, Event: &EventCaller{Kind: "person"}}, "", ""
		}
	}
	return nil, ReasonCallerUnauthenticated, "no credential"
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

func refuse(status int, reason string) *extprocv3.ProcessingResponse {
	return &extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_ImmediateResponse{
		ImmediateResponse: &extprocv3.ImmediateResponse{
			Status: &typev3.HttpStatus{Code: typev3.StatusCode(status)},
			Headers: &extprocv3.HeaderMutation{SetHeaders: []*corev3.HeaderValueOption{{
				Header:       &corev3.HeaderValue{Key: HeaderDenyReason, RawValue: []byte(reason)},
				AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD,
			}}},
			Body:    []byte(string(reason) + "\n"),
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
