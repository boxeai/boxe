package ingress

import (
	"context"
	"io"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/samueltorres/boxe/internal/decisionlog"
	"github.com/samueltorres/boxe/internal/ingresspolicy"
	"github.com/samueltorres/boxe/internal/sandboxbinding"
)

// Component is the decision events' component.
const Component = "ingress-gateway"

// Stage is the decision events' stage: one event per Caller request the
// gateway decided (docs/dev/contracts/decision-event.md).
const Stage = "ingress"

// Reason is a decision event reason of stage ingress. The set is closed
// (docs/dev/contracts/decision-event.md); every refusal also carries it, in its
// wire form (WireReason: not_allowed before admission, D66), in the
// boxe-deny-reason response header.
type Reason string

const (
	ReasonRuleMatched              Reason = "rule_matched"
	ReasonRequestMalformed         Reason = "request_malformed"
	ReasonHostSNIMismatch          Reason = "host_sni_mismatch"
	ReasonHostUnknown              Reason = "host_unknown"
	ReasonCallerUnauthenticated    Reason = "caller_unauthenticated"
	ReasonCallerAmbiguous          Reason = "caller_ambiguous"
	ReasonCertificateInvalid       Reason = "certificate_invalid"
	ReasonTokenInvalid             Reason = "token_invalid"
	ReasonTokenExpired             Reason = "token_expired"
	ReasonTokenWrongAudience       Reason = "token_wrong_audience"
	ReasonTokenKeysUnavailable     Reason = "token_keys_unavailable"
	ReasonCallerSandboxNotFound    Reason = "caller_sandbox_not_found"
	ReasonCallerSandboxUIDMismatch Reason = "caller_sandbox_uid_mismatch"
	ReasonCallerSandboxNoIdentity  Reason = "caller_sandbox_no_identity"
	ReasonIdentityStateUnknown     Reason = "identity_state_unknown"
	ReasonSandboxNotFound          Reason = "sandbox_not_found"
	ReasonSandboxNotClaimed        Reason = "sandbox_not_claimed"
	ReasonBindingAmbiguous         Reason = "binding_ambiguous"
	ReasonPodNotActive             Reason = "pod_not_active"
	ReasonPolicyUnknown            Reason = "policy_unknown"
	ReasonNoIngressPolicy          Reason = "no_ingress_policy"
	ReasonCallerNotAllowed         Reason = "caller_not_allowed"
	ReasonIngressPolicyInvalid     Reason = "ingress_policy_invalid"
	// ReasonIngressPolicyUntrusted: the IngressPolicy cache is not shown to
	// be decoded under the CRD's current schema (P5.7, the CRD skew guard):
	// every policy decision is refused.
	ReasonIngressPolicyUntrusted Reason = "ingress_policy_untrusted"
	ReasonPortNotExposed         Reason = "port_not_exposed"
	ReasonSandboxUnreachable     Reason = "sandbox_unreachable"
	ReasonExtprocUnavailable     Reason = "extproc_unavailable"

	// People (P4.5).
	ReasonLoginRequired            Reason = "login_required"
	ReasonLoginCallback            Reason = "login_callback"
	ReasonSessionStarted           Reason = "session_started"
	ReasonLoginFailed              Reason = "login_failed"
	ReasonSessionInvalid           Reason = "session_invalid"
	ReasonSessionExpired           Reason = "session_expired"
	ReasonPersonTokenInvalid       Reason = "person_token_invalid"
	ReasonPersonTokenExpired       Reason = "person_token_expired"
	ReasonPersonTokenWrongAudience Reason = "person_token_wrong_audience"
	ReasonOIDCUnavailable          Reason = "oidc_unavailable"
)

// Reasons lists every Reason, for metrics and tests.
var Reasons = []Reason{ReasonRuleMatched, ReasonRequestMalformed, ReasonHostSNIMismatch, ReasonHostUnknown,
	ReasonCallerUnauthenticated, ReasonCallerAmbiguous, ReasonCertificateInvalid, ReasonTokenInvalid,
	ReasonTokenExpired, ReasonTokenWrongAudience, ReasonTokenKeysUnavailable, ReasonCallerSandboxNotFound,
	ReasonCallerSandboxUIDMismatch, ReasonCallerSandboxNoIdentity, ReasonIdentityStateUnknown,
	ReasonSandboxNotFound, ReasonSandboxNotClaimed, ReasonBindingAmbiguous, ReasonPodNotActive,
	ReasonPolicyUnknown, ReasonNoIngressPolicy, ReasonCallerNotAllowed, ReasonIngressPolicyInvalid,
	ReasonIngressPolicyUntrusted, ReasonPortNotExposed, ReasonSandboxUnreachable, ReasonExtprocUnavailable,
	ReasonLoginRequired, ReasonLoginCallback, ReasonSessionStarted, ReasonLoginFailed, ReasonSessionInvalid,
	ReasonSessionExpired, ReasonPersonTokenInvalid, ReasonPersonTokenExpired, ReasonPersonTokenWrongAudience,
	ReasonOIDCUnavailable}

// Event is one decision event of stage ingress, field for field as the
// contract names them. Absent fields are omitted.
type Event struct {
	Time      string `json:"time"`
	Level     string `json:"level"`
	Msg       string `json:"msg"`
	Schema    int    `json:"schema"`
	Component string `json:"component"`
	Instance  string `json:"instance"`
	Stage     string `json:"stage"`
	Decision  string `json:"decision"`
	Reason    Reason `json:"reason"`
	Mode      string `json:"mode"`

	Caller  *EventCaller  `json:"caller,omitempty"`
	Peer    *EventPeer    `json:"peer,omitempty"`
	Sandbox *EventSandbox `json:"sandbox,omitempty"`
	Policy  *EventPolicy  `json:"policy,omitempty"`
	Rule    *EventRule    `json:"rule,omitempty"`
	Node    string        `json:"node,omitempty"`

	RequestID      string `json:"request_id,omitempty"`
	DeliveryID     string `json:"delivery_id,omitempty"`
	DeliveryStatus int    `json:"delivery_status,omitempty"`

	Destination *EventDestination `json:"destination,omitempty"`
	Request     *EventRequest     `json:"request,omitempty"`
}

// EventCaller is the verified Caller.
type EventCaller struct {
	Kind     string `json:"kind"`
	SPIFFEID string `json:"spiffe_id,omitempty"`
	// For a Person: the token's iss and sub, and the username derived as
	// the API server would (D2), when there is one.
	Issuer   string `json:"issuer,omitempty"`
	Subject  string `json:"subject,omitempty"`
	Username string `json:"username,omitempty"`
	// For a Sandbox Caller, the live calling Sandbox.
	Namespace   string `json:"namespace,omitempty"`
	SandboxName string `json:"sandbox_name,omitempty"`
	SandboxUID  string `json:"sandbox_uid,omitempty"`
	PodUID      string `json:"pod_uid,omitempty"`
}

// EventPeer is a client certificate that was refused: unverified.
type EventPeer struct {
	URISAN     string `json:"uri_san,omitempty"`
	CertSHA256 string `json:"cert_sha256,omitempty"`
}

// EventSandbox is the target Sandbox as resolved from the live objects.
type EventSandbox struct {
	SPIFFEID    string `json:"spiffe_id"`
	Namespace   string `json:"namespace"`
	Name        string `json:"name"`
	SandboxName string `json:"sandbox_name"`
	SandboxUID  string `json:"sandbox_uid"`
	PodUID      string `json:"pod_uid"`
	ClaimUID    string `json:"claim_uid,omitempty"`
}

// EventPolicy and EventRule name the deciding Ingress Rule.
type EventPolicy struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
}

type EventRule struct {
	Index     int    `json:"index"`
	FromIndex int    `json:"from_index"`
	Kind      string `json:"kind"`
}

// EventDestination is what the Caller named: the hostname (lower-cased),
// its TLS server name and the Sandbox port in it.
type EventDestination struct {
	Host string `json:"host,omitempty"`
	SNI  string `json:"sni,omitempty"`
	Port int    `json:"port,omitempty"`
}

// EventRequest is the request line, as in the egress request stage.
type EventRequest struct {
	Method        string `json:"method,omitempty"`
	Path          string `json:"path"`
	PathTruncated bool   `json:"path_truncated,omitempty"`
	QueryPresent  bool   `json:"query_present"`
}

func eventSandbox(b sandboxbinding.Binding) *EventSandbox {
	return &EventSandbox{
		SPIFFEID: b.SPIFFEID, Namespace: b.Namespace, Name: b.IdentityName,
		SandboxName: b.SandboxName, SandboxUID: string(b.SandboxUID), PodUID: string(b.PodUID),
		ClaimUID: string(b.ClaimUID),
	}
}

func (ev *Event) setRule(r *ingresspolicy.RuleRef) {
	if r == nil {
		return
	}
	ev.Policy = &EventPolicy{Namespace: r.Policy.Namespace, Name: r.Policy.Name}
	ev.Rule = &EventRule{Index: r.Rule, FromIndex: r.From, Kind: string(r.Kind)}
}

// Events writes ingress decision events as JSON lines through a
// decisionlog.Writer: counted in Metrics and, past a target Sandbox's
// budget in Limiter, suppressed into summaries. Events without a resolved
// target share one budget.
type Events struct {
	W        io.Writer
	Instance string
	Now      func() time.Time
	Limiter  *decisionlog.Limiter
	Metrics  *decisionlog.Metrics

	once sync.Once
	w    *decisionlog.Writer
}

func (e *Events) writer() *decisionlog.Writer {
	e.once.Do(func() {
		e.w = &decisionlog.Writer{W: e.W, Component: Component, Instance: e.Instance, Now: e.Now,
			Limiter: e.Limiter, Metrics: e.Metrics}
	})
	return e.w
}

func (e *Events) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

// Run writes the summaries of suppressed events every interval.
func (e *Events) Run(ctx context.Context, interval time.Duration) { e.writer().Run(ctx, interval) }

// newEvent fills the fixed fields; time is the decision's.
func (e *Events) newEvent(decision string, reason Reason) *Event {
	return &Event{Time: decisionlog.Stamp(e.now()), Level: "INFO", Msg: "boxe.decision", Schema: 1,
		Component: Component, Instance: e.Instance, Stage: Stage, Decision: decision, Reason: reason, Mode: "Enforce"}
}

// Emit writes ev (time already set).
func (e *Events) Emit(ev *Event) {
	if e == nil {
		return
	}
	m := decisionlog.Meta{Stage: ev.Stage, Decision: ev.Decision, Reason: string(ev.Reason), Mode: ev.Mode}
	if ev.Sandbox != nil {
		m.Key, m.Sandbox = ev.Sandbox.PodUID, ev.Sandbox
	}
	e.writer().Emit(m, ev)
}

// Count counts a decision whose event another process wrote (Envoy's
// extproc_unavailable).
func (e *Events) Count(reason Reason) {
	if e == nil {
		return
	}
	e.writer().Count(decisionlog.Meta{Stage: Stage, Decision: "deny", Reason: string(reason), Mode: "Enforce"})
}

const (
	maxName = 253
	maxPath = 2048
)

// guestString makes a Caller-controlled string safe to log: valid UTF-8,
// at most max bytes, cut on a rune boundary.
func guestString(s string, max int) (string, bool) {
	s = strings.ToValidUTF8(s, "�")
	if len(s) <= max {
		return s, false
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut], true
}

func guestName(s string) string {
	out, _ := guestString(s, maxName)
	return out
}
