package egress

import (
	"context"
	"io"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/samueltorres/boxe/internal/decisionlog"
	"github.com/samueltorres/boxe/internal/policy"
)

// Reason is a decision event reason of the gateway stages
// (docs/dev/contracts/decision-event.md).
type Reason string

const (
	ReasonConnectAccepted      Reason = "connect_accepted"
	ReasonConnectMalformed     Reason = "connect_malformed"
	ReasonCertificateInvalid   Reason = "certificate_invalid"
	ReasonIdentityStateUnknown Reason = "identity_state_unknown"
	ReasonSandboxNotFound      Reason = "sandbox_not_found"
	ReasonSandboxUIDMismatch   Reason = "sandbox_uid_mismatch"
	ReasonPodNotFound          Reason = "pod_not_found"
	ReasonPodUIDMismatch       Reason = "pod_uid_mismatch"
	ReasonPodNotActive         Reason = "pod_not_active"
	ReasonSandboxNotClaimed    Reason = "sandbox_not_claimed"
	ReasonBindingAmbiguous     Reason = "binding_ambiguous"
	ReasonClaimMismatch        Reason = "claim_mismatch"
	ReasonPolicyUnknown        Reason = "policy_unknown"
	ReasonNoEgressPolicy       Reason = "no_egress_policy"
	ReasonRuleMatched          Reason = "rule_matched"
	ReasonNotCovered           Reason = "not_covered"
	ReasonPolicyRejected       Reason = "policy_rejected"
	ReasonSNIMissing           Reason = "sni_missing"
	ReasonProtocolUnsupported  Reason = "protocol_unsupported"
	ReasonHostSNIMismatch      Reason = "host_sni_mismatch"
	ReasonRequestMalformed     Reason = "request_malformed"
	ReasonRouteNotMatched      Reason = "route_not_matched"
	ReasonPathNotCanonical     Reason = "path_not_canonical"
	ReasonExtprocUnavailable   Reason = "extproc_unavailable"
	// P2.4: the allowing rule's credential could not be applied.
	ReasonCredentialRefused     Reason = "credential_refused"
	ReasonCredentialUnavailable Reason = "credential_unavailable"
	// ReasonCredentialProviderUnknown (P5.9, D90): the allowing rule's
	// credential URI names no provider in the install's registry. 403, no
	// call is made.
	ReasonCredentialProviderUnknown Reason = "credential_provider_unknown"
	// P3.4: an awsSigV4 rule allowed the request, but the gateway cannot
	// re-sign it faithfully (400), or its body is over the buffer cap (413).
	ReasonSigV4Invalid Reason = "sigv4_invalid"
	ReasonBodyTooLarge Reason = "body_too_large"
	// P4.6: requests to ingress-domain hostnames. ingress_rate_limited
	// (429): the Sandbox opened too many new ingress hostnames (D67).
	// ingress_host_invalid (403): the name is in the ingress domain but
	// not a hostname of its scheme. ingress_token_required (403): an
	// ingress hostname allowed by a rule without sandboxToken, or a
	// sandboxToken rule on another host (neither compiles; a guard).
	// ingress_unavailable (503, written by Envoy): boxe-ingress could not
	// be reached or refused the TLS handshake, for example a hostname it
	// would not certify yet (D60, D67).
	ReasonIngressRateLimited   Reason = "ingress_rate_limited"
	ReasonIngressHostInvalid   Reason = "ingress_host_invalid"
	ReasonIngressTokenRequired Reason = "ingress_token_required"
	ReasonIngressUnavailable   Reason = "ingress_unavailable"
)

// Stages.
const (
	StageConnect    = "connect"
	StageConnection = "connection"
	StageRequest    = "request"
)

// Event is one decision event of a gateway stage, field for field as the
// contract names them. Absent fields are omitted.
type Event struct {
	Time        string            `json:"time"`
	Level       string            `json:"level"`
	Msg         string            `json:"msg"`
	Schema      int               `json:"schema"`
	Component   string            `json:"component"`
	Instance    string            `json:"instance"`
	Stage       string            `json:"stage"`
	Decision    string            `json:"decision"`
	Reason      Reason            `json:"reason"`
	Mode        string            `json:"mode"`
	WouldDeny   bool              `json:"would_deny,omitempty"`
	Sandbox     *EventSandbox     `json:"sandbox,omitempty"`
	Peer        *EventPeer        `json:"peer,omitempty"`
	Verdict     string            `json:"verdict,omitempty"`
	Policy      *EventPolicy      `json:"policy,omitempty"`
	Rule        *EventRule        `json:"rule,omitempty"`
	TunnelID    string            `json:"tunnel_id,omitempty"`
	RequestID   string            `json:"request_id,omitempty"`
	Destination *EventDestination `json:"destination,omitempty"`
	Request     *EventRequest     `json:"request,omitempty"`
	Credential  *EventCredential  `json:"credential,omitempty"`
}

// EventSandbox is an authenticated Sandbox. The CONNECT leg also hands it to
// Envoy (filter state dev.boxe.sandbox, as this JSON) so the later stages
// report the identity the tunnel was authenticated with.
type EventSandbox struct {
	SPIFFEID    string `json:"spiffe_id"`
	Namespace   string `json:"namespace"`
	Name        string `json:"name"`
	SandboxName string `json:"sandbox_name"`
	SandboxUID  string `json:"sandbox_uid"`
	PodUID      string `json:"pod_uid"`
	ClaimUID    string `json:"claim_uid,omitempty"`
}

// EventPeer is an unverified certificate's claims, for CONNECT refusals at
// tunnel steps 2 to 11.
type EventPeer struct {
	URISAN     string `json:"uri_san,omitempty"`
	CertSHA256 string `json:"cert_sha256,omitempty"`
}

// EventPolicy is the Egress Policy whose rule decided.
type EventPolicy struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	Rejected  bool   `json:"rejected,omitempty"`
}

// EventRule is the deciding rule.
type EventRule struct {
	Index int    `json:"index"`
	Type  string `json:"type"`
	Host  string `json:"host"`
}

// EventDestination is where the Guest was going.
type EventDestination struct {
	Authority string `json:"authority,omitempty"`
	Host      string `json:"host,omitempty"`
	Port      int    `json:"port,omitempty"`
	SNI       string `json:"sni,omitempty"`
	Transport string `json:"transport,omitempty"`
}

// EventRequest is one inner HTTP request. Path never has its query.
type EventRequest struct {
	Method        string `json:"method,omitempty"`
	Path          string `json:"path,omitempty"`
	PathTruncated bool   `json:"path_truncated,omitempty"`
	QueryPresent  bool   `json:"query_present"`
	Upgrade       string `json:"upgrade,omitempty"`
}

// EventCredential is the allowing rule's effects: what they name, never a
// value (docs/dev/contracts/decision-event.md, Credentials).
type EventCredential struct {
	// Type is replaceHeaders, resignAwsSigV4 or sandboxToken.
	Type string `json:"type"`
	// CredentialURI and Provider are a resignAwsSigV4 effect's URI and the
	// provider its host names.
	CredentialURI string `json:"credential_uri,omitempty"`
	Provider      string `json:"provider,omitempty"`
	// Headers are a replaceHeaders effect's entries, by lower-cased header
	// name.
	Headers map[string]*EventHeader `json:"headers,omitempty"`
	// Header is the header a sandboxToken effect writes.
	Header string `json:"header,omitempty"`
	// Injected: some credential was applied.
	Injected bool `json:"injected"`
	// Failure is why a resignAwsSigV4 or sandboxToken effect was not
	// applied, when the gateway itself refused: a SigV4 shape refusal, a
	// header or body limit, a missing Sandbox identity, or boxe-identity's
	// FailureReason for a sandboxToken. A Credential Provider's refusal is
	// named by the status alone, as for replaceHeaders.
	Failure string `json:"failure,omitempty"`
	// Body is how a resignAwsSigV4 request's body was handled: "stream"
	// (signed from the headers) or "buffer" (signed over the buffered body).
	Body string `json:"body,omitempty"`
	// Cached: the AWS credentials or the Sandbox Token came from the
	// gateway's cache, not a provider or boxe-identity call.
	Cached bool `json:"cached,omitempty"`
	// Audience is a sandboxToken effect's token audience (never the token).
	Audience string `json:"audience,omitempty"`
}

// EventHeader is one replaceHeaders entry: a credentialUri and its
// provider, or a sandboxJwt's audience and lifetime.
type EventHeader struct {
	CredentialURI     string `json:"credential_uri,omitempty"`
	Provider          string `json:"provider,omitempty"`
	Audience          string `json:"audience,omitempty"`
	ExpirationSeconds int64  `json:"expiration_seconds,omitempty"`
	// Injected: the header was in the request and was replaced.
	Injected bool `json:"injected"`
	// Cached: a sandboxJwt came from the gateway's token cache.
	Cached bool `json:"cached,omitempty"`
}

// Events writes the gateway's decision events as JSON lines, one Write per
// event, through a decisionlog.Writer: counted in Metrics and, past a
// Sandbox's budget in Limiter, suppressed into summaries.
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
		e.w = &decisionlog.Writer{W: e.W, Component: "egress-gateway", Instance: e.Instance, Now: e.Now,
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

func (e *Events) newEvent(stage, decision string, reason Reason) *Event {
	return &Event{
		Level: "INFO", Msg: "boxe.decision", Schema: 1, Component: "egress-gateway",
		Instance: e.Instance, Stage: stage, Decision: decision, Reason: reason, Mode: "Enforce",
	}
}

// Emit stamps the time and writes ev.
func (e *Events) Emit(ev *Event) { e.EmitAt(ev, time.Time{}) }

// EmitAt writes ev with the time of its decision, now if at is zero.
func (e *Events) EmitAt(ev *Event, at time.Time) {
	if e == nil {
		return
	}
	if at.IsZero() {
		at = e.now()
	}
	ev.Time = decisionlog.Stamp(at)
	e.writer().Emit(ev.meta(), ev)
}

// Count counts a decision whose event another process wrote (Envoy's own
// access log, for extproc_unavailable).
func (e *Events) Count(stage, decision string, reason Reason) {
	if e == nil {
		return
	}
	e.writer().Count(decisionlog.Meta{Stage: stage, Decision: decision, Reason: string(reason), Mode: "Enforce"})
}

// Run writes the summaries of suppressed events every interval.
func (e *Events) Run(ctx context.Context, interval time.Duration) {
	e.writer().Run(ctx, interval)
}

func (ev *Event) meta() decisionlog.Meta {
	m := decisionlog.Meta{Stage: ev.Stage, Decision: ev.Decision, Reason: string(ev.Reason), Verdict: ev.Verdict, Mode: ev.Mode}
	if ev.Sandbox != nil {
		m.Key, m.Sandbox = ev.Sandbox.PodUID, ev.Sandbox
	}
	return m
}

// Modes of a decision event.
const (
	ModeEnforce = "Enforce"
	ModeAudit   = "Audit"
)

// setMode records that an Audit policy's rule decided.
func (ev *Event) setMode(audit bool) {
	if audit {
		ev.Mode = ModeAudit
	} else {
		ev.Mode = ModeEnforce
	}
}

func (ev *Event) setRule(r *policy.RuleRef, rejected bool) {
	if r == nil {
		return
	}
	ev.Policy = &EventPolicy{Namespace: r.Policy.Namespace, Name: r.Policy.Name, Rejected: rejected}
	ev.Rule = &EventRule{Index: r.Index, Type: string(r.Kind), Host: r.Host}
}

const (
	maxName = 253
	maxPath = 2048
)

// guestString makes a Guest-controlled string safe to log: invalid UTF-8
// becomes U+FFFD and the result is cut to at most max bytes on a rune
// boundary. It reports whether it cut.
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
