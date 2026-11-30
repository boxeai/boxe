package delivery

import (
	"context"
	"io"
	"sync"
	"time"

	"github.com/samueltorres/boxe/internal/decisionlog"
	"github.com/samueltorres/boxe/internal/sandboxbinding"
)

// Component is the decision events' component.
const Component = "ingress-delivery"

// Reason is a decision event reason of stage delivery
// (docs/dev/contracts/decision-event.md).
type Reason string

const (
	ReasonAccepted             Reason = "delivery_accepted"
	ReasonMalformed            Reason = "delivery_malformed"
	ReasonIdentityStateUnknown Reason = "identity_state_unknown"
	ReasonPodNotOnNode         Reason = "pod_not_on_node"
	ReasonPodUIDMismatch       Reason = "pod_uid_mismatch"
	ReasonSandboxNotFound      Reason = "sandbox_not_found"
	ReasonSandboxUIDMismatch   Reason = "sandbox_uid_mismatch"
	ReasonPodNotActive         Reason = "pod_not_active"
	ReasonSandboxNotClaimed    Reason = "sandbox_not_claimed"
	ReasonBindingAmbiguous     Reason = "binding_ambiguous"
	ReasonSandboxNotRegistered Reason = "sandbox_not_registered"
	ReasonPortNotExposed       Reason = "port_not_exposed"
	ReasonSandboxUnreachable   Reason = "sandbox_unreachable"
)

// Event is one decision event of stage delivery, field for field as the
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
	Node        string            `json:"node"`
	DeliveryID  string            `json:"delivery_id"`
	Peer        EventPeer         `json:"peer"`
	Sandbox     *EventSandbox     `json:"sandbox,omitempty"`
	Target      *EventTarget      `json:"target,omitempty"`
	Destination *EventDestination `json:"destination,omitempty"`
}

// EventPeer is the verified caller: the Ingress Gateway.
type EventPeer struct {
	SPIFFEID string `json:"spiffe_id"`
}

// EventSandbox is the target Sandbox as verified against the live objects.
type EventSandbox struct {
	SPIFFEID    string `json:"spiffe_id"`
	Namespace   string `json:"namespace"`
	Name        string `json:"name"`
	SandboxName string `json:"sandbox_name"`
	SandboxUID  string `json:"sandbox_uid"`
	PodUID      string `json:"pod_uid"`
	ClaimUID    string `json:"claim_uid,omitempty"`
}

// EventTarget is the target as requested, unverified: on refusals before the
// Sandbox was verified.
type EventTarget struct {
	Namespace   string `json:"namespace,omitempty"`
	SandboxName string `json:"sandbox_name,omitempty"`
	SandboxUID  string `json:"sandbox_uid,omitempty"`
	PodUID      string `json:"pod_uid,omitempty"`
}

// EventDestination is the requested authority and port.
type EventDestination struct {
	Authority string `json:"authority,omitempty"`
	Port      int    `json:"port,omitempty"`
}

func eventSandbox(b sandboxbinding.Binding) *EventSandbox {
	return &EventSandbox{
		SPIFFEID: b.SPIFFEID, Namespace: b.Namespace, Name: b.IdentityName,
		SandboxName: b.SandboxName, SandboxUID: string(b.SandboxUID), PodUID: string(b.PodUID),
		ClaimUID: string(b.ClaimUID),
	}
}

// Events writes delivery decision events as JSON lines through a
// decisionlog.Writer: counted in Metrics and, past a Sandbox's budget in
// Limiter, suppressed into summaries.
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

// Run writes the summaries of suppressed events every interval.
func (e *Events) Run(ctx context.Context, interval time.Duration) {
	e.writer().Run(ctx, interval)
}

func (e *Events) emit(ev *Event) {
	if e == nil {
		return
	}
	now := time.Now
	if e.Now != nil {
		now = e.Now
	}
	ev.Time = decisionlog.Stamp(now())
	ev.Level, ev.Msg, ev.Schema, ev.Component, ev.Instance = "INFO", "boxe.decision", 1, Component, e.Instance
	ev.Stage, ev.Mode = "delivery", "Enforce"
	m := decisionlog.Meta{Stage: ev.Stage, Decision: ev.Decision, Reason: string(ev.Reason), Mode: ev.Mode}
	if ev.Sandbox != nil {
		m.Key, m.Sandbox = ev.Sandbox.PodUID, ev.Sandbox
	}
	e.writer().Emit(m, ev)
}
