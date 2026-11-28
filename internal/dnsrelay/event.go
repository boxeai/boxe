package dnsrelay

import (
	"encoding/json"
	"io"
	"sync"
	"time"

	"github.com/samueltorres/boxe/internal/policy"
	"github.com/samueltorres/boxe/internal/sandboxbinding"
)

// Reason is a decision event reason the relay emits
// (docs/contracts/decision-event.md, stage dns).
type Reason string

const (
	ReasonNameCovered    Reason = "name_covered"
	ReasonNameNotCovered Reason = "name_not_covered"
	ReasonNoEgressPolicy Reason = "no_egress_policy"
	ReasonPolicyRejected Reason = "policy_rejected"
	ReasonPolicyUnknown  Reason = "policy_unknown"
	ReasonQueryRefused   Reason = "query_refused"
	ReasonQueryMalformed Reason = "query_malformed"
)

// Event is one decision event of stage dns, field for field as the contract
// names them. Absent fields are omitted.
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
	Sandbox     *EventSandbox     `json:"sandbox,omitempty"`
	Node        string            `json:"node,omitempty"`
	Policy      *EventPolicy      `json:"policy,omitempty"`
	Rule        *EventRule        `json:"rule,omitempty"`
	Destination *EventDestination `json:"destination,omitempty"`
	DNS         EventDNS          `json:"dns"`
}

// EventSandbox is the Sandbox the listener's registration names.
type EventSandbox struct {
	SPIFFEID    string `json:"spiffe_id"`
	Namespace   string `json:"namespace"`
	Name        string `json:"name"`
	SandboxName string `json:"sandbox_name"`
	SandboxUID  string `json:"sandbox_uid"`
	PodUID      string `json:"pod_uid"`
	ClaimUID    string `json:"claim_uid,omitempty"`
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

// EventDestination is the name decided on.
type EventDestination struct {
	Host string `json:"host,omitempty"`
}

// EventDNS is the query and the rcode returned to the Guest (omitted when
// the relay returned nothing).
type EventDNS struct {
	QName     string `json:"qname,omitempty"`
	QType     string `json:"qtype,omitempty"`
	QClass    string `json:"qclass,omitempty"`
	Transport string `json:"transport"`
	RCode     string `json:"rcode,omitempty"`
}

// Events writes decision events as JSON lines, one Write per event.
type Events struct {
	W io.Writer
	// Instance is the emitting pod's name; Node the relay's node.
	Instance, Node string
	Now            func() time.Time

	mu sync.Mutex
}

func (e *Events) newEvent(b sandboxbinding.Binding, transport string) *Event {
	ev := &Event{
		Level: "INFO", Msg: "boxe.decision", Schema: 1, Component: "dns-relay",
		Instance: e.Instance, Stage: "dns", Decision: "deny", Mode: "Enforce", Node: e.Node,
		Sandbox: &EventSandbox{
			SPIFFEID: b.SPIFFEID, Namespace: b.Namespace, Name: b.IdentityName,
			SandboxName: b.SandboxName, SandboxUID: string(b.SandboxUID), PodUID: string(b.PodUID),
			ClaimUID: string(b.ClaimUID),
		},
		DNS: EventDNS{Transport: transport},
	}
	return ev
}

func (ev *Event) setRule(r *policy.RuleRef, rejected bool) {
	if r == nil {
		return
	}
	ev.Policy = &EventPolicy{Namespace: r.Policy.Namespace, Name: r.Policy.Name, Rejected: rejected}
	ev.Rule = &EventRule{Index: r.Index, Type: string(r.Kind), Host: r.Host}
}

func (e *Events) emit(ev *Event) {
	if e == nil || e.W == nil {
		return
	}
	now := time.Now
	if e.Now != nil {
		now = e.Now
	}
	ev.Time = now().UTC().Format("2006-01-02T15:04:05.000Z07:00")
	b, err := json.Marshal(ev)
	if err != nil {
		return
	}
	b = append(b, '\n')
	e.mu.Lock()
	defer e.mu.Unlock()
	_, _ = e.W.Write(b)
}
