package egress

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"strings"

	accesslogv3 "github.com/envoyproxy/go-control-plane/envoy/data/accesslog/v3"
	alsv3 "github.com/envoyproxy/go-control-plane/envoy/service/accesslog/v3"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/samueltorres/boxe/internal/policy"
)

// AccessLog receives mitm_listener's connection-level access log over gRPC
// and emits the connection-stage decision events: Envoy decides those alone,
// from the pushed server-name table, and the log carries the facts (chain,
// server name, policy key, dialed port, tunnel identity) from which the
// deciding rule is recovered exactly, because the policy key names the
// compiled policy the table was built from.
type AccessLog struct {
	alsv3.UnimplementedAccessLogServiceServer
	Tables *Tables
	Events *Events
	Log    *slog.Logger
}

// StreamAccessLogs is one Envoy access-log stream.
func (a *AccessLog) StreamAccessLogs(stream alsv3.AccessLogService_StreamAccessLogsServer) error {
	for {
		msg, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return stream.SendAndClose(&alsv3.StreamAccessLogsResponse{})
		}
		if err != nil {
			return err
		}
		for _, e := range msg.GetTcpLogs().GetLogEntry() {
			a.entry(e)
		}
	}
}

func (a *AccessLog) entry(e *accesslogv3.TCPAccessLogEntry) {
	c := e.GetCommonProperties()
	fs := map[string]string{}
	for k, v := range c.GetFilterStateObjects() {
		fs[k] = anyString(v)
	}
	chain := fs["dev.boxe.chain"]
	typ := c.GetAccessLogType()
	switch chain {
	case ChainPassthrough:
		// The allow is emitted when the upstream connects; the entry at the
		// end of the connection only if it never did.
		if typ == accesslogv3.AccessLogType_TcpConnectionEnd && c.GetUpstreamRemoteAddress() != nil {
			return
		}
		if typ != accesslogv3.AccessLogType_TcpUpstreamConnected && typ != accesslogv3.AccessLogType_TcpConnectionEnd {
			return
		}
	case ChainDenyTLS, ChainSNIMissing, ChainProtocol, ChainPolicyUnknown:
		if typ != accesslogv3.AccessLogType_TcpConnectionEnd {
			return
		}
	default:
		a.Log.Warn("access-log entry from an unknown chain", "chain", chain)
		return
	}

	ev := a.Events.newEvent(StageConnection, "deny", "")
	ev.TunnelID = fs["dev.boxe.tunnel_id"]
	var sbx EventSandbox
	if err := json.Unmarshal([]byte(fs["dev.boxe.sandbox"]), &sbx); err == nil && sbx.SPIFFEID != "" {
		ev.Sandbox = &sbx
	}
	port, _ := parsePort(fs["dev.boxe.connect.port"])
	sni := fs["dev.boxe.sni"]
	ev.Destination = &EventDestination{Authority: guestName(fs["dev.boxe.connect.authority"]), Port: int(port)}
	if chain != ChainProtocol {
		ev.Destination.Transport = "tls"
	}
	if sni != "" {
		ev.Destination.SNI = guestName(sni)
		ev.Destination.Host = guestName(strings.ToLower(strings.TrimSuffix(sni, ".")))
	}
	ev.Verdict = policy.Deny.String()

	switch chain {
	case ChainSNIMissing:
		ev.Reason = ReasonSNIMissing
	case ChainProtocol:
		ev.Reason = ReasonProtocolUnsupported
	case ChainPolicyUnknown:
		ev.Reason = ReasonPolicyUnknown
	default:
		p, ok := a.Tables.Policy(fs["dev.boxe.policy"])
		var d policy.Decision
		if ok {
			d = p.Decide(policy.Input{Leg: policy.LegTLS, Host: sni, Port: port})
		}
		switch {
		case chain == ChainPassthrough:
			ev.Decision, ev.Reason, ev.Verdict = "allow", ReasonRuleMatched, policy.Passthrough.String()
			ev.setRule(d.Rule, false)
			if !ok || d.Verdict != policy.Passthrough {
				a.Log.Warn("passthrough connection whose rule cannot be recovered", "policy", fs["dev.boxe.policy"], "sni", sni)
			}
		case d.Reason == policy.ReasonPolicyRejected:
			ev.Reason = ReasonPolicyRejected
			ev.setRule(d.Rule, true)
		default:
			ev.Reason = ReasonNotCovered
		}
	}
	a.Events.Emit(ev)
}

// anyString reads a filter-state object Envoy serialised for the log: a
// StringValue for envoy.string and envoy.hashable_string.
func anyString(v *anypb.Any) string {
	var s wrapperspb.StringValue
	if err := v.UnmarshalTo(&s); err == nil {
		return s.GetValue()
	}
	var b wrapperspb.BytesValue
	if err := v.UnmarshalTo(&b); err == nil {
		return string(b.GetValue())
	}
	return ""
}
