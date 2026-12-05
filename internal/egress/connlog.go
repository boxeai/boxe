package egress

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/samueltorres/boxe/internal/policy"
)

// ConnLog turns the connection records Envoy appends to a file into the
// connection-stage decision events, which Envoy decides alone (chain
// selection from the pushed server-name table). The records carry the facts
// (chain, server name, policy key, dialed port, tunnel identity) from which
// the deciding rule is recovered exactly, because the policy key names the
// compiled policy the table was built from.
//
// A file, not Envoy's gRPC access log: the file outlives this process (it is
// on the pod's emptyDir), so a record Envoy writes while boxe-extproc is
// down or restarting is read when it is back, from the offset it last
// recorded. The gRPC logger drops what it cannot send (P1.9 gap).
//
// Records (mitm_listener.yaml, deploy/charts/boxe/envoy/boxe-egress/envoy.yaml):
//
//	src "listener"   mitm_listener's listener access log, once per connection
//	                 at its close, every chain
//	src "tcp_proxy"  the passthrough chain's tcp_proxy: when its upstream
//	                 connects (type TcpUpstreamConnected) and at the end
//	src "extproc_unavailable"
//	                 Envoy wrote an extproc_unavailable event on its stdout
//	                 (counted here, not re-emitted)
//	src "body_too_large"
//	                 Envoy refused a buffered awsSigV4 body over the cap
//	                 and wrote its body_too_large event (counted here)
//	src "ingress_unavailable"
//	                 an allowed request to an ingress hostname never reached
//	                 boxe-ingress; Envoy wrote its event (counted here)
type ConnLog struct {
	Path    string
	Tables  *Tables
	Events  *Events
	Log     *slog.Logger
	Metrics *ConnLogMetrics
	// Poll is how often the file is checked for new records (default 50ms).
	Poll time.Duration
}

// ConnLogMetrics are the connection log's operational counters.
type ConnLogMetrics struct {
	Records         *prometheus.CounterVec
	LagBytes        prometheus.Gauge
	RuleUnrecovered prometheus.Counter
}

// NewConnLogMetrics registers the connection log's metrics with reg.
func NewConnLogMetrics(reg prometheus.Registerer) *ConnLogMetrics {
	m := &ConnLogMetrics{
		Records: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "boxe_egress_connection_records_total",
			Help: "Envoy connection records read by boxe-extproc, by result: event (a decision event written or suppressed), counted (Envoy wrote the event), ignored (no decision of its own), malformed.",
		}, []string{"result"}),
		LagBytes: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "boxe_egress_connection_log_lag_bytes",
			Help: "Bytes of Envoy's connection log not yet turned into decision events.",
		}),
		RuleUnrecovered: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "boxe_egress_connection_rule_unrecovered_total",
			Help: "Allowed connections whose rule could not be recovered from their policy key (the event omits policy and rule).",
		}),
	}
	reg.MustRegister(m.Records, m.LagBytes, m.RuleUnrecovered)
	return m
}

func (c *ConnLog) count(result string) {
	if c.Metrics != nil {
		c.Metrics.Records.WithLabelValues(result).Inc()
	}
}

// connRecord is one line of the connection log. Envoy writes filter state
// as strings, and absent values as null or not at all.
type connRecord struct {
	Src       string `json:"src"`
	Type      string `json:"type"`
	Stage     string `json:"stage"`
	Start     string `json:"start"`
	Chain     string `json:"chain"`
	SNI       string `json:"sni"`
	Policy    string `json:"policy"`
	Sandbox   string `json:"sandbox"`
	TunnelID  string `json:"tunnel_id"`
	Authority string `json:"authority"`
	Port      string `json:"port"`
	Upstream  string `json:"upstream"`
}

// line handles one record.
func (c *ConnLog) line(b []byte) {
	var r connRecord
	if err := json.Unmarshal(b, &r); err != nil {
		c.count("malformed")
		c.Log.Warn("unreadable connection record", "err", err)
		return
	}
	switch {
	case r.Src == "extproc_unavailable" && (r.Stage == StageConnect || r.Stage == StageRequest):
		c.Events.Count(r.Stage, "deny", ReasonExtprocUnavailable)
		c.count("counted")
		return
	case r.Src == "body_too_large" && r.Stage == StageRequest:
		c.Events.Count(r.Stage, "deny", ReasonBodyTooLarge)
		c.count("counted")
		return
	case r.Src == "ingress_unavailable" && r.Stage == StageRequest:
		c.Events.Count(r.Stage, "deny", ReasonIngressUnavailable)
		c.count("counted")
		return
	case r.Src == "tcp_proxy" && r.Chain == ChainPassthrough:
		// The allow is reported when the upstream connects; at the end
		// only if it never did.
		connected := r.Type == "TcpUpstreamConnected"
		neverConnected := r.Type == "TcpConnectionEnd" && r.Upstream == ""
		if !connected && !neverConnected {
			c.count("ignored")
			return
		}
	case r.Src == "listener":
		switch r.Chain {
		case ChainMITM, ChainDenyTLS, ChainSNIMissing, ChainProtocol, ChainPolicyUnknown:
		case ChainPassthrough, ChainCleartext:
			// Passthrough: reported from its tcp_proxy's records. Cleartext:
			// no destination decision; each request is decided and logged.
			c.count("ignored")
			return
		default:
			c.count("malformed")
			c.Log.Warn("connection record from an unknown chain", "chain", r.Chain)
			return
		}
	default:
		c.count("malformed")
		c.Log.Warn("unexpected connection record", "src", r.Src, "chain", r.Chain)
		return
	}
	at, _ := time.Parse(time.RFC3339Nano, r.Start)
	c.Events.EmitAt(c.event(r), at)
	c.count("event")
}

// event is the connection-stage decision event of r.
func (c *ConnLog) event(r connRecord) *Event {
	ev := c.Events.newEvent(StageConnection, "deny", "")
	ev.TunnelID = r.TunnelID
	var sbx EventSandbox
	if err := json.Unmarshal([]byte(r.Sandbox), &sbx); err == nil && sbx.SPIFFEID != "" {
		ev.Sandbox = &sbx
	}
	port, _ := parsePort(r.Port)
	ev.Destination = &EventDestination{Authority: guestName(r.Authority), Port: int(port)}
	if r.Chain != ChainProtocol {
		ev.Destination.Transport = "tls"
	}
	sni := r.SNI
	if sni != "" {
		ev.Destination.SNI = guestName(sni)
		ev.Destination.Host = guestName(strings.ToLower(strings.TrimSuffix(sni, ".")))
	}
	ev.Verdict = policy.Deny.String()

	switch r.Chain {
	case ChainSNIMissing:
		ev.Reason = ReasonSNIMissing
		return ev
	case ChainProtocol:
		ev.Reason = ReasonProtocolUnsupported
		return ev
	case ChainPolicyUnknown:
		ev.Reason = ReasonPolicyUnknown
		return ev
	}
	p, ok := c.Tables.Policy(r.Policy)
	var d policy.Decision
	if ok {
		d = p.Decide(policy.Input{Leg: policy.LegTLS, Host: sni, Port: port})
	}
	allowed := map[string]policy.Verdict{ChainPassthrough: policy.Passthrough, ChainMITM: policy.Inspect}
	if want, allow := allowed[r.Chain]; allow {
		ev.Decision, ev.Reason, ev.Verdict = "allow", ReasonRuleMatched, want.String()
		if ok && d.Verdict == want {
			ev.setRule(d.Rule, false)
			ev.setMode(d.Audit)
		} else {
			if c.Metrics != nil {
				c.Metrics.RuleUnrecovered.Inc()
			}
			c.Log.Warn("allowed connection whose rule cannot be recovered", "chain", r.Chain, "policy", r.Policy, "sni", sni, "known", ok)
		}
		return ev
	}
	if d.Reason == policy.ReasonPolicyRejected {
		ev.Reason = ReasonPolicyRejected
		ev.setRule(d.Rule, true)
	} else {
		ev.Reason = ReasonNotCovered
	}
	return ev
}

// maxRecord bounds one record; a longer line is skipped as malformed.
const maxRecord = 256 << 10

// punchEvery is how much consumed log is freed at a time.
const punchEvery = 1 << 20

// Run follows the file until ctx ends. Progress is recorded in Path.offset
// after each record, so a restart resumes after the last record handled
// (a crash between writing an event and recording it repeats that one
// event). Consumed parts of the file are freed with a hole punch, so it
// takes no space although Envoy only ever appends to it.
func (c *ConnLog) Run(ctx context.Context) error {
	poll := c.Poll
	if poll == 0 {
		poll = 50 * time.Millisecond
	}
	of, err := os.OpenFile(c.Path+".offset", os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return fmt.Errorf("connection log offset: %w", err)
	}
	defer of.Close()
	off := readOffset(of)
	if off > 0 {
		c.Log.Info("connection log resumed", "path", c.Path, "offset", off)
	}
	var f *os.File
	defer func() {
		if f != nil {
			_ = f.Close()
		}
	}()
	buf := make([]byte, maxRecord)
	punched := int64(0)
	skipping := false
	wait := func() bool {
		select {
		case <-ctx.Done():
			return false
		case <-time.After(poll):
			return true
		}
	}
	for {
		if f == nil {
			f, err = os.OpenFile(c.Path, os.O_RDWR, 0)
			if errors.Is(err, fs.ErrNotExist) {
				f = nil
				if !wait() {
					return nil
				}
				continue
			}
			if err != nil {
				return fmt.Errorf("connection log: %w", err)
			}
		}
		st, err := f.Stat()
		if err != nil {
			return fmt.Errorf("connection log: %w", err)
		}
		size := st.Size()
		if size < off {
			c.Log.Warn("connection log shorter than the recorded offset; starting over", "size", size, "offset", off)
			off = 0
			writeOffset(of, off)
		}
		for off < size {
			n, _ := f.ReadAt(buf, off)
			if n == 0 {
				break
			}
			chunk := buf[:n]
			if skipping {
				i := bytes.IndexByte(chunk, '\n')
				if i < 0 {
					off += int64(n)
					continue
				}
				off += int64(i + 1)
				skipping = false
				writeOffset(of, off)
				continue
			}
			last := bytes.LastIndexByte(chunk, '\n')
			if last < 0 {
				if n == len(buf) {
					c.count("malformed")
					c.Log.Warn("connection record too long; skipped", "offset", off)
					skipping = true
					off += int64(n)
					continue
				}
				break // a record Envoy is still writing
			}
			for _, l := range bytes.Split(chunk[:last], []byte{'\n'}) {
				if len(bytes.TrimSpace(l)) > 0 {
					c.line(l)
				}
				off += int64(len(l) + 1)
				writeOffset(of, off)
			}
		}
		if c.Metrics != nil {
			c.Metrics.LagBytes.Set(float64(size - off))
		}
		if upTo := off &^ 4095; upTo-punched >= punchEvery {
			if err := punchHole(f, upTo); err != nil {
				c.Log.Warn("freeing consumed connection log", "err", err)
			}
			punched = upTo
		}
		if !wait() {
			return nil
		}
	}
}

func readOffset(f *os.File) int64 {
	b := make([]byte, 32)
	n, _ := f.ReadAt(b, 0)
	v, err := strconv.ParseInt(strings.TrimSpace(string(b[:n])), 10, 64)
	if err != nil || v < 0 {
		return 0
	}
	return v
}

// writeOffset overwrites the offset in place; a fixed width keeps the file
// one write long.
func writeOffset(f *os.File, off int64) {
	_, _ = f.WriteAt([]byte(fmt.Sprintf("%020d\n", off)), 0)
}
