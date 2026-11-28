package egress

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/samueltorres/boxe/internal/decisionlog"
	"github.com/samueltorres/boxe/internal/policy"
)

func connLogHarness(t *testing.T, out *syncBuffer) (*ConnLog, string, *decisionlog.Metrics) {
	t.Helper()
	p := samplePolicy()
	table := NewTable(p)
	tables := &Tables{Recent: time.Minute, Retain: time.Hour}
	tables.SetLive(map[string]Table{table.Key: table}, map[string]*policy.Policy{table.Key: p})
	reg := prometheus.NewRegistry()
	dm := decisionlog.NewMetrics(reg, "egress-gateway")
	return &ConnLog{Tables: tables, Events: &Events{W: out, Instance: "i", Metrics: dm}, Metrics: NewConnLogMetrics(reg),
		Log: slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)), Poll: 5 * time.Millisecond}, table.Key, dm
}

// syncBuffer is a bytes.Buffer safe for the tail goroutine.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) take(t *testing.T) []map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	h := &harness{out: &s.b}
	return h.events(t)
}

// record is a connection-log line. src is "listener", or "connected" and
// "ended" for the passthrough tcp_proxy's two records.
func record(key, src, chain, sni, port, upstream string) string {
	sbx, _ := json.Marshal(EventSandbox{SPIFFEID: "spiffe://boxe.local/ns/team/direct/s", Namespace: "team", Name: "s", SandboxName: "s", SandboxUID: "su", PodUID: "pu"})
	m := map[string]any{"src": src, "start": "2026-11-28T10:15:02.118Z", "chain": chain, "policy": key, "sandbox": string(sbx),
		"tunnel_id": "t1", "authority": "203.0.113.10:" + port, "port": port}
	switch src {
	case "connected":
		m["src"], m["type"] = "tcp_proxy", "TcpUpstreamConnected"
	case "ended":
		m["src"], m["type"] = "tcp_proxy", "TcpConnectionEnd"
	}
	if sni != "" {
		m["sni"] = sni
	} else {
		m["sni"] = nil
	}
	if upstream != "" {
		m["upstream"] = upstream
	}
	b, _ := json.Marshal(m)
	return string(b)
}

func TestConnLogEvents(t *testing.T) {
	out := &syncBuffer{}
	c, key, dm := connLogHarness(t, out)
	for _, tc := range []struct {
		name string
		rec  string
		want map[string]any // nil: no event
	}{
		{"passthrough connected", record(key, "connected", ChainPassthrough, "pinned.example.com", "8443", "93.184.215.14:8443"),
			map[string]any{"stage": "connection", "decision": "allow", "reason": "rule_matched", "verdict": "Passthrough",
				"policy.name": "a", "rule.index": 1, "rule.type": "tlsPassthrough", "rule.host": "pinned.example.com",
				"destination.sni": "pinned.example.com", "destination.host": "pinned.example.com", "destination.port": 8443,
				"destination.transport": "tls", "tunnel_id": "t1", "sandbox.pod_uid": "pu", "time": "2026-11-28T10:15:02.118Z"}},
		{"passthrough closed after connecting: already reported", record(key, "ended", ChainPassthrough, "pinned.example.com", "443", "93.184.215.14:443"), nil},
		{"passthrough's listener record: reported by its tcp_proxy", record(key, "listener", ChainPassthrough, "pinned.example.com", "443", ""), nil},
		{"passthrough whose upstream never connected", record(key, "ended", ChainPassthrough, "q.pass.example.com", "443", ""),
			map[string]any{"decision": "allow", "rule.host": "*.pass.example.com"}},
		{"inspected connection", record(key, "listener", ChainMITM, "a.svc.example.com", "443", ""),
			map[string]any{"stage": "connection", "decision": "allow", "reason": "rule_matched", "verdict": "Inspect",
				"policy.name": "a", "rule.index": 0, "rule.type": "https", "rule.host": "*.svc.example.com",
				"destination.sni": "a.svc.example.com", "destination.host": "a.svc.example.com", "destination.port": 443,
				"destination.transport": "tls", "sandbox.pod_uid": "pu"}},
		{"inspected connection, policy key gone", record("p-gone", "listener", ChainMITM, "api.example.com", "443", ""),
			map[string]any{"decision": "allow", "verdict": "Inspect", "policy": nil, "rule": nil}},
		{"cleartext connection: its requests decide", record(key, "listener", ChainCleartext, "", "80", ""), nil},
		{"not covered", record(key, "listener", ChainDenyTLS, "other.org", "443", ""),
			map[string]any{"decision": "deny", "reason": "not_covered", "verdict": "Deny", "policy": nil, "rule": nil, "destination.sni": "other.org"}},
		{"rejected policy", record(key, "listener", ChainDenyTLS, "x.svc.example.com", "443", ""),
			map[string]any{"decision": "deny", "reason": "policy_rejected", "policy.rejected": true, "rule.host": "x.svc.example.com"}},
		{"no server name", record(key, "listener", ChainSNIMissing, "", "443", ""),
			map[string]any{"reason": "sni_missing", "destination.sni": nil, "destination.transport": "tls"}},
		{"unknown protocol", record(key, "listener", ChainProtocol, "", "22", ""),
			map[string]any{"reason": "protocol_unsupported", "destination.transport": nil, "destination.port": 22}},
		{"unknown policy key", record(key, "listener", ChainPolicyUnknown, "a", "443", ""),
			map[string]any{"reason": "policy_unknown"}},
		{"tcp_proxy record of a deny chain", record(key, "connected", ChainDenyTLS, "other.org", "443", ""), nil},
		{"periodic tcp_proxy record", strings.Replace(record(key, "connected", ChainPassthrough, "pinned.example.com", "443", "x"), "TcpUpstreamConnected", "TcpPeriodic", 1), nil},
		{"unknown chain", record(key, "listener", "bogus", "other.org", "443", ""), nil},
		{"extproc_unavailable is counted, not re-emitted", `{"src":"extproc_unavailable","stage":"request"}`, nil},
		{"not JSON", `{"src":`, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c.line([]byte(tc.rec))
			evs := out.take(t)
			if tc.want == nil {
				if len(evs) != 0 {
					t.Fatalf("emitted %v", evs)
				}
				return
			}
			if len(evs) != 1 {
				t.Fatalf("%d events", len(evs))
			}
			expectFields(t, evs[0], tc.want)
		})
	}
	if got := testutil.ToFloat64(dm.Decisions.WithLabelValues("egress-gateway", "request", "deny", "extproc_unavailable", "", "Enforce")); got != 1 {
		t.Errorf("extproc_unavailable counted %v times", got)
	}
	if got := testutil.ToFloat64(c.Metrics.RuleUnrecovered); got != 1 {
		t.Errorf("rule_unrecovered %v", got)
	}
	if got := testutil.ToFloat64(c.Metrics.Records.WithLabelValues("malformed")); got != 3 {
		t.Errorf("malformed %v", got)
	}
}

// TestConnLogTail follows the file as Envoy writes it: partial lines wait,
// a restart resumes after the last handled record, and nothing is read
// twice.
func TestConnLogTail(t *testing.T) {
	dir := t.TempDir()
	out := &syncBuffer{}
	c, key, _ := connLogHarness(t, out)
	c.Path = filepath.Join(dir, "connections.log")
	f, err := os.OpenFile(c.Path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	run := func() (stop func()) {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { _ = c.Run(ctx); close(done) }()
		return func() { cancel(); <-done }
	}
	waitEvents := func(n int) []map[string]any {
		t.Helper()
		var got []map[string]any
		deadline := time.Now().Add(5 * time.Second)
		for len(got) < n && time.Now().Before(deadline) {
			got = append(got, out.take(t)...)
			time.Sleep(10 * time.Millisecond)
		}
		time.Sleep(50 * time.Millisecond)
		got = append(got, out.take(t)...)
		if len(got) != n {
			t.Fatalf("%d events, want %d: %v", len(got), n, got)
		}
		return got
	}

	stop := run()
	deny := record(key, "listener", ChainDenyTLS, "other.org", "443", "")
	_, _ = f.WriteString(deny + "\n")
	waitEvents(1)
	// Half a record: nothing until the rest arrives.
	_, _ = f.WriteString(deny[:20])
	time.Sleep(50 * time.Millisecond)
	if evs := out.take(t); len(evs) != 0 {
		t.Fatalf("event from a partial record: %v", evs)
	}
	_, _ = f.WriteString(deny[20:] + "\n")
	waitEvents(1)
	stop()

	// Written while boxe-extproc is down: read after the restart, once.
	_, _ = f.WriteString(record(key, "listener", ChainSNIMissing, "", "443", "") + "\n" + record(key, "listener", ChainProtocol, "", "22", "") + "\n")
	stop = run()
	evs := waitEvents(2)
	if evs[0]["reason"] != "sni_missing" || evs[1]["reason"] != "protocol_unsupported" {
		t.Fatalf("order %v", evs)
	}
	stop()
	stop = run()
	waitEvents(0)
	stop()
}

// TestEventsBudgetPerSandbox: the gateway's events spend their Sandbox's
// budget (by pod UID); events without a Sandbox share one.
func TestEventsBudgetPerSandbox(t *testing.T) {
	out := &syncBuffer{}
	reg := prometheus.NewRegistry()
	e := &Events{W: out, Instance: "i", Limiter: &decisionlog.Limiter{Rate: 0, Burst: 1}, Metrics: decisionlog.NewMetrics(reg, "egress-gateway")}
	emit := func(pod string) {
		ev := e.newEvent(StageConnect, "deny", ReasonCertificateInvalid)
		if pod != "" {
			ev.Sandbox = &EventSandbox{PodUID: pod}
		}
		e.Emit(ev)
	}
	emit("a")
	emit("a")
	emit("b")
	emit("")
	emit("")
	if n := len(out.take(t)); n != 3 {
		t.Fatalf("%d events written, want one per budget", n)
	}
	if got := testutil.ToFloat64(e.Metrics.Suppressed.WithLabelValues("egress-gateway", "connect", "deny", "certificate_invalid")); got != 2 {
		t.Fatalf("suppressed %v", got)
	}
	if got := testutil.ToFloat64(e.Metrics.Decisions.WithLabelValues("egress-gateway", "connect", "deny", "certificate_invalid", "", "Enforce")); got != 5 {
		t.Fatalf("decisions %v", got)
	}
}
