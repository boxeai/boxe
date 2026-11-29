package decisionlog

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func lines(t *testing.T, b *bytes.Buffer) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, l := range strings.Split(strings.TrimSpace(b.String()), "\n") {
		if l == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("not JSON: %q", l)
		}
		out = append(out, m)
	}
	b.Reset()
	return out
}

func TestWriterCountsEveryDecisionAndWritesOneLineEach(t *testing.T) {
	out := &bytes.Buffer{}
	reg := prometheus.NewRegistry()
	w := &Writer{W: out, Component: "dns-relay", Instance: "i", Metrics: NewMetrics(reg, "dns-relay")}
	deny := Meta{Stage: "dns", Decision: "deny", Reason: "name_not_covered", Mode: "Enforce", Key: "pod-a"}
	for range 3 {
		if !w.Emit(deny, map[string]any{"msg": "boxe.decision"}) {
			t.Fatal("not written")
		}
	}
	if n := len(lines(t, out)); n != 3 {
		t.Fatalf("%d lines", n)
	}
	if got := testutil.ToFloat64(w.Metrics.Decisions.WithLabelValues("dns-relay", "dns", "deny", "name_not_covered", "", "Enforce")); got != 3 {
		t.Fatalf("decisions %v", got)
	}
	w.Count(Meta{Stage: "request", Decision: "deny", Reason: "extproc_unavailable", Mode: "Enforce"})
	if got := testutil.ToFloat64(w.Metrics.Decisions.WithLabelValues("dns-relay", "request", "deny", "extproc_unavailable", "", "Enforce")); got != 1 {
		t.Fatalf("counted %v", got)
	}
	if out.Len() != 0 {
		t.Fatal("Count wrote an event")
	}
}

func TestLimiterSuppressesPastBudgetAndSummarises(t *testing.T) {
	out := &bytes.Buffer{}
	c := &clock{t: time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC)}
	reg := prometheus.NewRegistry()
	w := &Writer{W: out, Component: "egress-gateway", Instance: "gw-1", Now: c.now,
		Limiter: &Limiter{Rate: 1, Burst: 3}, Metrics: NewMetrics(reg, "egress-gateway")}
	sbx := map[string]string{"pod_uid": "pod-a"}
	deny := Meta{Stage: "connection", Decision: "deny", Reason: "not_covered", Verdict: "Deny", Mode: "Enforce", Key: "pod-a", Sandbox: sbx}
	allow := Meta{Stage: "request", Decision: "allow", Reason: "rule_matched", Verdict: "Inspect", Mode: "Enforce", Key: "pod-a", Sandbox: sbx}
	other := Meta{Stage: "connection", Decision: "deny", Reason: "not_covered", Verdict: "Deny", Mode: "Enforce", Key: "pod-b"}

	written := 0
	for range 10 {
		if w.Emit(deny, map[string]any{"msg": "boxe.decision"}) {
			written++
		}
	}
	if w.Emit(allow, map[string]any{"msg": "boxe.decision"}) {
		written++
	}
	if written != 3 {
		t.Fatalf("written %d, want the burst of 3", written)
	}
	// Another Sandbox has its own budget.
	if !w.Emit(other, map[string]any{"msg": "boxe.decision"}) {
		t.Fatal("pod-b suppressed by pod-a's flood")
	}
	if got := testutil.ToFloat64(w.Metrics.Suppressed.WithLabelValues("egress-gateway", "connection", "deny", "not_covered")); got != 7 {
		t.Fatalf("suppressed denies %v", got)
	}
	if got := testutil.ToFloat64(w.Metrics.Decisions.WithLabelValues("egress-gateway", "connection", "deny", "not_covered", "Deny", "Enforce")); got != 11 {
		t.Fatalf("decisions %v: every decision counts, written or not", got)
	}
	lines(t, out)

	c.t = c.t.Add(10 * time.Second)
	w.Flush()
	sums := lines(t, out)
	if len(sums) != 1 {
		t.Fatalf("%d summaries", len(sums))
	}
	s := sums[0]
	if s["msg"] != "boxe.decision.suppressed" || s["suppressed"] != float64(8) || s["component"] != "egress-gateway" ||
		s["instance"] != "gw-1" || s["window_start"] != "2026-11-28T10:00:00.000Z" {
		t.Fatalf("summary %v", s)
	}
	if sb, _ := s["sandbox"].(map[string]any); sb["pod_uid"] != "pod-a" {
		t.Fatalf("summary sandbox %v", s["sandbox"])
	}
	counts, _ := s["counts"].([]any)
	if len(counts) != 2 {
		t.Fatalf("counts %v", counts)
	}
	first, _ := counts[0].(map[string]any)
	if first["stage"] != "connection" || first["decision"] != "deny" || first["count"] != float64(7) {
		t.Fatalf("counts %v", counts)
	}
	if testutil.ToFloat64(w.Metrics.Summaries) != 1 {
		t.Fatal("summary not counted")
	}
	// Refilled after 10 s at 1/s: the burst again.
	if !w.Emit(deny, map[string]any{"msg": "boxe.decision"}) {
		t.Fatal("budget did not refill")
	}
	// Nothing suppressed since: no summary.
	w.Flush()
	if n := len(lines(t, out)); n != 1 {
		t.Fatalf("%d lines after a quiet window, want the one event", n)
	}
}

func TestLimiterBoundsKeys(t *testing.T) {
	l := &Limiter{Rate: 0, Burst: 1, MaxKeys: 2}
	now := time.Now()
	for _, k := range []string{"a", "b"} {
		if !l.Allow(Meta{Key: k}, now) {
			t.Fatalf("%s suppressed", k)
		}
	}
	// c and d share the overflow bucket.
	if !l.Allow(Meta{Key: "c", Sandbox: "c"}, now) {
		t.Fatal("c suppressed")
	}
	if l.Allow(Meta{Key: "d", Sandbox: "d"}, now) {
		t.Fatal("d had its own bucket past MaxKeys")
	}
	if len(l.buckets) != 3 {
		t.Fatalf("%d buckets", len(l.buckets))
	}
	sums := l.drain(now)
	if len(sums) != 1 || sums[0].Sandbox != nil || sums[0].Suppressed != 1 {
		t.Fatalf("overflow summary %+v: it names no Sandbox", sums)
	}
}

func TestLimiterForgetsIdleBuckets(t *testing.T) {
	l := &Limiter{Rate: 10, Burst: 5}
	now := time.Now()
	l.Allow(Meta{Key: "a"}, now)
	l.drain(now)
	if len(l.buckets) != 1 {
		t.Fatal("bucket forgotten while not full")
	}
	l.drain(now.Add(time.Second))
	if len(l.buckets) != 0 {
		t.Fatal("full bucket kept")
	}
}

func TestForComponentSharesARegistry(t *testing.T) {
	reg := prometheus.NewRegistry()
	relay := NewMetrics(reg, "dns-relay")
	deliv := relay.ForComponent(reg, "ingress-delivery")
	deliv.decision(Meta{Stage: "delivery", Decision: "deny", Reason: "pod_not_on_node", Mode: "Enforce"})
	relay.decision(Meta{Stage: "dns", Decision: "allow", Reason: "name_covered", Mode: "Enforce"})
	if got := testutil.ToFloat64(relay.Decisions.WithLabelValues("ingress-delivery", "delivery", "deny", "pod_not_on_node", "", "Enforce")); got != 1 {
		t.Fatalf("delivery decisions %v", got)
	}
	if got := testutil.ToFloat64(relay.Decisions.WithLabelValues("dns-relay", "dns", "allow", "name_covered", "", "Enforce")); got != 1 {
		t.Fatalf("relay decisions %v", got)
	}
	deliv.Summaries.Inc()
	if testutil.ToFloat64(relay.Summaries) != 0 || testutil.ToFloat64(deliv.Summaries) != 1 {
		t.Fatal("summaries not per component")
	}
	if _, err := reg.Gather(); err != nil {
		t.Fatal(err)
	}
}
