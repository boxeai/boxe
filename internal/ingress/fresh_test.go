package ingress

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"
	clocktesting "k8s.io/utils/clock/testing"

	"github.com/samueltorres/boxe/internal/freshness"
)

// TestStaleViewRefusesEveryDecision: with a freshness tracker, a stale
// view makes the cluster unready (identity_state_unknown) and the
// IngressPolicies unreadable (policy_unknown), whatever the caches hold;
// proven fresh, the caches decide again.
func TestStaleViewRefusesEveryDecision(t *testing.T) {
	clk := clocktesting.NewFakeClock(time.Unix(1_000_000, 0))
	tr := freshness.New(clk, nil)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	w := &Watcher{Log: log, podH: &health{name: "Pod", log: log}, sbxH: &health{name: "Sandbox", log: log}, nodeH: &health{name: "Node", log: log}}
	WithFreshness(tr)(w)
	for _, h := range []*health{w.podH, w.sbxH, w.nodeH} {
		h.fresh = tr.Watch(h.name)
		h.synced.Store(true)
	}
	// Each informer's list-watch reports to its health and its freshness
	// watch.
	lw := reporting(func(context.Context, metav1.ListOptions) (runtime.Object, error) { return &metav1.List{}, nil },
		func(context.Context, metav1.ListOptions) (watch.Interface, error) { return watch.NewFake(), nil }, w.podH)

	stale := func() {
		t.Helper()
		if err := w.Ready(); err == nil || !strings.Contains(err.Error(), "stale") {
			t.Fatalf("Ready on a stale view: %v, want a stale error", err)
		}
		if err := w.PoliciesReady(); err == nil || !strings.Contains(err.Error(), "stale") {
			t.Fatalf("PoliciesReady on a stale view: %v", err)
		}
		if _, err := w.Policies("ns"); err == nil {
			t.Fatal("Policies on a stale view: nil error")
		}
	}
	stale()
	if _, err := lw.ListWithContext(context.Background(), metav1.ListOptions{}); err != nil {
		t.Fatal(err)
	}
	tr.Heartbeat(nil)
	stale() // Sandbox and Node never listed: not every watch established
	for _, h := range []*health{w.sbxH, w.nodeH} {
		l := reporting(func(context.Context, metav1.ListOptions) (runtime.Object, error) { return &metav1.List{}, nil },
			func(context.Context, metav1.ListOptions) (watch.Interface, error) { return watch.NewFake(), nil }, h)
		if _, err := l.ListWithContext(context.Background(), metav1.ListOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	tr.Heartbeat(nil)
	if err := w.Ready(); err != nil {
		t.Fatalf("Ready once proven fresh: %v", err)
	}
	clk.Step(freshness.StaleAfter + time.Second)
	stale()
}
