package egress

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/tools/cache"
	clocktesting "k8s.io/utils/clock/testing"

	"github.com/samueltorres/boxe/internal/freshness"
)

// TestStaleViewRefusesEveryDecision: with a freshness tracker, a stale
// view makes the cluster unready (identity_state_unknown) and every policy
// unknown (policy_unknown), whatever the caches hold; proven fresh, the
// caches decide again.
func TestStaleViewRefusesEveryDecision(t *testing.T) {
	clk := clocktesting.NewFakeClock(time.Unix(1_000_000, 0))
	tr := freshness.New(clk, nil)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	w := &Watcher{Log: log, podH: &health{name: "Pod", log: log}, sbxH: &health{name: "Sandbox", log: log}}
	WithFreshness(tr)(w)
	w.podH.synced.Store(true)
	w.sbxH.synced.Store(true)
	ok := &cache.ListWatch{
		ListWithContextFunc: func(context.Context, metav1.ListOptions) (runtime.Object, error) { return &metav1.List{}, nil },
		WatchFuncWithContext: func(context.Context, metav1.ListOptions) (watch.Interface, error) {
			return watch.NewFake(), nil
		},
	}
	lw := w.tracked("Pod", ok)

	stale := func() {
		t.Helper()
		if err := w.Ready(); err == nil || !strings.Contains(err.Error(), "stale") {
			t.Fatalf("Ready on a stale view: %v, want a stale error", err)
		}
		if err := w.PoliciesReady(); err == nil {
			t.Fatal("PoliciesReady on a stale view: nil")
		}
		if _, err := w.Policy("ns", map[string]string{"a": "b"}); !errors.Is(err, ErrPolicyUnknown) {
			t.Fatalf("Policy on a stale view: %v, want ErrPolicyUnknown", err)
		}
	}
	stale() // not yet proven
	if _, err := lw.ListWithContext(context.Background(), metav1.ListOptions{}); err != nil {
		t.Fatal(err)
	}
	stale() // a watch, no heartbeat
	tr.Heartbeat(nil)
	if err := w.Ready(); err != nil {
		t.Fatalf("Ready once proven fresh: %v", err)
	}
	clk.Step(freshness.StaleAfter + time.Second)
	stale() // the heartbeat went quiet
	tr.Heartbeat(nil)
	if err := w.Ready(); err != nil {
		t.Fatalf("Ready once fresh again: %v", err)
	}
}

// TestNoTrackerNoFreshnessCheck: without WithFreshness (boxe-controller's
// watcher) readiness is the caches' alone.
func TestNoTrackerNoFreshnessCheck(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	w := &Watcher{Log: log, podH: &health{name: "Pod", log: log}, sbxH: &health{name: "Sandbox", log: log}}
	w.podH.synced.Store(true)
	w.sbxH.synced.Store(true)
	if err := w.Ready(); err != nil {
		t.Fatalf("Ready without a tracker: %v", err)
	}
}
