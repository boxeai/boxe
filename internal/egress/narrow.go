package egress

import (
	"context"
	"io"
	"log/slog"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	kclock "k8s.io/utils/clock"

	"github.com/boxeai/boxe/internal/policy"
	"github.com/boxeai/boxe/internal/sandboxbinding"
)

const (
	// NarrowingDebounce is how long policy/pod changes wait before evaluating
	// whether active Sandbox streams must be reset.
	NarrowingDebounce = 250 * time.Millisecond
	// NarrowingDebounceMax caps the debounce under sustained churn.
	NarrowingDebounceMax = 2 * time.Second
)

// NarrowingMetrics counts streams reset on policy narrowing or pod revocation.
type NarrowingMetrics struct {
	Resets *prometheus.CounterVec
}

// NewNarrowingMetrics registers boxe_egress_stream_resets_total{reason}.
func NewNarrowingMetrics(reg prometheus.Registerer) *NarrowingMetrics {
	m := &NarrowingMetrics{
		Resets: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "boxe_egress_stream_resets_total",
			Help: "Open CONNECT streams reset by boxe-egress because policy narrowed or pod binding ended.",
		}, []string{"reason"}),
	}
	reg.MustRegister(m.Resets)
	return m
}

// StreamTracker tracks active CONNECT streams per podUID and cancels them
// immediately when a Sandbox's effective EgressPolicy narrows or its pod/binding
// is revoked. Because enforcement happens directly in boxe-egress, there is no
// multi-component narrowing window.
type StreamTracker struct {
	TrustDomain string
	Cluster     Cluster
	Policies    Policies
	Metrics     *NarrowingMetrics
	Clock       kclock.WithDelayedExecution
	Log         *slog.Logger

	mu       sync.Mutex
	pods     map[string]*trackedPod // podUID -> state
	debounce kclock.Timer
	burst    time.Time
	gen      uint64
	closed   bool
	work     sync.WaitGroup
}

type trackedPod struct {
	namespace string
	podName   string
	sbxUID    string
	spiffeID  string
	slots     []policy.Slot
	known     bool
	streams   map[uint64]context.CancelFunc
}

func (t *StreamTracker) clk() kclock.WithDelayedExecution {
	if t.Clock == nil {
		return kclock.RealClock{}
	}
	return t.Clock
}

func (t *StreamTracker) log() *slog.Logger {
	if t.Log == nil {
		return slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return t.Log
}

// Register records an active CONNECT stream for b with baseline slots and
// returns a function to unregister it when the stream ends.
func (t *StreamTracker) Register(b sandboxbinding.Binding, pol *policy.Policy, cancel context.CancelFunc) func() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return func() {}
	}
	if t.pods == nil {
		t.pods = map[string]*trackedPod{}
	}
	uid := string(b.PodUID)
	tp, ok := t.pods[uid]
	if !ok {
		tp = &trackedPod{
			namespace: b.Namespace,
			podName:   b.PodName,
			sbxUID:    string(b.SandboxUID),
			spiffeID:  b.SPIFFEID,
			streams:   map[uint64]context.CancelFunc{},
		}
		if pol != nil {
			tp.slots = pol.Slots()
			tp.known = true
		}
		t.pods[uid] = tp
	}
	t.gen++
	id := t.gen
	tp.streams[id] = cancel
	return func() {
		t.mu.Lock()
		defer t.mu.Unlock()
		if cur, ok := t.pods[uid]; ok {
			delete(cur.streams, id)
			if len(cur.streams) == 0 {
				delete(t.pods, uid)
			}
		}
	}
}

// ActiveCount returns the number of active streams currently tracked for podUID.
func (t *StreamTracker) ActiveCount(podUID string) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	if tp, ok := t.pods[podUID]; ok {
		return len(tp.streams)
	}
	return 0
}

// Changed schedules a debounced check of all tracked Sandboxes.
func (t *StreamTracker) Changed() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed || len(t.pods) == 0 {
		return
	}
	if t.debounce != nil {
		t.debounce.Stop()
	}
	now := t.clk().Now()
	if t.burst.IsZero() {
		t.burst = now
	}
	delay := min(NarrowingDebounce, t.burst.Add(NarrowingDebounceMax).Sub(now))
	t.gen++
	gen := t.gen
	t.debounce = t.clk().AfterFunc(max(delay, 0), func() {
		t.work.Add(1)
		go func() {
			defer t.work.Done()
			t.evaluate(gen)
		}()
	})
}

// Close cancels pending timers and waits for in-flight evaluations.
func (t *StreamTracker) Close() {
	t.mu.Lock()
	t.closed = true
	if t.debounce != nil {
		t.debounce.Stop()
	}
	for _, tp := range t.pods {
		for _, cancel := range tp.streams {
			cancel()
		}
	}
	t.pods = nil
	t.mu.Unlock()
	t.work.Wait()
}

func (t *StreamTracker) evaluate(gen uint64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return
	}
	if gen == t.gen {
		t.burst = time.Time{}
	}
	if t.Cluster == nil || t.Policies == nil {
		return
	}
	clusterReady := t.Cluster.Ready() == nil
	for uid, tp := range t.pods {
		if !clusterReady {
			continue
		}
		pod, ok := t.Cluster.PodByUID(uid)
		if !ok || pod.DeletionTimestamp != nil || (pod.Status.Phase != corev1.PodRunning && pod.Status.Phase != corev1.PodPending) {
			t.cancelAllLocked(uid, tp, "pod_revoked")
			continue
		}
		sbxName := sandboxbinding.SandboxName(pod)
		sbx, ok := t.Cluster.Sandbox(pod.Namespace, sbxName)
		if !ok || string(sbx.UID) != tp.sbxUID {
			t.cancelAllLocked(uid, tp, "binding_revoked")
			continue
		}
		b := sandboxbinding.Compute(pod, sbx, t.TrustDomain)
		if !b.State.HasIdentity() || b.SPIFFEID != tp.spiffeID {
			t.cancelAllLocked(uid, tp, "binding_revoked")
			continue
		}
		pol, err := t.Policies.Policy(b.Namespace, b.SelectionLabels)
		if err != nil {
			continue // unknown: keep baseline
		}
		slots := pol.Slots()
		if !tp.known {
			tp.slots, tp.known = slots, true
			continue
		}
		additive := policy.Additive(tp.slots, slots)
		tp.slots = slots
		if !additive {
			t.cancelAllLocked(uid, tp, "policy_narrowed")
		}
	}
}

func (t *StreamTracker) cancelAllLocked(uid string, tp *trackedPod, reason string) {
	n := len(tp.streams)
	if n == 0 {
		return
	}
	for _, cancel := range tp.streams {
		cancel()
	}
	msg := "reset open CONNECT streams immediately"
	if reason == "policy_narrowed" {
		msg = "egress policy narrowed; resetting open CONNECT streams"
	}
	t.log().Warn(msg, "pod", tp.namespace+"/"+tp.podName, "pod_uid", uid, "count", n, "reason", reason)
	if t.Metrics != nil {
		t.Metrics.Resets.WithLabelValues(reason).Add(float64(n))
	}
}
