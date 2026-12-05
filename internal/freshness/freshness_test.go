package freshness

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/tools/cache"
	clocktesting "k8s.io/utils/clock/testing"
)

type fixture struct {
	t     *testing.T
	clock *clocktesting.FakeClock
	tr    *Tracker
	pods  *Watch
	pols  *Watch

	mu      sync.Mutex
	changes []bool
}

func newFixture(t *testing.T) *fixture {
	f := &fixture{t: t, clock: clocktesting.NewFakeClock(time.Unix(1_000_000, 0))}
	f.tr = New(f.clock, nil)
	f.tr.OnChange = func(stale bool) { f.mu.Lock(); f.changes = append(f.changes, stale); f.mu.Unlock() }
	f.pods = f.tr.Watch("pods")
	f.pols = f.tr.Watch("egresspolicies")
	return f
}

// fresh makes the tracker fresh: both watches open, one heartbeat.
func (f *fixture) fresh() {
	f.t.Helper()
	f.pods.opened()
	f.pols.opened()
	f.tr.Heartbeat(nil)
	f.want(false)
}

func (f *fixture) step(d time.Duration) { f.clock.Step(d) }

func (f *fixture) want(stale bool) {
	f.t.Helper()
	if got := f.tr.Stale(); got != stale {
		f.t.Fatalf("at +%s: stale = %v, want %v (%v)", f.clock.Since(time.Unix(1_000_000, 0)), got, stale, f.tr.Err())
	}
	if err := f.tr.Err(); (err != nil) != stale {
		f.t.Fatalf("Err() = %v with stale %v", err, stale)
	}
}

func (f *fixture) wantChanges(want ...bool) {
	f.t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.changes) != len(want) {
		f.t.Fatalf("changes %v, want %v", f.changes, want)
	}
	for i := range want {
		if f.changes[i] != want[i] {
			f.t.Fatalf("changes %v, want %v", f.changes, want)
		}
	}
}

// Stale until positive proof: every watch established and a heartbeat.
func TestStartsStaleUntilProven(t *testing.T) {
	f := newFixture(t)
	f.want(true)
	f.tr.Heartbeat(nil)
	f.want(true) // no watch yet
	f.pods.listed()
	f.want(true) // the policy watch not yet
	f.pols.opened()
	f.want(false)
	f.wantChanges(false)
}

func TestHeartbeatDeadline(t *testing.T) {
	f := newFixture(t)
	f.fresh()
	f.step(10 * time.Second)
	f.tr.Heartbeat(errors.New("timeout"))
	f.step(19 * time.Second) // 29 s after the last success
	f.want(false)
	f.step(time.Second) // 30 s
	f.want(true)
	f.wantChanges(false, true)
}

func TestHeartbeatsKeepFresh(t *testing.T) {
	f := newFixture(t)
	f.fresh()
	for range 10 {
		f.step(10 * time.Second)
		f.tr.Heartbeat(nil)
		f.want(false)
	}
}

// A watch whose channel closed is stale 30 s later unless re-established.
func TestWatchDeadline(t *testing.T) {
	f := newFixture(t)
	f.fresh()
	f.pods.closed()
	f.step(29 * time.Second)
	f.tr.Heartbeat(nil)
	f.want(false)
	f.pods.opened() // re-established in time
	f.step(time.Hour)
	f.tr.Heartbeat(nil)
	f.want(false)

	f.pols.closed()
	f.step(29 * time.Second)
	f.tr.Heartbeat(nil)
	f.want(false)
	f.step(time.Second)
	f.want(true) // one informer's watch is enough, the other is open
}

// A successful List establishes the watch until a channel closes.
func TestListEstablishes(t *testing.T) {
	f := newFixture(t)
	f.fresh()
	f.pods.closed()
	f.step(20 * time.Second)
	f.pods.listed()
	f.step(20 * time.Second)
	f.tr.Heartbeat(nil)
	f.want(false)
}

// Fresh again only once the watch is re-established and a heartbeat
// succeeds, both after the node went stale.
func TestRecovery(t *testing.T) {
	f := newFixture(t)
	f.fresh()
	f.pods.closed()
	f.pols.closed()
	f.step(30 * time.Second)
	f.want(true)
	f.tr.Heartbeat(nil) // the API is back, the watches are not
	f.want(true)
	f.pods.opened()
	f.want(true)
	f.pols.opened()
	f.want(false) // the heartbeat above came after the stale onset
	f.wantChanges(false, true, false)

	// Stale by heartbeat: re-established watches do not prove it; a new
	// heartbeat must succeed.
	f.step(30 * time.Second)
	f.want(true)
	f.pods.closed()
	f.pods.opened()
	f.want(true)
	f.step(5 * time.Second)
	f.tr.Heartbeat(nil)
	f.want(false)
	f.wantChanges(false, true, false, true, false)
}

// A heartbeat from before the stale onset does not count for recovery.
func TestRecoveryNeedsANewHeartbeat(t *testing.T) {
	f := newFixture(t)
	f.fresh()
	f.step(25 * time.Second)
	f.tr.Heartbeat(nil) // the last success
	f.pods.closed()
	f.step(30 * time.Second)
	f.want(true)
	f.pods.opened()
	f.want(true) // the heartbeat at +25 s predates the onset
	f.tr.Heartbeat(nil)
	f.want(false)
}

func TestRunHeartbeatsEvery10sWith5sTimeout(t *testing.T) {
	f := newFixture(t)
	f.pods.opened()
	f.pols.opened()
	var calls atomic.Int32
	var hang atomic.Bool
	var deadlines atomic.Int32
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		f.tr.Run(ctx, func(ctx context.Context) error {
			calls.Add(1)
			if hang.Load() {
				<-ctx.Done()
				deadlines.Add(1)
				return ctx.Err()
			}
			return nil
		})
	}()
	t.Cleanup(func() { cancel(); <-done })
	eventually(t, "first heartbeat at once", func() bool { return calls.Load() == 1 && !f.tr.Stale() })
	waiters(t, f.clock)
	f.step(9 * time.Second)
	time.Sleep(20 * time.Millisecond)
	if calls.Load() != 1 {
		t.Fatalf("%d heartbeats before 10 s", calls.Load())
	}
	f.step(time.Second)
	eventually(t, "second heartbeat at 10 s", func() bool { return calls.Load() == 2 })

	hang.Store(true)
	waiters(t, f.clock)
	f.step(10 * time.Second) // third, hangs
	eventually(t, "third heartbeat started", func() bool { return calls.Load() == 3 })
	f.step(4 * time.Second)
	time.Sleep(20 * time.Millisecond)
	if deadlines.Load() != 0 {
		t.Fatal("heartbeat cancelled before 5 s")
	}
	f.step(time.Second)
	eventually(t, "heartbeat cancelled at 5 s", func() bool { return deadlines.Load() == 1 })
	// Last success at +10 s: stale at +40 s.
	for i := 0; i < 26; i++ {
		f.step(time.Second)
		time.Sleep(5 * time.Millisecond)
	}
	eventually(t, "stale 30 s after the last successful heartbeat", func() bool { return f.tr.Stale() })
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func waiters(t *testing.T, c *clocktesting.FakeClock) {
	t.Helper()
	eventually(t, "timers armed", c.HasWaiters)
}

// fakeLW is a ListerWatcher whose watches are watch.FakeWatchers.
type fakeLW struct {
	mu      sync.Mutex
	listErr error
	watches []*watch.FakeWatcher
}

func (l *fakeLW) ListWithContext(context.Context, metav1.ListOptions) (runtime.Object, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.listErr != nil {
		return nil, l.listErr
	}
	return &metav1.List{}, nil
}

func (l *fakeLW) WatchWithContext(context.Context, metav1.ListOptions) (watch.Interface, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	w := watch.NewFake()
	l.watches = append(l.watches, w)
	return w, nil
}

var _ cache.ListerWatcherWithContext = &fakeLW{}

// The wrapper: a successful List or Watch establishes, the watch's channel
// closing (by the server, or Stop) ends it, and events pass through.
func TestWrap(t *testing.T) {
	f := newFixture(t)
	f.pols.opened()
	f.tr.Heartbeat(nil)
	inner := &fakeLW{listErr: errors.New("down")}
	lw := f.pods.Wrap(inner)
	ctx := context.Background()
	if _, err := lw.ListWithContext(ctx, metav1.ListOptions{}); err == nil {
		t.Fatal("list error swallowed")
	}
	f.want(true)
	inner.listErr = nil
	if _, err := lw.ListWithContext(ctx, metav1.ListOptions{}); err != nil {
		t.Fatal(err)
	}
	f.want(false)

	w, err := lw.WatchWithContext(ctx, metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	go inner.watches[0].Add(&metav1.PartialObjectMetadata{ObjectMeta: metav1.ObjectMeta{Name: "x"}})
	select {
	case ev := <-w.ResultChan():
		if ev.Type != watch.Added {
			t.Fatalf("event %v", ev)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("event not passed through")
	}
	// The server ends the watch: the channel closes.
	inner.watches[0].Stop()
	select {
	case _, ok := <-w.ResultChan():
		if ok {
			t.Fatal("event after close")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("wrapped channel not closed")
	}
	f.step(30 * time.Second)
	f.tr.Heartbeat(nil)
	f.want(true)

	// The consumer stops a watch without reading: ended too.
	w2, _ := lw.WatchWithContext(ctx, metav1.ListOptions{})
	f.want(false)
	w2.Stop()
	eventually(t, "Stop ends the watch", func() bool {
		f.pods.t.mu.Lock()
		defer f.pods.t.mu.Unlock()
		return !f.pods.established
	})
}

// SetTiming shortens the deadlines; a zero field keeps its default, and an
// interval that could not prove freshness in time is refused.
func TestSetTiming(t *testing.T) {
	f := newFixture(t)
	if err := f.tr.SetTiming(Timing{StaleAfter: 10 * time.Second, HeartbeatEvery: 3 * time.Second, HeartbeatTimeout: 2 * time.Second}); err != nil {
		t.Fatal(err)
	}
	f.fresh()
	f.step(9 * time.Second)
	f.want(false)
	f.step(time.Second)
	f.want(true)

	g := newFixture(t)
	if err := g.tr.SetTiming(Timing{StaleAfter: 20 * time.Second}); err != nil {
		t.Fatal(err)
	}
	if got := g.tr.Timing(); got.HeartbeatEvery != HeartbeatEvery || got.HeartbeatTimeout != HeartbeatTimeout {
		t.Errorf("zero fields not defaulted: %+v", got)
	}
	for _, bad := range []Timing{
		{StaleAfter: 10 * time.Second}, // the default 10 s heartbeat is not inside it
		{StaleAfter: 30 * time.Second, HeartbeatEvery: 5 * time.Second, HeartbeatTimeout: 6 * time.Second},
		{StaleAfter: -time.Second},
	} {
		if err := g.tr.SetTiming(bad); err == nil {
			t.Errorf("SetTiming(%+v) accepted", bad)
		}
	}
}

// A view stale only because ignored watches are lost is fresh for
// ErrIgnoring; anything else (another watch, the heartbeat) is not.
func TestErrIgnoring(t *testing.T) {
	f := newFixture(t)
	f.fresh()
	if err := f.tr.ErrIgnoring("egresspolicies"); err != nil {
		t.Fatalf("fresh view: %v", err)
	}
	f.pols.closed()
	for range 4 {
		f.step(10 * time.Second)
		f.tr.Heartbeat(nil)
	}
	f.want(true)
	if err := f.tr.ErrIgnoring("egresspolicies"); err != nil {
		t.Fatalf("only the ignored watch is lost, heartbeats succeed: %v", err)
	}
	if f.tr.ErrIgnoring("other") == nil {
		t.Fatal("the lost watch is not ignored, yet the view counts as fresh")
	}
	// The heartbeat fails past stale-after: stale for every part.
	for range 4 {
		f.step(10 * time.Second)
		f.tr.Heartbeat(errors.New("timeout"))
	}
	if f.tr.ErrIgnoring("egresspolicies") == nil {
		t.Fatal("no heartbeat for 40 s, yet fresh ignoring the policy watch")
	}
	f.tr.Heartbeat(nil)
	if err := f.tr.ErrIgnoring("egresspolicies"); err != nil {
		t.Fatalf("heartbeat back: %v", err)
	}
	// Another watch lost: stale for the part ignoring only the policies.
	f.pods.closed()
	if f.tr.ErrIgnoring("egresspolicies") == nil {
		t.Fatal("the pods watch is lost, yet fresh ignoring only the policy watch")
	}
}
