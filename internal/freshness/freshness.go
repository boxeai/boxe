// Package freshness judges whether a component's view of the API is fresh
// (docs/dev/architecture.md, "Freshness"): from positive proof, never from
// error callbacks, which client-go does not make when a watch dies with its
// connection. boxe-node and the two gateways' processors use it.
//
// Two signals:
//
//   - Watches. Every informer's ListerWatcher is wrapped (Watch.Wrap). A
//     watch counts as established from a successful List or Watch call
//     until the channel of the watch closes. Each informer is its own
//     Watch: one whose watch has not been established for StaleAfter makes
//     the node stale, whatever the others do.
//   - Heartbeat. Run calls a GET the component chooses (boxe-node: its own
//     Node object; a gateway: its policy CRD) every HeartbeatEvery, each
//     with a HeartbeatTimeout deadline. No success for StaleAfter makes the
//     view stale.
//
// The three timings are the defaults of Timing; SetTiming changes them.
//
// The view is stale from the start until both are proven, and once stale is
// fresh again only when every watch is established and a heartbeat has
// succeeded since it went stale.
package freshness

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/tools/cache"
	"k8s.io/utils/clock"
)

// The defaults of Timing.
const (
	StaleAfter       = 30 * time.Second
	HeartbeatEvery   = 10 * time.Second
	HeartbeatTimeout = 5 * time.Second
	// evaluateEvery is how often Run re-judges, so that the deadline is
	// noticed (and OnChange called) without waiting for a query.
	evaluateEvery = time.Second
)

// Timing is how quickly a Tracker judges. The zero value of a field means
// its default (StaleAfter, HeartbeatEvery, HeartbeatTimeout). A test
// cluster shortens them so its failure tests run faster; production keeps
// the defaults.
type Timing struct {
	StaleAfter, HeartbeatEvery, HeartbeatTimeout time.Duration
}

// withDefaults fills zero fields and checks that the heartbeat can prove
// freshness inside StaleAfter.
func (tm Timing) withDefaults() (Timing, error) {
	if tm.StaleAfter == 0 {
		tm.StaleAfter = StaleAfter
	}
	if tm.HeartbeatEvery == 0 {
		tm.HeartbeatEvery = HeartbeatEvery
	}
	if tm.HeartbeatTimeout == 0 {
		tm.HeartbeatTimeout = HeartbeatTimeout
	}
	if tm.StaleAfter < 0 || tm.HeartbeatEvery < 0 || tm.HeartbeatTimeout < 0 {
		return tm, errors.New("freshness timings must not be negative")
	}
	if tm.HeartbeatTimeout > tm.HeartbeatEvery || tm.HeartbeatEvery >= tm.StaleAfter {
		return tm, fmt.Errorf("freshness timings: want heartbeat timeout (%s) <= heartbeat interval (%s) < stale after (%s)",
			tm.HeartbeatTimeout, tm.HeartbeatEvery, tm.StaleAfter)
	}
	return tm, nil
}

// Tracker judges freshness. Safe for concurrent use.
type Tracker struct {
	// OnChange, if set, is called on every transition, outside the lock,
	// with the new state. Set it before the informers start.
	OnChange func(stale bool)
	// Subject names whose view this is, in logs and errors ("boxe-node"
	// unless set). Effect says what the component refuses while stale, for
	// the log line. Set both before Run.
	Subject, Effect string

	clock  clock.WithTicker
	log    *slog.Logger
	timing Timing

	mu       sync.Mutex
	start    time.Time
	watches  []*Watch
	lastBeat time.Time // last successful heartbeat; zero: none yet
	stale    bool
	since    time.Time // when the current state began (for stale: the deadline that passed)
	why      string    // why stale
}

// Watch is one informer's watch.
type Watch struct {
	t    *Tracker
	name string
	// Under t.mu.
	established bool
	open        int       // watches whose channel is open
	lostAt      time.Time // when it last stopped being established
}

// New returns a tracker that is stale until proven fresh.
func New(clk clock.WithTicker, log *slog.Logger) *Tracker {
	if clk == nil {
		clk = clock.RealClock{}
	}
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	now := clk.Now()
	tm, _ := Timing{}.withDefaults()
	return &Tracker{clock: clk, log: log, timing: tm, start: now, stale: true, since: now, why: "not yet proven fresh",
		Subject: "boxe-node", Effect: "the DNS relay answers SERVFAIL and ingress delivery refuses until it is fresh"}
}

// SetTiming replaces the default timings. Call it before Run.
func (t *Tracker) SetTiming(tm Timing) error {
	tm, err := tm.withDefaults()
	if err != nil {
		return err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.timing = tm
	return nil
}

// Timing returns the timings in force.
func (t *Tracker) Timing() Timing {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.timing
}

// Watch registers an informer's watch. Register every one before Run.
func (t *Tracker) Watch(name string) *Watch {
	t.mu.Lock()
	defer t.mu.Unlock()
	w := &Watch{t: t, name: name, lostAt: t.clock.Now()}
	t.watches = append(t.watches, w)
	return w
}

// Heartbeat records the outcome of one heartbeat.
func (t *Tracker) Heartbeat(err error) {
	t.update(func(now time.Time) {
		if err == nil {
			t.lastBeat = now
		}
	})
}

// Stale reports whether the view is stale now.
func (t *Tracker) Stale() bool { return t.Err() != nil }

// Err is nil while fresh, and says why while stale.
func (t *Tracker) Err() error {
	var err error
	t.update(func(time.Time) {})
	t.mu.Lock()
	if t.stale {
		err = fmt.Errorf("%s's view of the API is stale: %s", t.Subject, t.why)
	}
	t.mu.Unlock()
	return err
}

// ErrIgnoring is Err for a part of the view that does not depend on the
// named watches. While the view is stale only because some of those are
// not established, it is nil: every other watch is established, and a
// heartbeat has succeeded since the view went stale and within
// stale-after. Otherwise it is Err. A gateway judges its identity view so,
// ignoring its policy watches, so a policy watch that cannot be established
// refuses as policy_unknown, not as an unknown identity.
func (t *Tracker) ErrIgnoring(names ...string) error {
	err := t.Err()
	if err == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.clock.Now()
	if len(t.watches) == 0 || t.lastBeat.IsZero() || t.lastBeat.Before(t.since) ||
		!now.Before(t.lastBeat.Add(t.timing.StaleAfter)) {
		return err
	}
	for _, w := range t.watches {
		if !w.established && !slices.Contains(names, w.name) {
			return err
		}
	}
	return nil
}

// update applies f at the current time, re-judges and reports a transition.
func (t *Tracker) update(f func(now time.Time)) {
	t.mu.Lock()
	now := t.clock.Now()
	f(now)
	changed, stale := t.judgeLocked(now)
	cb := t.OnChange
	t.mu.Unlock()
	if changed && cb != nil {
		cb(stale)
	}
}

// judgeLocked re-judges at now and reports whether the state changed.
func (t *Tracker) judgeLocked(now time.Time) (changed, stale bool) {
	if !t.stale {
		deadline, why, ok := t.expiredLocked(now)
		if !ok {
			return false, false
		}
		t.stale, t.since, t.why = true, deadline, why
		t.log.Warn(t.Subject+"'s view of the API is stale: "+t.Effect,
			"why", why, "since", deadline.UTC().Format(time.RFC3339Nano))
		return true, true
	}
	// Fresh again only once every watch is established and a heartbeat
	// has succeeded since the view went stale.
	var missing []string
	for _, w := range t.watches {
		if !w.established {
			missing = append(missing, w.name)
		}
	}
	switch {
	case len(t.watches) == 0:
		t.why = "no watch registered"
	case len(missing) > 0:
		t.why = "no established watch: " + strings.Join(missing, ", ")
	case t.lastBeat.IsZero() || t.lastBeat.Before(t.since):
		t.why = "no successful heartbeat since " + t.since.UTC().Format(time.RFC3339)
	default:
		t.log.Info(t.Subject+"'s view of the API is fresh again", "staleFor", now.Sub(t.since).String())
		t.stale, t.since, t.why = false, now, ""
		return true, false
	}
	return false, true
}

// expiredLocked returns the earliest deadline that has passed.
func (t *Tracker) expiredLocked(now time.Time) (time.Time, string, bool) {
	var (
		first time.Time
		why   string
	)
	consider := func(deadline time.Time, reason string) {
		if !now.Before(deadline) && (first.IsZero() || deadline.Before(first)) {
			first, why = deadline, reason
		}
	}
	beat := t.lastBeat
	if beat.IsZero() {
		beat = t.start
	}
	stale := t.timing.StaleAfter
	consider(beat.Add(stale), fmt.Sprintf("no successful heartbeat for %s", stale))
	for _, w := range t.watches {
		if !w.established {
			consider(w.lostAt.Add(stale), fmt.Sprintf("no established %s watch for %s", w.name, stale))
		}
	}
	return first, why, !first.IsZero()
}

func (w *Watch) listed() { w.t.update(func(time.Time) { w.established = true }) }

func (w *Watch) opened() {
	w.t.update(func(time.Time) {
		w.open++
		w.established = true
	})
}

func (w *Watch) closed() {
	w.t.update(func(now time.Time) {
		if w.open > 0 {
			w.open--
		}
		if w.open == 0 && w.established {
			w.established, w.lostAt = false, now
		}
	})
}

// Run heartbeats with get every HeartbeatEvery (the first at once), each
// with a HeartbeatTimeout deadline, and re-judges every second, until ctx
// ends.
func (t *Tracker) Run(ctx context.Context, get func(context.Context) error) {
	tick := t.clock.NewTicker(evaluateEvery)
	defer tick.Stop()
	go func() {
		for {
			next := t.clock.NewTimer(t.Timing().HeartbeatEvery)
			err := t.beat(ctx, get)
			t.Heartbeat(err)
			if err != nil && ctx.Err() == nil {
				t.log.Warn("API heartbeat failed", "err", err)
			}
			select {
			case <-ctx.Done():
				next.Stop()
				return
			case <-next.C():
			}
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C():
			_ = t.Err()
		}
	}
}

func (t *Tracker) beat(ctx context.Context, get func(context.Context) error) error {
	bctx, cancel := context.WithCancel(ctx)
	defer cancel()
	timeout := t.Timing().HeartbeatTimeout
	deadline := t.clock.NewTimer(timeout)
	defer deadline.Stop()
	done := make(chan struct{})
	defer close(done)
	timedOut := make(chan struct{})
	go func() {
		select {
		case <-deadline.C():
			close(timedOut)
			cancel()
		case <-done:
		}
	}()
	err := get(bctx)
	select {
	case <-timedOut:
		if err == nil {
			err = errors.New("heartbeat timed out")
		}
		return fmt.Errorf("after %s: %w", timeout, err)
	default:
	}
	return err
}

// Wrap returns lw with every successful List and Watch call recorded, and
// every watch's channel watched for its close.
func (w *Watch) Wrap(lw cache.ListerWatcherWithContext) *cache.ListWatch {
	return &cache.ListWatch{
		ListWithContextFunc: func(ctx context.Context, o metav1.ListOptions) (runtime.Object, error) {
			obj, err := lw.ListWithContext(ctx, o)
			if err == nil {
				w.listed()
			}
			return obj, err
		},
		WatchFuncWithContext: func(ctx context.Context, o metav1.ListOptions) (watch.Interface, error) {
			inner, err := lw.WatchWithContext(ctx, o)
			if err != nil {
				return nil, err
			}
			w.opened()
			return newTracked(inner, w.closed), nil
		},
	}
}

// tracked passes a watch's events through and calls closed once, when the
// inner channel closes or the consumer stops it.
type tracked struct {
	inner watch.Interface
	out   chan watch.Event
	stop  chan struct{}
	once  sync.Once
}

func newTracked(inner watch.Interface, closed func()) *tracked {
	tw := &tracked{inner: inner, out: make(chan watch.Event), stop: make(chan struct{})}
	go func() {
		defer closed()
		defer close(tw.out)
		in := inner.ResultChan()
		for {
			select {
			case ev, ok := <-in:
				if !ok {
					return
				}
				select {
				case tw.out <- ev:
				case <-tw.stop:
					return
				}
			case <-tw.stop:
				return
			}
		}
	}()
	return tw
}

func (tw *tracked) ResultChan() <-chan watch.Event { return tw.out }

func (tw *tracked) Stop() {
	tw.once.Do(func() {
		close(tw.stop)
		tw.inner.Stop()
	})
}
