package nodeagent

import (
	"io"
	"log/slog"
	"maps"
	"sync"
	"time"

	kclock "k8s.io/utils/clock"

	"github.com/samueltorres/boxe/internal/policy"
)

// D97's timings.
const (
	// NarrowingDebounce: the comparison runs once policies have been quiet
	// this long.
	NarrowingDebounce = time.Second
	// NarrowingDebounceMax caps the debounce (Q205): under constant churn the
	// comparison still runs no later than this after the first change of a
	// burst.
	NarrowingDebounceMax = 5 * time.Second
	// NarrowingWindow: the tunnels opened this long after a narrowing are
	// reset as well, because a gateway replica can admit on a stale view for
	// up to the measured 83 s (P5.2 finding 4). It is the default of
	// Narrowing.Window.
	NarrowingWindow = 90 * time.Second
)

// Reasons given to Narrowing.Reset, as logged.
const (
	ReasonPolicyNarrowed       = "egress policy narrowed"
	ReasonPolicyNarrowedWindow = "egress policy narrowed: tunnels opened within the window"
)

// Narrowing resets a Sandbox's tunnels when its Egress Policy narrows (D97).
// It keeps each registration's compiled slots (policy.Policy.Slots) and,
// NarrowingDebounce after the last change of any EgressPolicy or of the
// registration's selection labels, and no later than NarrowingDebounceMax
// after the first change of a burst, compares them with the current ones. A
// change that is not policy.Additive resets every tunnel of that Sandbox at
// once (t0), and at t0 + Window the tunnels opened since t0. An
// additive change resets nothing.
//
// While a Sandbox's policy cannot be determined (not synced, or the node is
// stale, D98) its last known slots are kept and nothing is compared; the
// comparison runs against them once it can be. Narrowing implements
// Listeners.
type Narrowing struct {
	// Slots returns the current slots of a Sandbox's effective policy; an
	// error means the policy cannot be determined.
	Slots func(namespace string, selectionLabels map[string]string) ([]policy.Slot, error)
	// Install is the install the policies are compiled for.
	Install policy.Install
	// Reset resets the tunnels of the registration with pod UID podUID
	// accepted at or after since (all, for the zero time) and returns how
	// many (tunnel.Tunnel.ResetStreams).
	Reset func(podUID string, since time.Time, why string) int
	// OnReset, if set, counts the tunnels reset, by phase: "narrowed" at
	// t0, "window" at t0 + Window.
	OnReset func(phase string, n int)
	// Window is how long after a narrowing newly opened tunnels are reset
	// as well; zero means NarrowingWindow. It must be longer than a gateway
	// replica can admit on a stale view, which its API client's HTTP/2
	// health check bounds.
	Window time.Duration
	Clock  kclock.WithDelayedExecution
	Log    *slog.Logger

	mu       sync.Mutex
	sbx      map[string]*tracked // pod UID
	debounce kclock.Timer
	// burst is when the first change not yet compared arrived (zero: none);
	// gen numbers the debounce timers, so that only the latest one ends the
	// burst.
	burst  time.Time
	gen    uint64
	closed bool
	work   sync.WaitGroup
}

type tracked struct {
	reg     Registration
	slots   []policy.Slot
	known   bool
	windows []kclock.Timer
}

func (n *Narrowing) clk() kclock.WithDelayedExecution {
	if n.Clock == nil {
		return kclock.RealClock{}
	}
	return n.Clock
}

func (n *Narrowing) log() *slog.Logger {
	if n.Log == nil {
		return slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return n.Log
}

// Add tracks a registration. A new one takes its current slots as its
// baseline; a known one whose selection labels changed is compared after
// the debounce.
func (n *Narrowing) Add(reg Registration) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed {
		return
	}
	if n.sbx == nil {
		n.sbx = map[string]*tracked{}
	}
	if s, ok := n.sbx[reg.PodUID()]; ok {
		labelsChanged := s.reg.Binding.Namespace != reg.Binding.Namespace ||
			!maps.Equal(s.reg.Binding.SelectionLabels, reg.Binding.SelectionLabels)
		s.reg = reg
		if labelsChanged {
			n.changedLocked()
		}
		return
	}
	s := &tracked{reg: reg}
	if slots, err := n.Slots(reg.Binding.Namespace, reg.Binding.SelectionLabels); err == nil {
		s.slots, s.known = slots, true
	}
	n.sbx[reg.PodUID()] = s
}

// Remove stops tracking a registration and cancels its pending window.
func (n *Narrowing) Remove(reg Registration) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if s, ok := n.sbx[reg.PodUID()]; ok {
		for _, w := range s.windows {
			w.Stop()
		}
		delete(n.sbx, reg.PodUID())
	}
}

// Changed is called for every EgressPolicy change, and when the node's view
// becomes fresh again (D98): the comparison runs NarrowingDebounce after the
// last call, or NarrowingDebounceMax after the first call of the burst,
// whichever is sooner.
func (n *Narrowing) Changed() {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.changedLocked()
}

func (n *Narrowing) changedLocked() {
	if n.closed {
		return
	}
	if n.debounce != nil {
		n.debounce.Stop()
	}
	now := n.clk().Now()
	if n.burst.IsZero() {
		n.burst = now
	}
	delay := min(NarrowingDebounce, n.burst.Add(NarrowingDebounceMax).Sub(now))
	n.gen++
	gen := n.gen
	n.debounce = n.clk().AfterFunc(max(delay, 0), n.async(func() { n.compare(gen) }))
}

// async runs f on its own goroutine, tracked by n.work: a fake clock runs
// timer callbacks under its own lock, which f must be free to take.
func (n *Narrowing) async(f func()) func() {
	return func() {
		n.work.Add(1)
		go func() { defer n.work.Done(); f() }()
	}
}

// wait waits for the work timers have started (tests).
func (n *Narrowing) wait() { n.work.Wait() }

// Close cancels every timer.
func (n *Narrowing) Close() {
	n.mu.Lock()
	n.closed = true
	if n.debounce != nil {
		n.debounce.Stop()
	}
	for _, s := range n.sbx {
		for _, w := range s.windows {
			w.Stop()
		}
	}
	n.sbx = nil
	n.mu.Unlock()
	n.work.Wait()
}

// compare runs for debounce timer gen. Only the latest timer ends the
// burst; a change that arrived after it fired started a new timer, which
// compares again.
func (n *Narrowing) compare(gen uint64) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed {
		return
	}
	if gen == n.gen {
		n.burst = time.Time{}
	}
	for uid, s := range n.sbx {
		slots, err := n.Slots(s.reg.Binding.Namespace, s.reg.Binding.SelectionLabels)
		if err != nil {
			continue // unknown: keep the baseline
		}
		if !s.known {
			s.slots, s.known = slots, true
			continue
		}
		additive := policy.Additive(n.Install, s.slots, slots)
		s.slots = slots
		if additive {
			continue
		}
		t0 := n.clk().Now()
		log := n.log().With("pod", s.reg.Binding.Namespace+"/"+s.reg.Binding.PodName, "podUID", uid)
		count := n.Reset(uid, time.Time{}, ReasonPolicyNarrowed)
		log.Warn("egress policy narrowed; the Sandbox's tunnels are reset", "reset", count,
			"windowEnds", t0.Add(n.window()).UTC().Format(time.RFC3339))
		n.counted("narrowed", count)
		var w kclock.Timer
		w = n.clk().AfterFunc(n.window(), n.async(func() { n.windowEnd(uid, t0, w) }))
		s.windows = append(s.windows, w)
	}
}

// window is the narrowing window in force.
func (n *Narrowing) window() time.Duration {
	if n.Window > 0 {
		return n.Window
	}
	return NarrowingWindow
}

// windowEnd is t0 + the window for one narrowing of uid's policy.
func (n *Narrowing) windowEnd(uid string, t0 time.Time, w kclock.Timer) {
	n.mu.Lock()
	defer n.mu.Unlock()
	s, ok := n.sbx[uid]
	if n.closed || !ok {
		return
	}
	for i, x := range s.windows {
		if x == w {
			s.windows = append(s.windows[:i], s.windows[i+1:]...)
			break
		}
	}
	count := n.Reset(uid, t0, ReasonPolicyNarrowedWindow)
	n.log().Warn("egress policy narrowing window ended; tunnels opened within it are reset",
		"pod", s.reg.Binding.Namespace+"/"+s.reg.Binding.PodName, "podUID", uid, "reset", count,
		"narrowedAt", t0.UTC().Format(time.RFC3339))
	n.counted("window", count)
}

func (n *Narrowing) counted(phase string, count int) {
	if n.OnReset != nil {
		n.OnReset(phase, count)
	}
}
