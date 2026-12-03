package nodeagent

import (
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/types"
	clocktesting "k8s.io/utils/clock/testing"

	"github.com/samueltorres/boxe/internal/policy"
	"github.com/samueltorres/boxe/internal/sandboxbinding"
)

// fakeSlots is a Sandbox policy source keyed by the "profile" label.
type fakeSlots struct {
	mu    sync.Mutex
	slots map[string][]policy.Slot
	err   error
	calls int
}

func (f *fakeSlots) Slots(_ string, labels map[string]string) ([]policy.Slot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	return f.slots[labels["profile"]], nil
}

func (f *fakeSlots) set(profile string, s []policy.Slot) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.slots[profile] = s
}

func (f *fakeSlots) fail(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.err = err
}

func (f *fakeSlots) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

type resetCall struct {
	podUID string
	since  time.Time
	phase  string
}

type fakeResets struct {
	mu    sync.Mutex
	calls []resetCall
}

func (f *fakeResets) reset(podUID string, since time.Time, why string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, resetCall{podUID: podUID, since: since, phase: why})
	return 2
}

func (f *fakeResets) get() []resetCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]resetCall(nil), f.calls...)
}

func slot(t *testing.T, pattern string, v policy.Verdict) policy.Slot {
	t.Helper()
	p, err := policy.ParseHostPattern(pattern)
	if err != nil {
		t.Fatal(err)
	}
	return policy.Slot{Pattern: p, Leg: policy.LegTLS, Port: 443, Verdict: v}
}

func narrowReg(uid, profile string) Registration {
	return Registration{Interface: "veth" + uid, Binding: sandboxbinding.Binding{
		Namespace: "team", PodName: "p-" + uid, PodUID: types.UID(uid),
		SelectionLabels: map[string]string{"profile": profile},
	}}
}

type narrowHarness struct {
	t      *testing.T
	clock  *clocktesting.FakeClock
	src    *fakeSlots
	resets *fakeResets
	n      *Narrowing

	mu     sync.Mutex
	counts map[string]int
}

func newNarrowHarness(t *testing.T) *narrowHarness {
	h := &narrowHarness{t: t, clock: clocktesting.NewFakeClock(time.Unix(1_000_000, 0)),
		src: &fakeSlots{slots: map[string][]policy.Slot{}}, resets: &fakeResets{}, counts: map[string]int{}}
	h.n = &Narrowing{
		Slots: h.src.Slots, Reset: h.resets.reset, Clock: h.clock,
		OnReset: func(phase string, n int) { h.mu.Lock(); h.counts[phase] += n; h.mu.Unlock() },
	}
	t.Cleanup(h.n.Close)
	return h
}

// settle waits until the tracker has no work in flight.
func (h *narrowHarness) settle() {
	h.t.Helper()
	h.n.wait()
}

func (h *narrowHarness) step(d time.Duration) {
	h.t.Helper()
	h.clock.Step(d)
	h.settle()
}

func (h *narrowHarness) wantResets(want ...resetCall) {
	h.t.Helper()
	got := h.resets.get()
	if fmt.Sprint(got) != fmt.Sprint(want) {
		h.t.Fatalf("resets = %v, want %v", got, want)
	}
}

func TestNarrowingResetsAtT0AndAgainAfterTheWindow(t *testing.T) {
	h := newNarrowHarness(t)
	h.src.set("a", []policy.Slot{slot(t, "example.com", policy.Inspect), slot(t, "pinned.example", policy.Passthrough)})
	h.n.Add(narrowReg("uid-a", "a"))
	h.n.Add(narrowReg("uid-b", "b")) // another Sandbox, another policy
	h.settle()

	h.src.set("a", []policy.Slot{slot(t, "example.com", policy.Inspect)}) // passthrough host removed
	h.n.Changed()
	h.step(999 * time.Millisecond)
	h.wantResets() // debounced: nothing before 1 s
	t0 := h.clock.Now().Add(time.Millisecond)
	h.step(time.Millisecond)
	h.wantResets(resetCall{"uid-a", time.Time{}, ReasonPolicyNarrowed})

	h.step(90*time.Second - time.Millisecond)
	h.wantResets(resetCall{"uid-a", time.Time{}, ReasonPolicyNarrowed})
	h.step(time.Millisecond)
	h.wantResets(resetCall{"uid-a", time.Time{}, ReasonPolicyNarrowed}, resetCall{"uid-a", t0, ReasonPolicyNarrowedWindow})

	h.mu.Lock()
	defer h.mu.Unlock()
	if h.counts["narrowed"] != 2 || h.counts["window"] != 2 {
		t.Fatalf("counted %v, want 2 narrowed and 2 window", h.counts)
	}
}

func TestNarrowingDebounceRestartsOnEachChange(t *testing.T) {
	h := newNarrowHarness(t)
	h.src.set("a", []policy.Slot{slot(t, "example.com", policy.Inspect)})
	h.n.Add(narrowReg("uid-a", "a"))
	h.settle()
	h.src.set("a", nil)
	for range 3 {
		h.n.Changed()
		h.step(600 * time.Millisecond)
	}
	h.wantResets()
	h.step(400 * time.Millisecond)
	h.wantResets(resetCall{"uid-a", time.Time{}, ReasonPolicyNarrowed})
}

// Q205: under constant churn, faster than the 1 s debounce, the comparison
// still runs NarrowingDebounceMax after the first change of each burst.
func TestNarrowingDebounceCappedUnderChurn(t *testing.T) {
	h := newNarrowHarness(t)
	h.src.set("a", []policy.Slot{slot(t, "example.com", policy.Inspect), slot(t, "pinned.example", policy.Passthrough)})
	h.n.Add(narrowReg("uid-a", "a"))
	h.settle()

	start := h.clock.Now()
	h.src.set("a", []policy.Slot{slot(t, "example.com", policy.Inspect)}) // narrowed
	narrowed := resetCall{"uid-a", time.Time{}, ReasonPolicyNarrowed}
	// A change every 500 ms for 12 s, the clock moving 100 ms at a time.
	var at []time.Duration
	for tick := range 120 {
		el := time.Duration(tick) * 100 * time.Millisecond
		if tick%5 == 0 {
			h.n.Changed()
		}
		if el == 7*time.Second {
			h.src.set("a", nil) // narrowed again, inside the second burst
		}
		before := len(h.resets.get())
		h.step(100 * time.Millisecond)
		if len(h.resets.get()) > before {
			at = append(at, h.clock.Now().Sub(start))
		}
	}
	// First burst: first change at 0, compared at 5 s, never quiet for 1 s.
	// The second burst's first change is the one at 5 s, just after that
	// comparison, so it is compared at 10 s.
	if fmt.Sprint(at) != fmt.Sprint([]time.Duration{5 * time.Second, 10 * time.Second}) {
		t.Fatalf("narrowings compared at %v, want [5s 10s]", at)
	}
	h.wantResets(narrowed, narrowed)
}

func TestAdditiveChangeResetsNothing(t *testing.T) {
	h := newNarrowHarness(t)
	h.src.set("a", []policy.Slot{slot(t, "example.com", policy.Inspect)})
	h.n.Add(narrowReg("uid-a", "a"))
	h.settle()
	h.src.set("a", []policy.Slot{slot(t, "example.com", policy.Inspect), slot(t, "example.org", policy.Passthrough)})
	h.n.Changed()
	h.step(time.Second)
	h.step(91 * time.Second)
	h.wantResets()
	// The additive change is the new baseline: removing the added host
	// narrows.
	h.src.set("a", []policy.Slot{slot(t, "example.com", policy.Inspect)})
	h.n.Changed()
	h.step(time.Second)
	h.wantResets(resetCall{"uid-a", time.Time{}, ReasonPolicyNarrowed})
}

func TestLabelChangeIsCompared(t *testing.T) {
	h := newNarrowHarness(t)
	h.src.set("a", []policy.Slot{slot(t, "example.com", policy.Inspect)})
	h.src.set("b", []policy.Slot{slot(t, "example.org", policy.Inspect)})
	h.n.Add(narrowReg("uid-a", "a"))
	h.settle()
	h.n.Add(narrowReg("uid-a", "b")) // relabelled to another policy
	h.step(time.Second)
	h.wantResets(resetCall{"uid-a", time.Time{}, ReasonPolicyNarrowed})
}

// While the policy cannot be determined (stale, D98), nothing is compared
// and the last known slots are kept; once it can, the comparison runs
// against them.
func TestUnknownPolicyKeepsTheBaseline(t *testing.T) {
	h := newNarrowHarness(t)
	h.src.set("a", []policy.Slot{slot(t, "example.com", policy.Inspect)})
	h.n.Add(narrowReg("uid-a", "a"))
	h.settle()
	h.src.fail(errors.New("stale"))
	h.n.Changed()
	h.step(time.Second)
	h.wantResets()
	h.src.set("a", nil) // deleted while stale
	h.src.fail(nil)
	h.n.Changed() // recovery
	h.step(time.Second)
	h.wantResets(resetCall{"uid-a", time.Time{}, ReasonPolicyNarrowed})
}

// A registration whose policy is unknown when it appears takes its first
// known policy as the baseline, without a reset.
func TestFirstKnownPolicyIsTheBaseline(t *testing.T) {
	h := newNarrowHarness(t)
	h.src.fail(errors.New("not synced"))
	h.n.Add(narrowReg("uid-a", "a"))
	h.settle()
	h.src.set("a", []policy.Slot{slot(t, "example.com", policy.Inspect)})
	h.src.fail(nil)
	h.n.Changed()
	h.step(time.Second)
	h.wantResets()
	h.src.set("a", nil)
	h.n.Changed()
	h.step(time.Second)
	h.wantResets(resetCall{"uid-a", time.Time{}, ReasonPolicyNarrowed})
}

func TestRemovedRegistrationCancelsItsWindow(t *testing.T) {
	h := newNarrowHarness(t)
	h.src.set("a", []policy.Slot{slot(t, "example.com", policy.Inspect)})
	h.n.Add(narrowReg("uid-a", "a"))
	h.settle()
	h.src.set("a", nil)
	h.n.Changed()
	h.step(time.Second)
	h.n.Remove(narrowReg("uid-a", "a"))
	h.step(90 * time.Second)
	h.wantResets(resetCall{"uid-a", time.Time{}, ReasonPolicyNarrowed})
	if c := h.src.callCount(); c != 2 {
		t.Fatalf("%d policy lookups, want 2", c)
	}
}

// A second narrowing inside the first's window resets all again and opens
// its own window; both windows fire.
func TestNarrowingInsideTheWindow(t *testing.T) {
	h := newNarrowHarness(t)
	h.src.set("a", []policy.Slot{slot(t, "a.example", policy.Inspect), slot(t, "b.example", policy.Inspect)})
	h.n.Add(narrowReg("uid-a", "a"))
	h.settle()
	h.src.set("a", []policy.Slot{slot(t, "a.example", policy.Inspect)})
	h.n.Changed()
	h.step(time.Second)
	t0 := h.clock.Now()
	h.step(30 * time.Second)
	h.src.set("a", nil)
	h.n.Changed()
	h.step(time.Second)
	t1 := h.clock.Now()
	h.step(60 * time.Second) // t0 + 91 s
	h.step(31 * time.Second) // t1 + 91 s
	h.wantResets(
		resetCall{"uid-a", time.Time{}, ReasonPolicyNarrowed},
		resetCall{"uid-a", time.Time{}, ReasonPolicyNarrowed},
		resetCall{"uid-a", t0, ReasonPolicyNarrowedWindow},
		resetCall{"uid-a", t1, ReasonPolicyNarrowedWindow},
	)
}

// A configured Window replaces the default: the second reset comes at t0 +
// Window.
func TestNarrowingWindowConfigured(t *testing.T) {
	h := newNarrowHarness(t)
	h.n.Window = 20 * time.Second
	h.src.set("a", []policy.Slot{slot(t, "example.com", policy.Inspect), slot(t, "pinned.example", policy.Passthrough)})
	h.n.Add(narrowReg("uid-a", "a"))
	h.settle()

	h.src.set("a", []policy.Slot{slot(t, "example.com", policy.Inspect)})
	h.n.Changed()
	t0 := h.clock.Now().Add(time.Second)
	h.step(time.Second)
	h.wantResets(resetCall{"uid-a", time.Time{}, ReasonPolicyNarrowed})
	h.step(20*time.Second - time.Millisecond)
	h.wantResets(resetCall{"uid-a", time.Time{}, ReasonPolicyNarrowed})
	h.step(time.Millisecond)
	h.wantResets(resetCall{"uid-a", time.Time{}, ReasonPolicyNarrowed}, resetCall{"uid-a", t0, ReasonPolicyNarrowedWindow})
}
