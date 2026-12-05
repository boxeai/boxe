package enforce

import (
	"context"
	"errors"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

func TestHostRouteToPod(t *testing.T) {
	pod := func(a netip.Addr) bool {
		return a == netip.MustParseAddr("10.244.1.10") || a == netip.MustParseAddr("fd00::a")
	}
	for _, c := range []struct {
		dst   string
		table int
		gw    bool
		want  bool
	}{
		{"10.244.1.10/32", 254, false, true},
		{"fd00::a/128", 254, false, true},
		{"0.0.0.0/0", 254, false, false},
		{"::/0", 254, false, false},
		{"10.244.1.0/24", 254, false, false},
		{"10.244.1.11/32", 254, false, false}, // another address
		{"10.96.0.1/32", 254, false, false},
		{"10.244.1.10/32", 100, false, false}, // another table
		{"10.244.1.10/32", 254, true, false},  // through a gateway
	} {
		if got := HostRouteToPod(netip.MustParsePrefix(c.dst), c.table, c.gw, pod); got != c.want {
			t.Errorf("%s table %d gw %v: %v, want %v", c.dst, c.table, c.gw, got, c.want)
		}
	}
	if HostRouteToPod(netip.MustParsePrefix("10.244.1.10/32"), 254, false, nil) {
		t.Error("accepted with no pod address known")
	}
	if HostRouteToPod(netip.Prefix{}, 254, false, pod) {
		t.Error("accepted an invalid prefix")
	}
}

// A broken subscription is made again with a growing backoff, until ctx ends.
func TestResubscribe(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var runs atomic.Int32
	var waits []time.Duration
	done := make(chan struct{})
	go func() {
		defer close(done)
		Resubscribe(ctx, 2*time.Millisecond, 8*time.Millisecond,
			func(context.Context) error {
				if runs.Add(1) == 5 {
					cancel()
					return nil
				}
				return errors.New("ENOBUFS")
			},
			func(_ error, retryIn time.Duration) { waits = append(waits, retryIn) })
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Resubscribe did not return after ctx ended")
	}
	if runs.Load() != 5 {
		t.Fatalf("%d subscriptions, want 5", runs.Load())
	}
	want := []time.Duration{2 * time.Millisecond, 4 * time.Millisecond, 8 * time.Millisecond, 8 * time.Millisecond}
	if len(waits) != len(want) {
		t.Fatalf("waits %v, want %v", waits, want)
	}
	for i := range want {
		if waits[i] != want[i] {
			t.Fatalf("waits %v, want %v", waits, want)
		}
	}
}
