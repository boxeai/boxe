package tunnel

import (
	"fmt"
	"testing"
	"time"

	"github.com/samueltorres/boxe/internal/tunnel/tunneltest"
)

// TestResetStreams: the narrowing reset. Every stream of the one Sandbox opened at
// or after the given time is reset with a TCP RST; older streams, other
// Sandboxes and new tunnels are left alone.
func TestResetStreams(t *testing.T) {
	h := newHarness(t)
	a := h.sandbox("a", "uid-a", "vetha")
	b := h.sandbox("b", "uid-b", "vethb")
	h.tun.Add(a)
	h.tun.Add(b)
	h.waitCert(a)
	h.waitCert(b)
	echoDst := fmt.Sprintf("192.0.2.30:%d", tunneltest.PortEcho)

	older := h.dial(a, echoDst)
	echo(t, older, "older")
	time.Sleep(10 * time.Millisecond)
	since := time.Now()
	newer := h.dial(a, echoDst)
	echo(t, newer, "newer")
	other := h.dial(b, echoDst)
	echo(t, other, "other")

	if n := h.tun.ResetStreams("uid-a", since, "test window"); n != 1 {
		t.Fatalf("ResetStreams since t0 reset %d streams, want 1", n)
	}
	if reset, err := isReset(newer); !reset {
		t.Fatalf("stream opened after t0 not reset: %v", err)
	}
	echo(t, older, "older still open")

	if n := h.tun.ResetStreams("uid-a", time.Time{}, "test all"); n != 1 {
		t.Fatalf("ResetStreams of all reset %d streams, want 1", n)
	}
	if reset, err := isReset(older); !reset {
		t.Fatalf("older stream not reset: %v", err)
	}
	echo(t, other, "another Sandbox is untouched")

	// Egress is not stopped: a new tunnel works.
	again := h.dial(a, echoDst)
	echo(t, again, "new tunnel after the reset")
	if n := h.tun.ResetStreams("uid-unknown", time.Time{}, "test"); n != 0 {
		t.Fatalf("unknown pod UID reset %d", n)
	}
}
