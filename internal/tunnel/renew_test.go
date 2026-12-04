package tunnel

import (
	"sync/atomic"
	"testing"
	"time"
)

// TestRenewalAfterSuspension: while the node is suspended its timers stop but
// the wall clock, on which certificate validity is measured, goes on. On
// waking, the certificate is renewed by the periodic wall-clock check, or at
// once when a Guest connection finds it expired; it is not left to a timer
// that still counts the time the node was asleep.
func TestRenewalAfterSuspension(t *testing.T) {
	for _, tc := range []struct {
		name      string
		wallCheck time.Duration
		connect   bool
	}{
		{"wall clock check", 50 * time.Millisecond, false},
		{"expired connection", time.Hour, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var skew atomic.Int64
			now := func() time.Time { return time.Now().Add(time.Duration(skew.Load())) }
			h := newHarness(t, func(h *harness) {
				h.cfg.Now = now
				h.issuer.Now = now
			})
			h.tun.wallCheck = tc.wallCheck
			// Valid from an hour ago to 10 minutes from now on the test
			// clock: refresh at 3 minutes from now. Backdating keeps the
			// renewed certificate valid on the test gateway's real clock too.
			h.issuer.Lifetime = 10 * time.Minute
			h.issuer.Backdate = time.Hour
			a := h.sandbox("a", "uid-a", "vetha")
			h.tun.Add(a)
			first := h.waitCert(a)
			calls := h.issuer.Calls("uid-a")

			// The node sleeps for 30 minutes: no timer ran, the wall clock
			// moved past the certificate's notAfter.
			skew.Store(int64(30 * time.Minute))
			if first.valid(now()) {
				t.Fatal("first certificate still valid after the jump")
			}

			if tc.connect {
				// The timer alone would not renew for minutes.
				time.Sleep(300 * time.Millisecond)
				if got := h.issuer.Calls("uid-a"); got != calls {
					t.Fatalf("renewed without a wall-clock check or a connection (%d -> %d)", calls, got)
				}
				// Fail closed: the expired certificate is not used.
				c := h.dial(a, "192.0.2.40:443")
				if reset, err := isReset(c); !reset {
					t.Fatalf("connection with an expired certificate not reset: %v", err)
				}
				if len(h.recordsFor("192.0.2.40:443")) != 0 {
					t.Fatal("a CONNECT went out with an expired certificate")
				}
			}

			second := h.waitCert(a)
			if second.serial == first.serial {
				t.Fatal("certificate not renewed")
			}
			c := h.dial(a, "192.0.2.41:443")
			readLine(t, c)
			if r := h.record("192.0.2.41:443"); r.Serial != second.serial {
				t.Fatalf("tunnel used serial %s, want the renewed %s", r.Serial, second.serial)
			}
		})
	}
}
