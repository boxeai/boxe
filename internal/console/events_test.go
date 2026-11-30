package console

import (
	"fmt"
	"testing"
	"time"
)

func line(t time.Time, ns, name, stage, decision string, would bool) []byte {
	sb := ""
	if name != "" {
		sb = fmt.Sprintf(`,"sandbox":{"namespace":%q,"name":%q}`, ns, name)
	}
	w := ""
	if would {
		w = `,"would_deny":true`
	}
	return []byte(fmt.Sprintf(`{"time":%q,"level":"INFO","msg":"boxe.decision","schema":1,"stage":%q,"decision":%q,"reason":"x"%s%s}`,
		t.UTC().Format("2006-01-02T15:04:05.000Z07:00"), stage, decision, sb, w))
}

func TestParseEventKeepsTheRecordAndItsKeys(t *testing.T) {
	now := time.Now().Truncate(time.Millisecond)
	e, ok := parseEvent(line(now, "research", "review-bot", "request", "deny", false))
	if !ok || e.Namespace != "research" || e.Name != "review-bot" || e.Stage != "request" || e.Decision != "deny" || !e.Time.Equal(now) {
		t.Fatalf("parsed %+v ok=%v", e, ok)
	}
	if _, ok := parseEvent([]byte(`{"msg":"something else","time":"2026-01-01T00:00:00Z"}`)); ok {
		t.Error("a non-decision log line was taken as an event")
	}
	if _, ok := parseEvent([]byte(`[2026-11-29 envoy] boxe.decision is mentioned in prose`)); ok {
		t.Error("a non-JSON line was taken as an event")
	}
}

func TestEventsKeepTimeOrderAndCountPerSandbox(t *testing.T) {
	s := NewEvents()
	t0 := time.Now()
	add := func(d time.Duration, stage, decision string, would bool) {
		e, _ := parseEvent(line(t0.Add(d), "research", "a", stage, decision, would))
		s.add(e)
	}
	add(2*time.Second, "request", "allow", false)
	add(1*time.Second, "request", "deny", false)  // backfilled out of order
	add(3*time.Second, "dns", "allow", false)     // not counted
	add(4*time.Second, "connect", "allow", false) // not counted
	add(5*time.Second, "connect", "deny", false)
	add(6*time.Second, "request", "allow", true)
	snap := s.Snapshot()
	for i := 1; i < len(snap); i++ {
		if snap[i].Time.Before(snap[i-1].Time) {
			t.Fatalf("events out of order at %d", i)
		}
	}
	got := s.Tallies()["research/a"]
	if got != (tally{Requests: 4, Blocked: 2, WouldBlock: 1}) {
		t.Errorf("tally %+v", got)
	}
}

func TestSubscribersGetNewEvents(t *testing.T) {
	s := NewEvents()
	ch, stop := s.Subscribe()
	defer stop()
	e, _ := parseEvent(line(time.Now(), "research", "a", "request", "allow", false))
	s.add(e)
	select {
	case got := <-ch:
		if got.Name != "a" {
			t.Errorf("got %+v", got)
		}
	case <-time.After(time.Second):
		t.Fatal("no event delivered")
	}
}
