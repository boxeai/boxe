package nodeagent

import (
	"errors"
	"testing"
	"time"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func TestAllocator(t *testing.T) {
	c := &clock{t: time.Unix(1000, 0)}
	a := NewAllocator(PortRange{Min: 20000, Max: 20005}, c.now)

	pa, err := a.Allocate("a")
	if err != nil || pa != (Ports{20000, 20001}) {
		t.Fatalf("a: %v %v", pa, err)
	}
	if again, _ := a.Allocate("a"); again != pa {
		t.Fatalf("allocation not stable: %v", again)
	}
	pb, _ := a.Allocate("b")
	pc, _ := a.Allocate("c")
	if pb != (Ports{20002, 20003}) || pc != (Ports{20004, 20005}) {
		t.Fatalf("b=%v c=%v", pb, pc)
	}
	if _, err := a.Allocate("d"); !errors.Is(err, ErrPortsExhausted) {
		t.Fatalf("full range: %v", err)
	}

	// A released port is quarantined for 60 seconds.
	a.Release("a")
	if _, ok := a.Get("a"); ok {
		t.Fatal("released pod still has ports")
	}
	c.t = c.t.Add(59 * time.Second)
	if _, err := a.Allocate("d"); !errors.Is(err, ErrPortsExhausted) {
		t.Fatalf("quarantined ports handed out: %v", err)
	}
	c.t = c.t.Add(2 * time.Second)
	pd, err := a.Allocate("d")
	if err != nil || pd != (Ports{20000, 20001}) {
		t.Fatalf("after quarantine: %v %v", pd, err)
	}
}

func TestAllocatorRecover(t *testing.T) {
	a := NewAllocator(PortRange{Min: 20000, Max: 20009}, nil)
	if err := a.Recover("a", Ports{20004, 20005}); err != nil {
		t.Fatal(err)
	}
	if p, ok := a.Get("a"); !ok || p != (Ports{20004, 20005}) {
		t.Fatalf("recovered: %v %v", p, ok)
	}
	// The cursor moves past recovered ports: new allocations do not take
	// ports below them first, which may have been released just before a
	// restart.
	if p, _ := a.Allocate("b"); p != (Ports{20006, 20007}) {
		t.Fatalf("after recovery: %v", p)
	}
	if err := a.Recover("c", Ports{20004, 20008}); err == nil {
		t.Fatal("recovered a port owned by another pod")
	}
	if err := a.Recover("d", Ports{19999, 20008}); err == nil {
		t.Fatal("recovered a port outside the range")
	}
	// Wraps around.
	if p, _ := a.Allocate("e"); p != (Ports{20008, 20009}) {
		t.Fatalf("e: %v", p)
	}
	if p, _ := a.Allocate("f"); p != (Ports{20000, 20001}) {
		t.Fatalf("wrap: %v", p)
	}
}

func TestParsePortRange(t *testing.T) {
	if r, err := ParsePortRange("20000-29999"); err != nil || r != DefaultPortRange {
		t.Fatalf("%v %v", r, err)
	}
	for _, bad := range []string{"", "20000", "0-10", "10-10", "20-10", "1-70000", "a-b"} {
		if _, err := ParsePortRange(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
