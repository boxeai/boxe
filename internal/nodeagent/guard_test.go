package nodeagent

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/samueltorres/boxe/internal/enforce"
)

// fakeGuard is a node whose pod veths, bypasses and quarantines the test
// sets; its calls go into the shared log.
type fakeGuard struct {
	pods        []string
	found       []enforce.Bypass
	err         error
	quarantined map[string]bool
	skipped     []string
	log         *[]string
}

func (f *fakeGuard) Scan(skip func(string) bool) ([]string, []enforce.Bypass, error) {
	f.skipped = nil
	var pods []string
	for _, p := range append(slices.Clone(f.pods), "eth0", "vethsys") {
		if skip(p) {
			f.skipped = append(f.skipped, p)
		} else {
			pods = append(pods, p)
		}
	}
	return pods, f.found, f.err
}

func (f *fakeGuard) Quarantine(n string) error {
	if !f.quarantined[n] {
		*f.log = append(*f.log, "quarantine "+n)
	}
	f.quarantined[n] = true
	return nil
}

func (f *fakeGuard) Release(n string) error {
	*f.log = append(*f.log, "release "+n)
	delete(f.quarantined, n)
	return nil
}

func (f *fakeGuard) Quarantined() ([]string, error) {
	var out []string
	for n := range f.quarantined {
		out = append(out, n)
	}
	slices.Sort(out)
	return out, nil
}

func guardRig(t *testing.T) (*rig, *fakeGuard, *fakeTaint, *[]string) {
	t.Helper()
	g, taint, log := taintRig(false)
	g.Source.(*fakeSource).pods = append(g.Source.(*fakeSource).pods, newWorld().pod("kube-system", "coredns", "dns", "10.244.1.2", "vethsys", 2))
	g.Resolver.(*fakeResolver).links["dns"] = Interface{Name: "vethsys", Index: 2}
	fg := &fakeGuard{pods: []string{"vetha", "vethother"}, quarantined: map[string]bool{}, log: log}
	g.Guard = fg
	// The first reconcile builds the table, tainted meanwhile.
	mustReconcile(t, g)
	if taint.present || slices.ContainsFunc(*log, func(s string) bool { return s != "taint" && s != "apply" && s != "untaint" }) {
		t.Fatalf("clean node: %v tainted %v", *log, taint.present)
	}
	*log = nil
	return g, fg, taint, log
}

// A bypass on a pod veth quarantines that veth and taints the node; once
// it is gone, the veth is released and the taint removed, after a
// health-checked reconcile.
func TestGuardQuarantinesUntilTheBypassIsGone(t *testing.T) {
	g, fg, taint, log := guardRig(t)
	if !slices.Equal(fg.skipped, []string{"eth0", "vethsys"}) {
		t.Fatalf("scan skipped %v, want the uplink and the exempt pod", fg.skipped)
	}
	fg.found = []enforce.Bypass{{Interface: "vetha", What: "tc clsact qdisc"}, {Interface: "vetha", What: "XDP program 7 attached"}}
	mustReconcile(t, g)
	mustReconcile(t, g)
	if !slices.Equal(*log, []string{"quarantine vetha", "taint"}) || !taint.present {
		t.Fatalf("log %v tainted %v", *log, taint.present)
	}
	if regs := g.Registrations(); len(regs) != 1 || regs[0].Interface != "vetha" {
		t.Fatalf("registrations %+v", regs)
	}

	*log = nil
	fg.found = nil
	mustReconcile(t, g)
	if !slices.Equal(*log, []string{"release vetha", "untaint"}) || taint.present || len(fg.quarantined) != 0 {
		t.Fatalf("log %v tainted %v quarantined %v", *log, taint.present, fg.quarantined)
	}
}

// A failed scan taints the node and releases nothing.
func TestGuardScanFailureFailsClosed(t *testing.T) {
	g, fg, taint, log := guardRig(t)
	fg.quarantined["vetha"] = true
	fg.err = errors.New("netlink: EPERM")
	mustReconcile(t, g)
	if !slices.Equal(*log, []string{"taint"}) || !taint.present || !fg.quarantined["vetha"] {
		t.Fatalf("log %v tainted %v quarantined %v", *log, taint.present, fg.quarantined)
	}
}

// A table owned by another process cannot be rebuilt: every pod veth the
// standing drop covers is quarantined and the node stays tainted.
func TestGuardForeignOwnerQuarantinesEveryPod(t *testing.T) {
	g, fg, taint, log := guardRig(t)
	tbl := g.Table.(loggedTable).fakeTable
	tbl.cur.Current, tbl.cur.ForeignOwner, tbl.cur.Mismatch = false, true, "table owned by netlink port 9"
	tbl.fail = errors.New("operation not permitted")
	if _, err := g.Reconcile(context.Background()); err == nil {
		t.Fatal("reconcile over a foreign-owned table succeeded")
	}
	if !slices.Equal(*log, []string{"taint", "quarantine vetha", "quarantine vethother", "apply failed"}) || !taint.present {
		t.Fatalf("log %v tainted %v", *log, taint.present)
	}
	if fg.quarantined["vethsys"] || fg.quarantined["eth0"] {
		t.Fatalf("uplink or exempt pod quarantined: %v", fg.quarantined)
	}
}

// A veth whose bypass is gone is released while another still has one; the
// node stays tainted until none is left.
func TestGuardReleasesEachVethWhenItsBypassIsGone(t *testing.T) {
	g, fg, taint, log := guardRig(t)
	fg.found = []enforce.Bypass{{Interface: "vetha", What: "tc clsact qdisc"}, {Interface: "vethother", What: "XDP program 7 attached"}}
	mustReconcile(t, g)
	fg.found = fg.found[1:]
	mustReconcile(t, g)
	if !slices.Equal(*log, []string{"quarantine vetha", "quarantine vethother", "taint", "release vetha"}) || !taint.present {
		t.Fatalf("log %v tainted %v", *log, taint.present)
	}
	fg.found = nil
	*log = nil
	mustReconcile(t, g)
	if !slices.Equal(*log, []string{"release vethother", "untaint"}) {
		t.Fatalf("log %v", *log)
	}
}
