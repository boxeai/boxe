package nodeagent

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"

	"github.com/boxeai/boxe/internal/enforce"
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
	// onScan, if set, runs before each scan.
	onScan func()
	// released: the podIP filter each Release got.
	released map[string]func(netip.Addr) bool
	// releaseErr is what Release returns.
	releaseErr error
	// detached: the names the last DetachHeads got.
	detached []string
}

func (f *fakeGuard) DetachHeads(names []string) error {
	f.detached = slices.Clone(names)
	return nil
}

func (f *fakeGuard) Scan(skip func(string) bool) ([]string, []enforce.Bypass, error) {
	if f.onScan != nil {
		f.onScan()
	}
	f.skipped = nil
	var pods []string
	for _, p := range append(slices.Clone(f.pods), "eth0", "vethsys") {
		if skip(p) {
			f.skipped = append(f.skipped, p)
		} else {
			pods = append(pods, p)
		}
	}
	var found []enforce.Bypass
	for _, b := range f.found {
		if !skip(b.Interface) {
			found = append(found, b)
		}
	}
	return pods, found, f.err
}

func (f *fakeGuard) Quarantine(n string) error {
	if !f.quarantined[n] {
		*f.log = append(*f.log, "quarantine "+n)
	}
	f.quarantined[n] = true
	return nil
}

func (f *fakeGuard) Release(n string, podIP func(netip.Addr) bool) error {
	*f.log = append(*f.log, "release "+n)
	delete(f.quarantined, n)
	if f.released == nil {
		f.released = map[string]func(netip.Addr) bool{}
	}
	f.released[n] = podIP
	return f.releaseErr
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
	// The same interfaces lose boxe's TCX programs: nothing is stamped for
	// them, so the to-Guest check would keep everything from them.
	if !slices.Equal(fg.detached, []string{"eth0", "vethsys"}) {
		t.Fatalf("boxe's programs detached from %v, want the uplink and the exempt pod", fg.detached)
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

// A bypass that appears between the reconcile's scan and the release (while
// the rule set is applied and checked) keeps the veth quarantined and the
// node tainted: each veth is scanned again just before it is released.
func TestGuardRescansBeforeRelease(t *testing.T) {
	g, fg, taint, log := guardRig(t)
	fg.found = []enforce.Bypass{{Interface: "vetha", What: "tc clsact qdisc"}}
	mustReconcile(t, g)
	*log = nil

	// The first scan of the next reconcile finds nothing; by the rescan
	// the hook is back.
	fg.found = nil
	scans := 0
	fg.onScan = func() {
		if scans++; scans == 2 {
			fg.found = []enforce.Bypass{{Interface: "vetha", What: "XDP program 9 attached"}}
		}
	}
	mustReconcile(t, g)
	if !fg.quarantined["vetha"] || !taint.present || slices.Contains(*log, "release vetha") || slices.Contains(*log, "untaint") {
		t.Fatalf("log %v tainted %v quarantined %v", *log, taint.present, fg.quarantined)
	}

	// A rescan that fails releases nothing either.
	fg.onScan, fg.found = nil, nil
	fg.onScan = func() {
		if scans++; scans == 4 {
			fg.err = errors.New("netlink: EPERM")
		}
	}
	mustReconcile(t, g)
	if !fg.quarantined["vetha"] || !taint.present {
		t.Fatalf("released after a failed rescan: log %v quarantined %v", *log, fg.quarantined)
	}

	fg.onScan, fg.err = nil, nil
	*log = nil
	mustReconcile(t, g)
	if !slices.Equal(*log, []string{"release vetha", "untaint"}) {
		t.Fatalf("log %v", *log)
	}
}

// Release is told which addresses the veth may get host routes back to:
// its own registered pod's, or an unregistered pod's on this node, never an
// address registered to another veth or one of no pod here.
func TestGuardReleaseRoutesOnlyToPodAddresses(t *testing.T) {
	g, fg, _, _ := guardRig(t)
	fg.found = []enforce.Bypass{{Interface: "vetha", What: "tc clsact qdisc"}, {Interface: "vethother", What: "tc clsact qdisc"}}
	mustReconcile(t, g)
	fg.found = nil
	fg.releaseErr = &enforce.RoutesRefusedError{Routes: []string{"0.0.0.0/0,254,0,3"}}
	mustReconcile(t, g)
	a, other := fg.released["vetha"], fg.released["vethother"]
	if a == nil || other == nil {
		t.Fatalf("released %v", fg.released)
	}
	own := netip.MustParseAddr("10.244.1.10") // team/a on vetha
	sys := netip.MustParseAddr("10.244.1.2")  // kube-system/coredns, exempt on vethsys
	stray := netip.MustParseAddr("10.96.0.1") // no pod on this node
	anyv4 := netip.MustParseAddr("0.0.0.0")
	if !a(own) || other(own) {
		t.Errorf("the registered pod's address: vetha %v, vethother %v; want only vetha", a(own), other(own))
	}
	if !other(sys) {
		t.Error("an unregistered pod's address on this node refused")
	}
	if a(stray) || a(anyv4) || other(stray) {
		t.Error("an address of no pod on this node accepted")
	}
	if len(fg.quarantined) != 0 {
		t.Fatalf("a release that refused routes left %v quarantined", fg.quarantined)
	}
}

// A rule set that cannot be read fails closed: the node is tainted, the
// table is rebuilt whole, the guard still runs, and the taint stays while
// reading fails, though the reconcile goes through.
func TestReadFailureTaintsRebuildsAndScans(t *testing.T) {
	g, fg, taint, log := guardRig(t)
	tbl := g.Table.(loggedTable).fakeTable
	tbl.readErr = errors.New("decoding a rule: unknown expression")
	fg.found = []enforce.Bypass{{Interface: "vethother", What: "tc clsact qdisc"}}
	if _, err := g.Reconcile(context.Background()); err == nil {
		t.Fatal("reconcile with an unreadable rule set reported no error")
	}
	if !slices.Equal(*log, []string{"taint", "quarantine vethother", "apply"}) || !taint.present {
		t.Fatalf("log %v tainted %v", *log, taint.present)
	}
	if got := sandboxesOf(tbl.state()); got != "vetha=a@10.244.1.10:20000/20001" {
		t.Fatalf("rebuilt with sandboxes %s", got)
	}

	// Still unreadable, the bypass gone: the veth is released but the node
	// stays tainted.
	*log = nil
	fg.found = nil
	if _, err := g.Reconcile(context.Background()); err == nil {
		t.Fatal("reconcile with an unreadable rule set reported no error")
	}
	if slices.Contains(*log, "untaint") || !taint.present {
		t.Fatalf("untainted while the rule set is unreadable: %v", *log)
	}

	tbl.readErr = nil
	*log = nil
	mustReconcile(t, g)
	if !slices.Equal(*log, []string{"untaint"}) {
		t.Fatalf("log %v", *log)
	}
}

// Uplinks that cannot be found fail closed: the node is tainted, and the
// reconcile goes on with the last uplinks found, so the guard still skips
// them; with none ever found, nothing is touched.
func TestUplinkFailureTaintsAndKeepsTheLastUplinks(t *testing.T) {
	g, fg, taint, log := guardRig(t)
	g.Uplinks = func() ([]string, error) { return nil, errors.New("netlink: EPERM") }
	fg.found = []enforce.Bypass{{Interface: "vetha", What: "tc clsact qdisc"}}
	if _, err := g.Reconcile(context.Background()); err == nil {
		t.Fatal("reconcile without uplinks reported no error")
	}
	if !slices.Equal(*log, []string{"taint", "quarantine vetha"}) || !taint.present {
		t.Fatalf("log %v tainted %v", *log, taint.present)
	}
	if !slices.Contains(fg.skipped, "eth0") || fg.quarantined["eth0"] {
		t.Fatalf("the last uplink was not skipped: skipped %v quarantined %v", fg.skipped, fg.quarantined)
	}
	fg.found = nil
	if _, err := g.Reconcile(context.Background()); err == nil || !taint.present {
		t.Fatalf("untainted while the uplinks are unknown: %v", err)
	}

	// A fresh agent that never found its uplinks takes them from the table.
	g2, fg2, taint2, log2 := guardRig(t)
	tbl := g2.Table.(loggedTable).fakeTable
	g3 := newRig(newWorld(), tbl)
	g3.Table, g3.Guard, g3.Taint = g2.Table, fg2, g2.Taint
	g3.Uplinks = g.Uplinks
	*log2 = nil
	if _, err := g3.Reconcile(context.Background()); err == nil || !taint2.present {
		t.Fatalf("reconcile without uplinks: err %v tainted %v", err, taint2.present)
	}
	if !slices.Contains(fg2.skipped, "eth0") {
		t.Fatalf("the table's uplink was not skipped: %v", fg2.skipped)
	}

	// With no uplink known at all, nothing is applied or scanned.
	g4 := newRig(newWorld(), &fakeTable{})
	fg4 := &fakeGuard{pods: []string{"vetha"}, quarantined: map[string]bool{}, log: log2}
	ft4 := &fakeTaint{log: log2}
	g4.Guard, g4.Taint, g4.Uplinks = fg4, ft4, g.Uplinks
	if _, err := g4.Reconcile(context.Background()); err == nil || !ft4.present {
		t.Fatalf("reconcile without uplinks: err %v tainted %v", err, ft4.present)
	}
	if g4.table.applies != 0 || fg4.skipped != nil || len(fg4.quarantined) != 0 {
		t.Fatalf("touched the node without an uplink: applies %d scanned %v", g4.table.applies, fg4.skipped)
	}
}
