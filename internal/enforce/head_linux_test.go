//go:build linux

package enforce

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"testing"

	"github.com/google/nftables"

	"github.com/boxeai/boxe/internal/tcx"
	"golang.org/x/sys/unix"
)

// stampClass is ToGuestPriority as tc and nft write a priority: b0e:1.
var stampClass = fmt.Sprintf("%x:%x", ToGuestPriority>>16, ToGuestPriority&0xffff)

// stampOutput makes every packet the node sends out of dev carry the
// to-Guest stamp, as table inet boxe does for what it accepts towards a
// registered Sandbox interface, for tests that run without that table.
func stampOutput(t *testing.T, dev string) {
	t.Helper()
	c, err := nftables.New()
	if err != nil {
		t.Fatal(err)
	}
	tb := c.AddTable(&nftables.Table{Family: nftables.TableFamilyINet, Name: "bxstamp"})
	ch := c.AddChain(&nftables.Chain{Name: "out", Table: tb, Type: nftables.ChainTypeFilter,
		Hooknum: nftables.ChainHookOutput, Priority: nftables.ChainPriorityFilter})
	c.AddRule(&nftables.Rule{Table: tb, Chain: ch, Exprs: flatten([]any{oif(), eq(1, ifname(dev)), stamp()})})
	if err := c.Flush(); err != nil {
		t.Fatalf("stamping output to %s: %v", dev, err)
	}
	t.Cleanup(func() { _ = exec.Command("nft", "delete", "table", "inet", "bxstamp").Run() })
}

// TestHeadProgram: boxe's head programs, first on both TCX hooks of a pod
// veth, keep the legacy tc hook from every packet in both directions (a
// clsact qdisc whose filters drop everything drops nothing), so the scan
// accepts the qdisc; without them the same qdisc drops the pod's traffic
// and is a bypass. A TCX program behind boxe's is never reached and
// accepted; one ahead of it is a bypass that attaching does not hide. An
// egress hook without the to-Guest check is a bypass by itself; one that
// holds the pass-only program gets the check in its place. DetachHeads
// takes both programs off.
func TestHeadProgram(t *testing.T) {
	requireScratchNetns(t)
	podNS := "bxhd" + strconv.Itoa(os.Getpid())
	sh := func(script string) error {
		out, err := exec.Command("sh", "-ec", script).CombinedOutput()
		if err != nil {
			return fmt.Errorf("%v: %s", err, out)
		}
		return nil
	}
	must := func(script string) {
		t.Helper()
		if err := sh(script); err != nil {
			t.Fatalf("%s: %v", script, err)
		}
	}
	t.Cleanup(func() { _ = sh(fmt.Sprintf("ip netns del %s; ip link del vbxhd", podNS)) })
	must(fmt.Sprintf(`
ip link set lo up
ip netns add %[1]s
ip link add vbxhd type veth peer name eth0 netns %[1]s
ip addr add 10.98.2.1/32 dev vbxhd
ip link set vbxhd up
ip route add 10.98.2.2/32 dev vbxhd
ip -n %[1]s addr add 10.98.2.2/32 dev eth0
ip -n %[1]s link set eth0 up
ip -n %[1]s link set lo up
ip -n %[1]s route add 10.98.2.1/32 dev eth0
`, podNS))
	l, err := net.InterfaceByName("vbxhd")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tcx.Programs(l.Index, tcx.Ingress); err == tcx.ErrUnsupported {
		t.Skip("kernel without TCX")
	}
	all := func(string) bool { return false }
	scan := func(attach bool) []Bypass {
		t.Helper()
		var bs []Bypass
		var errs []error
		var err error
		if attach {
			bs, errs, err = AttachAndScan(all)
		} else {
			bs, err = ScanBypasses(all)
		}
		if err != nil || len(errs) > 0 {
			t.Fatalf("scan: %v %v", err, errs)
		}
		return bs
	}
	stampOutput(t, "vbxhd")
	fds, tags := map[tcx.Direction]int{}, map[tcx.Direction][8]byte{}
	for _, dir := range []tcx.Direction{tcx.Ingress, tcx.Egress} {
		fd, tag, err := headFor(dir).load()
		if err != nil {
			t.Fatal(err)
		}
		fds[dir], tags[dir] = fd, tag
	}
	// chain returns, for one hook, "boxe" for each program tagged as
	// boxe's program for that hook and its ID for any other.
	chain := func(dir tcx.Direction) []string {
		t.Helper()
		ids, err := tcx.Programs(l.Index, dir)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, id := range ids {
			info, err := tcx.InfoByID(id)
			if err != nil {
				t.Fatal(err)
			}
			if info.Tag == tags[dir] {
				out = append(out, "boxe")
			} else {
				out = append(out, strconv.Itoa(int(id)))
			}
		}
		return out
	}
	listenTCP(t, 31501, func(c *net.TCPConn) { fmt.Fprintln(c, "NODE") })
	reaches := func() bool {
		var got string
		inNetns(t, podNS, func() { got = dialTCP("", "10.98.2.1:31501") })
		return got == "NODE"
	}

	if bs := scan(true); len(bs) != 0 {
		t.Fatalf("clean veth: %v", bs)
	}
	for _, dir := range []tcx.Direction{tcx.Ingress, tcx.Egress} {
		if c := chain(dir); !slices.Equal(c, []string{"boxe"}) {
			t.Fatalf("%s chain after attach: %v", dir, c)
		}
	}
	if bs := scan(true); len(bs) != 0 || !slices.Equal(chain(tcx.Ingress), []string{"boxe"}) {
		t.Fatalf("second attach: %v, ingress chain %v", bs, chain(tcx.Ingress))
	}
	// skipped is what SkippedPrograms reports for the veth.
	skipped := func() string {
		t.Helper()
		s, err := SkippedPrograms("vbxhd")
		if err != nil {
			t.Fatalf("SkippedPrograms: %v", err)
		}
		return s
	}
	if s := skipped(); s != "" {
		t.Fatalf("head program alone skips %q", s)
	}

	// Legacy tc filters that drop every packet, both ways.
	must(`tc qdisc add dev vbxhd clsact
tc filter add dev vbxhd ingress matchall action drop
tc filter add dev vbxhd egress matchall action drop`)
	if bs := scan(false); len(bs) != 0 {
		t.Fatalf("clsact behind the head program: %v", bs)
	}
	if !reaches() {
		t.Fatal("the legacy tc filters ran behind the head program")
	}
	if s, want := skipped(), "1 tc ingress filter, 1 tc egress filter"; s != want {
		t.Fatalf("skipped behind the head program: %q, want %q", s, want)
	}

	// The control: without the head program the filters run.
	fd := fds[tcx.Ingress]
	for _, dir := range []tcx.Direction{tcx.Ingress, tcx.Egress} {
		if err := tcx.Detach(l.Index, dir, fds[dir]); err != nil {
			t.Fatal(err)
		}
	}
	if reaches() {
		t.Fatal("control: the drop filters let the pod through")
	}
	if s := skipped(); s != "" {
		t.Fatalf("without the head program nothing is skipped, got %q", s)
	}
	// An egress hook without the to-Guest check is a bypass by itself.
	noCheck := Bypass{Interface: "vbxhd", What: "no to-Guest check on the TCX egress hook"}
	want := []Bypass{noCheck, {Interface: "vbxhd", What: "tc clsact qdisc"}}
	if bs := scan(false); !slices.Equal(bs, want) {
		t.Fatalf("clsact without the head programs: %v, want %v", bs, want)
	}
	// Only the egress hook headed: the qdisc's ingress side is reachable.
	if err := tcx.Attach(l.Index, tcx.Egress, fds[tcx.Egress], true); err != nil {
		t.Fatal(err)
	}
	want = want[1:]
	if bs := scan(false); !slices.Equal(bs, want) {
		t.Fatalf("clsact with only egress headed: %v, want %v", bs, want)
	}
	if s, want := skipped(), "1 tc egress filter"; s != want {
		t.Fatalf("only egress headed skips %q, want %q", s, want)
	}
	if bs := scan(true); len(bs) != 0 || !reaches() {
		t.Fatalf("attached again: %v, reaches %v", bs, reaches())
	}

	// A program behind the head program is never reached.
	dropFd, err := tcx.Load(tcx.Return(tcx.Drop), "bx_drop")
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(dropFd)
	if err := tcx.Attach(l.Index, tcx.Ingress, dropFd, false); err != nil {
		t.Fatal(err)
	}
	if c := chain(tcx.Ingress); len(c) != 2 || c[0] != "boxe" {
		t.Fatalf("ingress chain: %v", c)
	}
	if bs := scan(true); len(bs) != 0 || !reaches() {
		t.Fatalf("drop program behind boxe's: %v, reaches %v", bs, reaches())
	}
	if s, want := skipped(), "1 TCX ingress program, 1 tc ingress filter, 1 tc egress filter"; s != want {
		t.Fatalf("skipped with a TCX program behind: %q, want %q", s, want)
	}
	must("tc qdisc del dev vbxhd clsact")
	if err := tcx.Detach(l.Index, tcx.Ingress, dropFd); err != nil {
		t.Fatal(err)
	}

	// A program ahead of it is a bypass, which attaching leaves in place.
	nextFd, err := tcx.Load(tcx.Return(tcx.Next), "bx_next")
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(nextFd)
	if err := tcx.Attach(l.Index, tcx.Ingress, nextFd, true); err != nil {
		t.Fatal(err)
	}
	ahead := chain(tcx.Ingress)[0]
	want = []Bypass{{Interface: "vbxhd", What: "TCX ingress program " + ahead + " ahead of boxe's"}}
	for _, attach := range []bool{false, true} {
		if bs := scan(attach); !slices.Equal(bs, want) {
			t.Fatalf("program ahead (attach %v): %v, want %v", attach, bs, want)
		}
	}
	if c := chain(tcx.Ingress); len(c) != 2 || c[1] != "boxe" {
		t.Fatalf("attaching moved the head program: %v", c)
	}
	if s := skipped(); s != "" {
		t.Fatalf("the head program is not first on ingress and egress has nothing behind it, got %q", s)
	}

	// Another program with no head program on the hook.
	if err := tcx.Detach(l.Index, tcx.Ingress, fd); err != nil {
		t.Fatal(err)
	}
	want = []Bypass{{Interface: "vbxhd", What: "1 TCX ingress programs"}}
	if bs := scan(false); !slices.Equal(bs, want) {
		t.Fatalf("foreign program alone: %v, want %v", bs, want)
	}
	// Attaching puts the head program ahead of it.
	if bs := scan(true); len(bs) != 0 {
		t.Fatalf("after attaching ahead of a foreign program: %v", bs)
	}
	if c := chain(tcx.Ingress); len(c) != 2 || c[0] != "boxe" {
		t.Fatalf("ingress chain: %v", c)
	}
	if err := tcx.Detach(l.Index, tcx.Ingress, nextFd); err != nil {
		t.Fatal(err)
	}

	// An earlier boxe-node's head programs (another load of the same
	// instructions) count as boxe's: no second one is attached.
	before := map[tcx.Direction][]uint32{}
	for _, dir := range []tcx.Direction{tcx.Ingress, tcx.Egress} {
		if err := tcx.Detach(l.Index, dir, fds[dir]); err != nil {
			t.Fatal(err)
		}
		p := headFor(dir)
		oldFd, err := tcx.Load(p.insns, p.name)
		if err != nil {
			t.Fatal(err)
		}
		if err := tcx.Attach(l.Index, dir, oldFd, true); err != nil {
			t.Fatal(err)
		}
		unix.Close(oldFd) // the attachment holds the program
		before[dir], _ = tcx.Programs(l.Index, dir)
	}
	if bs := scan(true); len(bs) != 0 {
		t.Fatalf("earlier head programs: %v", bs)
	}
	for _, dir := range []tcx.Direction{tcx.Ingress, tcx.Egress} {
		if ids, _ := tcx.Programs(l.Index, dir); !slices.Equal(ids, before[dir]) {
			t.Fatalf("%s: programs %v, want the earlier head program alone %v", dir, ids, before[dir])
		}
	}

	// A boxe-node from before the to-Guest check left the pass-only
	// program on egress: the check takes its place, and nothing stays
	// behind it.
	ids, _ := tcx.Programs(l.Index, tcx.Egress)
	checkFd, err := tcx.FdByID(ids[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := tcx.Replace(l.Index, tcx.Egress, fds[tcx.Ingress], checkFd); err != nil {
		t.Fatalf("putting the pass-only program on egress: %v", err)
	}
	unix.Close(checkFd)
	if bs := scan(false); !slices.Equal(bs, []Bypass{{Interface: "vbxhd", What: "1 TCX egress programs"}}) {
		t.Fatalf("pass-only program on egress: %v", bs)
	}
	if bs := scan(true); len(bs) != 0 || !slices.Equal(chain(tcx.Egress), []string{"boxe"}) || !reaches() {
		t.Fatalf("after replacing the pass-only program: %v, egress chain %v, reaches %v", bs, chain(tcx.Egress), reaches())
	}

	// DetachHeads takes both programs off a veth, and leaves others alone.
	if err := tcx.Attach(l.Index, tcx.Ingress, nextFd, false); err != nil {
		t.Fatal(err)
	}
	if err := DetachHeads([]string{"vbxhd", "lo", "bx-no-such"}); err != nil {
		t.Fatal(err)
	}
	if in, eg := chain(tcx.Ingress), chain(tcx.Egress); len(in) != 1 || in[0] == "boxe" || len(eg) != 0 {
		t.Fatalf("after DetachHeads: ingress %v, egress %v", in, eg)
	}
}
