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

	"github.com/boxeai/boxe/internal/tcx"
	"golang.org/x/sys/unix"
)

// TestHeadProgram: boxe's head program, first on both TCX hooks of a pod
// veth, keeps the legacy tc hook from every packet in both directions (a
// clsact qdisc whose filters drop everything drops nothing), so the scan
// accepts the qdisc; without it the same qdisc drops the pod's traffic and
// is a bypass. A TCX program behind boxe's is never reached and accepted;
// one ahead of it is a bypass that attaching does not hide.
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
	_, tag, err := loadHead()
	if err != nil {
		t.Fatal(err)
	}
	// chain returns, for one hook, "boxe" for each program tagged as the
	// head program and its ID for any other.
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
			if info.Tag == tag {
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
	fd, _, _ := loadHead()
	for _, dir := range []tcx.Direction{tcx.Ingress, tcx.Egress} {
		if err := tcx.Detach(l.Index, dir, fd); err != nil {
			t.Fatal(err)
		}
	}
	if reaches() {
		t.Fatal("control: the drop filters let the pod through")
	}
	if s := skipped(); s != "" {
		t.Fatalf("without the head program nothing is skipped, got %q", s)
	}
	want := []Bypass{{Interface: "vbxhd", What: "tc clsact qdisc"}}
	if bs := scan(false); !slices.Equal(bs, want) {
		t.Fatalf("clsact without the head program: %v, want %v", bs, want)
	}
	// Only the egress hook headed: the qdisc's ingress side is reachable.
	if err := tcx.Attach(l.Index, tcx.Egress, fd, true); err != nil {
		t.Fatal(err)
	}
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

	// An earlier boxe-node's head program (another load of the same
	// instructions) counts as boxe's: no second one is attached.
	for _, dir := range []tcx.Direction{tcx.Ingress, tcx.Egress} {
		if err := tcx.Detach(l.Index, dir, fd); err != nil {
			t.Fatal(err)
		}
	}
	oldFd, err := tcx.Load(headInsns, headName)
	if err != nil {
		t.Fatal(err)
	}
	for _, dir := range []tcx.Direction{tcx.Ingress, tcx.Egress} {
		if err := tcx.Attach(l.Index, dir, oldFd, true); err != nil {
			t.Fatal(err)
		}
	}
	unix.Close(oldFd) // the attachment holds the program
	if bs := scan(true); len(bs) != 0 {
		t.Fatalf("earlier head program: %v", bs)
	}
	for _, dir := range []tcx.Direction{tcx.Ingress, tcx.Egress} {
		if ids, _ := tcx.Programs(l.Index, dir); len(ids) != 1 {
			t.Fatalf("%s: %d programs, want the earlier head program alone", dir, len(ids))
		}
	}
}
