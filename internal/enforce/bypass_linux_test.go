//go:build linux

package enforce

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/boxeai/boxe/internal/tcx"
)

// TestScanBypasses: each hook that would let a pod's packets skip the
// table is reported on that pod's veth, and nothing is reported once it is
// gone. A quarantined veth carries no traffic, and gets its routes back
// when released.
func TestScanBypasses(t *testing.T) {
	requireScratchNetns(t)
	podNS := "bxbyp" + strconv.Itoa(os.Getpid())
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
	t.Cleanup(func() {
		_ = sh(fmt.Sprintf("ip netns del %s; ip link del vbxpod; ip link del vbxup; nft delete table netdev bxt; nft delete table inet bxt", podNS))
	})
	must(fmt.Sprintf(`
ip link set lo up
ip netns add %[1]s
ip link add vbxpod type veth peer name eth0 netns %[1]s
ip addr add 10.98.1.1/32 dev vbxpod
ip link set vbxpod up
ip route add 10.98.1.2/32 dev vbxpod
ip -n %[1]s addr add 10.98.1.2/32 dev eth0
ip -n %[1]s link set eth0 up
ip -n %[1]s link set lo up
ip -n %[1]s route add 10.98.1.1/32 dev eth0
# An uplink: a veth the scan is told to skip.
ip link add vbxup type veth peer name eth1 netns %[1]s
ip link set vbxup up
`, podNS))
	skip := func(n string) bool { return n == "vbxup" }
	// On a kernel with TCX a pod veth carries the to-Guest check, without
	// which the scan reports it; the cases below look at one hook each, on
	// a veth that has the check and no ingress head program. The node's
	// answers to the pod are stamped as table inet boxe stamps them.
	if l, err := net.InterfaceByName("vbxpod"); err != nil {
		t.Fatal(err)
	} else if _, err := tcx.Programs(l.Index, tcx.Egress); err == nil {
		if bs, err := ScanBypasses(skip); err != nil || !slices.Equal(bs, []Bypass{{Interface: "vbxpod", What: "no to-Guest check on the TCX egress hook"}}) {
			t.Fatalf("veth without the to-Guest check: %v %v", bs, err)
		}
		fd, _, err := toGuestProgram.load()
		if err != nil {
			t.Fatal(err)
		}
		if err := tcx.Attach(l.Index, tcx.Egress, fd, true); err != nil {
			t.Fatal(err)
		}
		stampOutput(t, "vbxpod")
	}
	scan := func() []Bypass {
		t.Helper()
		bs, err := ScanBypasses(skip)
		if err != nil {
			t.Fatal(err)
		}
		return bs
	}
	if bs := scan(); len(bs) != 0 {
		t.Fatalf("clean node: %v", bs)
	}

	for _, tc := range []struct{ name, add, del, want string }{
		{"tc clsact", "tc qdisc add dev vbxpod clsact", "tc qdisc del dev vbxpod clsact", "tc clsact qdisc"},
		{"tc ingress", "tc qdisc add dev vbxpod ingress", "tc qdisc del dev vbxpod ingress", "tc ingress qdisc"},
		{"macvlan", "ip link add bxmv link vbxpod type macvlan mode bridge", "ip link del bxmv", "upper device bxmv (macvlan)"},
		{"vlan", "ip link add link vbxpod name bxvl type vlan id 7", "ip link del bxvl", "upper device bxvl (vlan)"},
		{"ipvlan", "ip link add bxiv link vbxpod type ipvlan mode l2", "ip link del bxiv", "upper device bxiv (ipvlan)"},
		{"bridge", "ip link add bxbr type bridge && ip link set vbxpod master bxbr", "ip link del bxbr", "enslaved to bxbr (bridge)"},
		{"netdev chain", "nft add table netdev bxt && nft add chain netdev bxt c '{ type filter hook ingress device vbxpod priority 0; }'",
			"nft delete table netdev bxt", "nftables netdev chain bxt c bound to it"},
		{"inet ingress chain", "nft add table inet bxt && nft add chain inet bxt c '{ type filter hook ingress device vbxpod priority 0; }'",
			"nft delete table inet bxt", "nftables inet chain bxt c bound to it"},
		{"flowtable", "nft add table inet bxt && nft add flowtable inet bxt ft '{ hook ingress priority 0; devices = { vbxpod }; }'",
			"nft delete table inet bxt", "nftables flowtable bxt ft bound to it"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			must(tc.add)
			bs := scan()
			must(tc.del)
			want := Bypass{Interface: "vbxpod", What: tc.want}
			if len(bs) != 1 || bs[0] != want {
				t.Fatalf("scan: %v, want [%v]", bs, want)
			}
			if bs := scan(); len(bs) != 0 {
				t.Fatalf("after removal: %v", bs)
			}
		})
	}
	t.Run("netdev chain on a device wildcard", func(t *testing.T) {
		if err := sh(`nft add table netdev bxt && nft add chain netdev bxt c '{ type filter hook ingress devices = { "vbx*" } priority 0; }'`); err != nil {
			_ = sh("nft delete table netdev bxt")
			t.Skipf("kernel or nft without device wildcards: %v", err)
		}
		bs := scan()
		must("nft delete table netdev bxt")
		if len(bs) != 1 || bs[0].Interface != "vbxpod" {
			t.Fatalf("scan: %v", bs)
		}
	})
	t.Run("flowtable on a device wildcard", func(t *testing.T) {
		if err := sh(`nft add table inet bxt && nft add flowtable inet bxt ft '{ hook ingress priority 0; devices = { "vbx*" }; }'`); err != nil {
			_ = sh("nft delete table inet bxt")
			t.Skipf("kernel or nft without device wildcards on flowtables: %v", err)
		}
		bs := scan()
		must("nft delete table inet bxt")
		if len(bs) != 1 || bs[0].Interface != "vbxpod" {
			t.Fatalf("scan: %v", bs)
		}
	})
	t.Run("mpls input", func(t *testing.T) {
		if _, err := os.Stat("/proc/sys/net/mpls/conf/vbxpod/input"); err != nil {
			t.Skipf("module mpls_router not loaded: %v", err)
		}
		must("echo 1 > /proc/sys/net/mpls/conf/vbxpod/input")
		bs := scan()
		must("echo 0 > /proc/sys/net/mpls/conf/vbxpod/input")
		want := Bypass{Interface: "vbxpod", What: "MPLS input enabled (net.mpls.conf.vbxpod.input = 1)"}
		if len(bs) != 1 || bs[0] != want {
			t.Fatalf("scan: %v, want [%v]", bs, want)
		}
		if bs := scan(); len(bs) != 0 {
			t.Fatalf("after removal: %v", bs)
		}
	})
	t.Run("skipped interface", func(t *testing.T) {
		must("tc qdisc add dev vbxup clsact")
		bs := scan()
		must("tc qdisc del dev vbxup clsact")
		if len(bs) != 0 {
			t.Fatalf("a skipped interface was reported: %v", bs)
		}
	})

	t.Run("quarantine", func(t *testing.T) {
		listenTCP(t, 31500, func(c *net.TCPConn) { fmt.Fprintln(c, "NODE") })
		ping := func() error {
			var got string
			inNetns(t, podNS, func() { got = dialTCP("", "10.98.1.1:31500") })
			if got != "NODE" {
				return errors.New(got)
			}
			return nil
		}
		if err := ping(); err != nil {
			t.Fatalf("control: pod cannot reach the node: %v", err)
		}
		if err := Quarantine("vbxpod"); err != nil {
			t.Fatal(err)
		}
		if q, _ := Quarantined(); len(q) != 1 || q[0] != "vbxpod" {
			t.Fatalf("quarantined: %v", q)
		}
		if err := ping(); err == nil {
			t.Fatal("a quarantined interface carried traffic")
		}
		out, _ := exec.Command("ip", "route", "show", "dev", "vbxpod").CombinedOutput()
		if strings.Contains(string(out), "10.98.1.2") {
			t.Fatalf("route through a down link still present: %s", out)
		}
		if err := Quarantine("vbxpod"); err != nil {
			t.Fatalf("second quarantine: %v", err)
		}
		podIP := func(a netip.Addr) bool { return a == netip.MustParseAddr("10.98.1.2") }
		if err := Release("vbxpod", podIP); err != nil {
			t.Fatal(err)
		}
		out, _ = exec.Command("ip", "route", "show", "dev", "vbxpod").CombinedOutput()
		if !strings.Contains(string(out), "10.98.1.2 scope link") {
			t.Fatalf("route not restored: %s", out)
		}
		if q, _ := Quarantined(); len(q) != 0 {
			t.Fatalf("still quarantined: %v", q)
		}
		if err := ping(); err != nil {
			t.Fatalf("released interface carries no traffic: %v", err)
		}

		// A mark written by someone else: only the host route to the pod's
		// own address is put back from it.
		must(`ip link set vbxpod down
ip link set vbxpod alias "boxe-quarantine 0.0.0.0/0,254,0,3 10.98.7.0/24,254,253,3 10.98.1.2/32,254,253,3"`)
		var refused *RoutesRefusedError
		if err := Release("vbxpod", podIP); !errors.As(err, &refused) || len(refused.Routes) != 2 {
			t.Fatalf("release of a forged mark: %v", err)
		}
		out, _ = exec.Command("ip", "route", "show", "dev", "vbxpod").CombinedOutput()
		if strings.Contains(string(out), "default") || strings.Contains(string(out), "10.98.7.0") || !strings.Contains(string(out), "10.98.1.2 scope link") {
			t.Fatalf("routes after releasing a forged mark: %s", out)
		}

		// LinkGuard puts back the routes it saw, whatever the alias says.
		g := &LinkGuard{}
		if err := g.Quarantine("vbxpod"); err != nil {
			t.Fatal(err)
		}
		must(`ip link set vbxpod alias "boxe-quarantine 0.0.0.0/0,254,0,3"`)
		if err := g.Release("vbxpod", func(netip.Addr) bool { return false }); err != nil {
			t.Fatal(err)
		}
		out, _ = exec.Command("ip", "route", "show", "dev", "vbxpod").CombinedOutput()
		if strings.Contains(string(out), "default") || !strings.Contains(string(out), "10.98.1.2 scope link") {
			t.Fatalf("routes after a LinkGuard release: %s", out)
		}
		if err := ping(); err != nil {
			t.Fatalf("released interface carries no traffic: %v", err)
		}
		// Release leaves an interface boxe-node did not set down alone.
		must("ip link set vbxup down")
		if err := Release("vbxup", nil); err != nil {
			t.Fatal(err)
		}
		if out, _ := exec.Command("ip", "-br", "link", "show", "vbxup").CombinedOutput(); !strings.Contains(string(out), "DOWN") {
			t.Fatalf("Release raised an interface it had not quarantined: %s", out)
		}
	})
}
