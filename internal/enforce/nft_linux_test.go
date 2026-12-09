//go:build linux

package enforce

import (
	"net/netip"
	"os"
	"os/exec"
	"reflect"
	"strings"
	"testing"
)

// These tests program a real kernel. They run only as root in a throwaway
// network namespace, with BOXE_NFT_TEST=1; see hack/nft-test.sh.
func requireScratchNetns(t *testing.T) {
	t.Helper()
	if os.Getenv("BOXE_NFT_TEST") != "1" || os.Geteuid() != 0 {
		t.Skip("set BOXE_NFT_TEST=1 and run as root in a scratch netns (hack/nft-test.sh)")
	}
}

func nftList(t *testing.T) string {
	t.Helper()
	out, err := exec.Command("nft", "list", "table", "inet", TableName).CombinedOutput()
	if err != nil {
		t.Fatalf("nft list: %v: %s", err, out)
	}
	return string(out)
}

func sb(iface, uid, ip string, tp, dp uint16) Sandbox {
	return Sandbox{Interface: iface, PodUID: uid, PodIP: netip.MustParseAddr(ip), TunnelPort: tp, DNSPort: dp}
}

func TestTableLifecycle(t *testing.T) {
	requireScratchNetns(t)
	tbl := &Table{}
	_ = tbl.Delete()
	t.Cleanup(func() { _ = tbl.Close() })

	cur, err := tbl.Read()
	if err != nil || cur.Exists {
		t.Fatalf("fresh namespace: exists=%v err=%v", cur.Exists, err)
	}

	s1 := State{
		NodeInterfaces: []string{"eth0"},
		Exempt:         []string{"veth1111"},
		Sandboxes: []Sandbox{
			sb("vethaaaa", "uid-a", "10.244.1.12", 20000, 20001),
			sb("vethbbbb", "uid-b", "10.244.1.13", 20002, 20003),
		},
	}
	if err := tbl.Apply(cur, ElementsOf(s1)); err != nil {
		t.Fatalf("create: %v", err)
	}
	assertState(t, tbl, s1)
	out := nftList(t)
	t.Log(out)
	for _, want := range []string{
		`type filter hook prerouting priority raw; policy accept;`,
		`iifname @node_iface accept comment "node uplink; ` + RulesetVersion + `; listeners 20000-29999"`,
		`iifkind "veth" jump pod_interface`,
		`iifname != @sandbox_src counter packets 0 bytes 0 drop comment "unregistered pod interface"`,
		`iifname . ip saddr != @sandbox_addr counter packets 0 bytes 0 drop comment "spoofed source"`,
		`type nat hook prerouting priority dstnat - 10; policy accept;`,
		`redirect to :iifname map @dns_port`,
		`redirect to :iifname map @tunnel_port`,
		`iifname @sandbox_src ct direction reply accept`,
		`iifname @sandbox_src ct status dnat iifname . th dport @sandbox_listener accept`,
		`iifname @sandbox_src counter packets 0 bytes 0 drop comment "sandbox to node, not via redirect"`,
		`tcp dport 20000-29999 counter packets 0 bytes 0 drop comment "listener port, tcp, not from a sandbox"`,
		`udp dport 20000-29999 counter packets 0 bytes 0 drop comment "listener port, udp, not from a sandbox"`,
		`ip saddr @sandbox_ip counter packets 0 bytes 0 drop comment "sandbox source address leaving the node"`,
		`meta mark 0x00000b0e`,
		`oifname . ip daddr @sandbox_addr meta priority set b0e:1 accept comment "ingress delivery"`,
		`"vethaaaa" comment "uid-a" : 10.244.1.12`,
		`"vethaaaa" . 20000`,
		`10.244.1.13`,
		`"vethbbbb" : 20003`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("nft list lacks %q", want)
		}
	}

	// Incremental: a recycled interface name with a new pod UID and ports,
	// one Sandbox gone, one new, a new exempt interface.
	s2 := State{
		NodeInterfaces: []string{"eth0"},
		Exempt:         []string{"veth1111", "veth2222"},
		Sandboxes: []Sandbox{
			sb("vethaaaa", "uid-a2", "10.244.1.12", 20004, 20005),
			sb("vethcccc", "uid-c", "10.244.1.14", 20006, 20007),
		},
	}
	cur, _ = tbl.Read()
	if err := tbl.Apply(cur, ElementsOf(s2)); err != nil {
		t.Fatalf("update: %v", err)
	}
	assertState(t, tbl, s2)
	if out := nftList(t); strings.Contains(out, "uid-a\"") || strings.Contains(out, ": 20000") || strings.Contains(out, "vethbbbb") {
		t.Errorf("stale elements left:\n%s", out)
	}

	// A failing transaction changes nothing: claim an element exists that
	// does not, so its delete fails and the whole batch is refused.
	cur, _ = tbl.Read()
	bogus := cur
	bogus.Elements = ElementsOf(State{NodeInterfaces: []string{"eth0", "nosuch0"}, Exempt: s2.Exempt, Sandboxes: s2.Sandboxes})
	if err := tbl.Apply(bogus, ElementsOf(s1)); err == nil {
		t.Fatal("transaction with a bad delete succeeded")
	}
	assertState(t, tbl, s2)

	// A table built for another listener range is not current; its elements
	// are still read.
	other := &Table{ListenerPorts: PortRange{Min: 30000, Max: 30999}}
	if cur, err := other.Read(); err != nil || !cur.Exists || cur.Current || StateOf(cur.Elements).Sandboxes == nil {
		t.Fatalf("other range: exists=%v current=%v err=%v", cur.Exists, cur.Current, err)
	}

	// A table of an earlier version, without a set this one has, is not
	// current; the elements of the sets it has are still read.
	if err := tbl.Close(); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("sh", "-c", `nft delete table inet `+TableName+` && nft -f - <<'EOF'
table inet `+TableName+` {
	map sandbox_src { type ifname : ipv4_addr; elements = { "vethaaaa" comment "uid-a2" : 10.244.1.12 } }
	map tunnel_port { type ifname : inet_service; elements = { "vethaaaa" : 20004 } }
	map dns_port { type ifname : inet_service; elements = { "vethaaaa" : 20005 } }
}
EOF`).CombinedOutput(); err != nil {
		t.Fatalf("building an earlier table: %v %s", err, out)
	}
	if cur, err := tbl.Read(); err != nil || !cur.Exists || cur.Current || len(StateOf(cur.Elements).Sandboxes) != 1 {
		t.Fatalf("earlier table: exists=%v current=%v err=%v elements=%+v", cur.Exists, cur.Current, err, cur.Elements)
	}
	cur, _ = tbl.Read()
	if err := tbl.Apply(cur, ElementsOf(s2)); err != nil {
		t.Fatalf("rebuild of an earlier table: %v", err)
	}
	assertState(t, tbl, s2)

	// A table of another shape is rebuilt whole, keeping the given elements.
	// While boxe-node owns it nobody else can change it; its owner gone,
	// it can be.
	if out, err := exec.Command("nft", "flush", "chain", "inet", TableName, chainForward).CombinedOutput(); err == nil {
		t.Fatalf("nft flush chain of an owned table succeeded: %s", out)
	}
	if err := tbl.Close(); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("nft", "flush", "chain", "inet", TableName, chainForward).CombinedOutput(); err != nil {
		t.Fatalf("nft flush chain: %v %s", err, out)
	}
	cur, _ = tbl.Read()
	if !cur.Exists || cur.Current {
		t.Fatalf("damaged table: exists=%v current=%v", cur.Exists, cur.Current)
	}
	if got := StateOf(cur.Elements); len(got.Sandboxes) != 2 {
		t.Fatalf("damaged table's elements not read: %+v", got)
	}
	if err := tbl.Apply(cur, ElementsOf(s2)); err != nil {
		t.Fatalf("rebuild: %v", err)
	}
	assertState(t, tbl, s2)

	if err := tbl.Delete(); err != nil {
		t.Fatal(err)
	}
	if cur, _ := tbl.Read(); cur.Exists {
		t.Fatal("table still exists")
	}
}

func assertState(t *testing.T, tbl *Table, want State) {
	t.Helper()
	cur, err := tbl.Read()
	if err != nil || !cur.Exists || !cur.Current {
		t.Fatalf("read: exists=%v current=%v err=%v", cur.Exists, cur.Current, err)
	}
	want.Normalize()
	if got := StateOf(cur.Elements); !reflect.DeepEqual(got, want) {
		t.Fatalf("state\n got %+v\nwant %+v", got, want)
	}
	if d := Diff(cur.Elements, ElementsOf(want)); !d.Empty() {
		t.Fatalf("kernel elements differ from the state: %+v", d)
	}
}
