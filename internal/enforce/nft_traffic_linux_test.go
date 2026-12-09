//go:build linux

package enforce

import (
	"bufio"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/boxeai/boxe/internal/origdst"
)

// TestListenerRangeTraffic sends real packets through the rule set. The
// scratch namespace the test runs in plays the node; around it:
//
//	sbx  a Sandbox pod (veth vbxsbx, 10.99.1.2), registered
//	up   another node, behind the uplink (veth vbxup, 10.99.2.2)
//	exm  an exempt system pod (veth vbxexm, 10.99.3.2)
//
// It checks that the Sandbox's TCP and DNS reach its listeners by redirect,
// that no other interface (uplink, exempt pod, the node's own lo) can open a
// connection or send a datagram to any port in the listener range, that
// ports outside the range are unaffected, and that replies to connections the
// node opens from a source port inside the range still arrive.
func TestListenerRangeTraffic(t *testing.T) {
	requireScratchNetns(t)
	tag := strconv.Itoa(os.Getpid())
	sbxNS, upNS, exmNS := "bxsbx"+tag, "bxup"+tag, "bxexm"+tag
	sh := func(script string) {
		t.Helper()
		if out, err := exec.Command("sh", "-ec", script).CombinedOutput(); err != nil {
			t.Fatalf("%v: %s\n%s", err, out, script)
		}
	}
	t.Cleanup(func() {
		_ = exec.Command("sh", "-c", fmt.Sprintf("ip netns del %s; ip netns del %s; ip netns del %s; ip link del vbxsbx; ip link del vbxup; ip link del vbxexm", sbxNS, upNS, exmNS)).Run()
	})
	sh(fmt.Sprintf(`
ip link set lo up
for ns in %[1]s %[2]s %[3]s; do ip netns add $ns; ip -n $ns link set lo up; done
# The Sandbox: a /32 behind a veth, as kindnet does it.
ip link add vbxsbx type veth peer name eth0 netns %[1]s
ip addr add 10.99.1.1/32 dev vbxsbx
ip link set vbxsbx up
ip route add 10.99.1.2/32 dev vbxsbx
ip -n %[1]s addr add 10.99.1.2/32 dev eth0
ip -n %[1]s link set eth0 up
ip -n %[1]s route add 169.254.1.1 dev eth0
ip -n %[1]s route add default via 169.254.1.1 dev eth0
ip -n %[1]s neigh add 169.254.1.1 lladdr $(ip -o link show vbxsbx | sed -n 's/.*link\/ether \([0-9a-f:]*\).*/\1/p') dev eth0 nud permanent
# Another node, behind the uplink.
ip link add vbxup type veth peer name eth0 netns %[2]s
ip addr add 10.99.2.1/24 dev vbxup
ip link set vbxup up
ip -n %[2]s addr add 10.99.2.2/24 dev eth0
ip -n %[2]s link set eth0 up
# An exempt system pod.
ip link add vbxexm type veth peer name eth0 netns %[3]s
ip addr add 10.99.3.1/24 dev vbxexm
ip link set vbxexm up
ip -n %[3]s addr add 10.99.3.2/24 dev eth0
ip -n %[3]s link set eth0 up
ip -n %[3]s route add default via 10.99.3.1
`, sbxNS, upNS, exmNS))

	tbl := &Table{ListenerPorts: PortRange{Min: 20000, Max: 20009}}
	_ = tbl.Delete()
	t.Cleanup(func() { _ = tbl.Delete(); _ = tbl.Close() })
	state := State{
		NodeInterfaces: []string{"vbxup"},
		Exempt:         []string{"vbxexm"},
		Sandboxes:      []Sandbox{sb("vbxsbx", "uid-sbx", "10.99.1.2", 20000, 20001)},
	}
	cur, err := tbl.Read()
	if err != nil {
		t.Fatal(err)
	}
	if err := tbl.Apply(cur, ElementsOf(state)); err != nil {
		t.Fatalf("apply: %v", err)
	}

	// Listeners on the "node": the Sandbox's Tunnel (TCP 20000) and DNS
	// relay (UDP 20001), another listener in the range (20005, TCP and UDP),
	// and a control TCP listener outside it (31000).
	listenTCP(t, 20000, func(c *net.TCPConn) {
		dst, err := origdst.Of(c)
		if err != nil {
			fmt.Fprintf(c, "NO-ORIGDST %v\n", err)
			return
		}
		fmt.Fprintf(c, "TUNNEL origdst=%s\n", dst)
	})
	listenTCP(t, 20005, func(c *net.TCPConn) { fmt.Fprintln(c, "IN-RANGE") })
	listenTCP(t, 31000, func(c *net.TCPConn) { fmt.Fprintln(c, "OUTSIDE") })
	echoUDP(t, 20001, "DNS")
	echoUDP(t, 20005, "IN-RANGE-UDP")
	// A server on the other node, for the reply check.
	inNetns(t, upNS, func() { listenTCP(t, 8080, func(c *net.TCPConn) { fmt.Fprintln(c, "PEER") }) })

	before := counters(t)

	// The Sandbox reaches its own listeners, by redirect.
	inNetns(t, sbxNS, func() {
		if got := dialTCP("", "203.0.113.9:443"); got != "TUNNEL origdst=203.0.113.9:443" {
			t.Errorf("sandbox TCP: %q", got)
		}
		if got := dialTCP("", "10.99.1.1:20005"); got != "TUNNEL origdst=10.99.1.1:20005" {
			t.Errorf("sandbox TCP to another in-range port: %q (want it redirected to its own Tunnel)", got)
		}
		if got := sendUDP("8.8.8.8:53"); got != "DNS" {
			t.Errorf("sandbox DNS: %q", got)
		}
	})

	// Nothing else opens anything in the range.
	for _, c := range []struct {
		name, ns string
		addrs    []string
	}{
		{"other node (uplink)", upNS, []string{"10.99.2.1"}},
		{"exempt pod", exmNS, []string{"10.99.3.1", "10.99.2.1"}},
		{"node itself", "", []string{"127.0.0.1", "10.99.2.1", "10.99.1.1"}},
	} {
		run := func() {
			for _, a := range c.addrs {
				for _, p := range []string{"20000", "20005"} {
					if got := dialTCP("", a+":"+p); !strings.HasPrefix(got, "ERR") {
						t.Errorf("%s: TCP %s:%s reached a listener: %q", c.name, a, p, got)
					}
				}
				for _, p := range []string{"20001", "20005"} {
					if got := sendUDP(a + ":" + p); !strings.HasPrefix(got, "ERR") {
						t.Errorf("%s: UDP %s:%s answered: %q", c.name, a, p, got)
					}
				}
				if got := dialTCP("", a+":31000"); got != "OUTSIDE" {
					t.Errorf("%s: TCP %s:31000 outside the range: %q", c.name, a, got)
				}
			}
		}
		if c.ns == "" {
			run()
		} else {
			inNetns(t, c.ns, run)
		}
	}

	// Replies to the node's own connections are not cut, even to a source
	// port inside the range.
	if got := dialTCP("10.99.2.1:20007", "10.99.2.2:8080"); got != "PEER" {
		t.Errorf("node connection from an in-range source port: %q", got)
	}

	after := counters(t)
	for _, c := range []string{CommentListenerTCP, CommentListenerUDP} {
		if after[c] <= before[c] {
			t.Errorf("counter %q did not increase (%d -> %d)", c, before[c], after[c])
		}
	}
	t.Logf("counters before %v after %v", before, after)
}

// inNetns runs f on an OS thread in the named network namespace. Sockets
// keep the namespace they were created in, so f may hand them to other
// goroutines. The thread is never returned to the pool.
func inNetns(t *testing.T, name string, f func()) {
	t.Helper()
	fd, err := unix.Open("/var/run/netns/"+name, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	done := make(chan error)
	go func() {
		runtime.LockOSThread()
		if err := unix.Setns(fd, unix.CLONE_NEWNET); err != nil {
			done <- err
			return
		}
		f()
		done <- nil
	}()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func listenTCP(t *testing.T, port int, serve func(*net.TCPConn)) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp4", fmt.Sprintf("0.0.0.0:%d", port))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				serve(c.(*net.TCPConn))
			}()
		}
	}()
	return ln
}

func echoUDP(t *testing.T, port int, answer string) {
	t.Helper()
	pc, err := net.ListenPacket("udp4", fmt.Sprintf("0.0.0.0:%d", port))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 512)
		for {
			_, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo([]byte(answer), from)
		}
	}()
}

// dialTCP connects (from local, if set) and returns the first line, or
// "ERR ...".
func dialTCP(local, addr string) string {
	d := net.Dialer{Timeout: time.Second}
	if local != "" {
		d.LocalAddr = net.TCPAddrFromAddrPort(netip.MustParseAddrPort(local))
	}
	c, err := d.Dial("tcp4", addr)
	if err != nil {
		return "ERR " + err.Error()
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	l, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		return "ERR read: " + err.Error()
	}
	return strings.TrimSpace(l)
}

func sendUDP(addr string) string {
	c, err := net.Dial("udp4", addr)
	if err != nil {
		return "ERR " + err.Error()
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(time.Second))
	if _, err := c.Write([]byte("probe")); err != nil {
		return "ERR " + err.Error()
	}
	buf := make([]byte, 64)
	n, err := c.Read(buf)
	if err != nil {
		return "ERR " + err.Error()
	}
	return string(buf[:n])
}

var testCounterRE = regexp.MustCompile(`counter packets (\d+) bytes \d+ drop comment "([^"]+)"`)

func counters(t *testing.T) map[string]int {
	t.Helper()
	out := map[string]int{}
	for _, m := range testCounterRE.FindAllStringSubmatch(nftList(t), -1) {
		n, _ := strconv.Atoi(m[1])
		out[m[2]] = n
	}
	return out
}

// TestOtherTablesTraffic plants, in another table of the scratch namespace
// (the node), rules that act on a Sandbox's packets around table inet boxe,
// and policy routing on the ingress-delivery mark, and sends real packets:
//
//	sbx  a Sandbox pod (veth vbxsbx, 10.99.1.2), registered, listening on
//	     TCP 8080
//	sb2  another Sandbox pod (veth vbxsb2, 10.99.4.2), registered, listening
//	     on TCP 8080
//	up   another node, behind the uplink (veth vbxup, 10.99.2.2)
//
// Without the input chain's rules for Sandboxes (no admission by
// connection state alone), a conntrack expectation and a rewrite after the
// redirect each reach a port on the node; without the output chain's
// source-address drop, a dup copy leaves the node; without the delivery
// rule's (interface, pod IP) pair, a fwmark rule sends a delivery for one
// Sandbox to the other; and a socket not bound to the Sandbox's interface,
// as ingress delivery binds it, is routed off the node.
func TestOtherTablesTraffic(t *testing.T) {
	requireScratchNetns(t)
	tag := strconv.Itoa(os.Getpid())
	sbxNS, sb2NS, upNS := "bxsbx"+tag, "bxsb2"+tag, "bxup"+tag
	sh := func(script string) {
		t.Helper()
		if out, err := exec.Command("sh", "-ec", script).CombinedOutput(); err != nil {
			t.Fatalf("%v: %s\n%s", err, out, script)
		}
	}
	t.Cleanup(func() {
		_ = exec.Command("sh", "-c", fmt.Sprintf("nft delete table ip boxe_plant; ip rule del fwmark 0xb0e lookup 4242; ip route flush table 4242; ip netns del %s; ip netns del %s; ip netns del %s; ip link del vbxsbx; ip link del vbxsb2; ip link del vbxup", sbxNS, sb2NS, upNS)).Run()
	})
	sh(fmt.Sprintf(`
ip link set lo up
for ns in %[1]s %[2]s %[3]s; do ip netns add $ns; ip -n $ns link set lo up; done
sandbox() { # veth ns node-address pod-address
  ip link add $1 type veth peer name eth0 netns $2
  ip addr add $3/32 dev $1
  ip link set $1 up
  ip route add $4/32 dev $1
  ip -n $2 addr add $4/32 dev eth0
  ip -n $2 link set eth0 up
  ip -n $2 route add 169.254.1.1 dev eth0
  ip -n $2 route add default via 169.254.1.1 dev eth0
  ip -n $2 neigh add 169.254.1.1 lladdr $(ip -o link show $1 | sed -n 's/.*link\/ether \([0-9a-f:]*\).*/\1/p') dev eth0 nud permanent
}
sandbox vbxsbx %[1]s 10.99.1.1 10.99.1.2
sandbox vbxsb2 %[2]s 10.99.4.1 10.99.4.2
# sbx also claims sb2's address, as a Guest that wants sb2's deliveries would.
ip -n %[1]s addr add 10.99.4.2/32 dev eth0
ip link add vbxup type veth peer name eth0 netns %[3]s
ip addr add 10.99.2.1/24 dev vbxup
ip link set vbxup up
ip -n %[3]s addr add 10.99.2.2/24 dev eth0
ip -n %[3]s link set eth0 up
ip -n %[3]s route add default via 10.99.2.1
`, sbxNS, sb2NS, upNS))

	tbl := &Table{ListenerPorts: PortRange{Min: 20000, Max: 20009}}
	_ = tbl.Delete()
	t.Cleanup(func() { _ = tbl.Delete(); _ = tbl.Close() })
	state := State{
		NodeInterfaces: []string{"vbxup"},
		Sandboxes: []Sandbox{
			sb("vbxsbx", "uid-sbx", "10.99.1.2", 20000, 20001),
			sb("vbxsb2", "uid-sb2", "10.99.4.2", 20002, 20003),
		},
	}
	cur, err := tbl.Read()
	if err != nil {
		t.Fatal(err)
	}
	if err := tbl.Apply(cur, ElementsOf(state)); err != nil {
		t.Fatalf("apply: %v", err)
	}
	listenTCP(t, 20000, func(c *net.TCPConn) { fmt.Fprintln(c, "TUNNEL") })
	echoUDP(t, 20001, "DNS")
	escaped := make(chan string, 16)
	listenTCP(t, 47995, func(c *net.TCPConn) { escaped <- "tcp 47995"; fmt.Fprintln(c, "NODE-PORT") })
	recvUDP(t, "", 31001, escaped)
	inNetns(t, sbxNS, func() { listenTCP(t, 8080, func(c *net.TCPConn) { fmt.Fprintln(c, "SBX") }) })
	inNetns(t, sb2NS, func() { listenTCP(t, 8080, func(c *net.TCPConn) { fmt.Fprintln(c, "SB2") }) })
	inNetns(t, upNS, func() { recvUDP(t, upNS, 9999, escaped) })
	nothingEscaped := func(t *testing.T, what string) {
		t.Helper()
		select {
		case got := <-escaped:
			t.Errorf("%s: %s reached", what, got)
		case <-time.After(500 * time.Millisecond):
		}
	}
	plant := func(rules string) {
		t.Helper()
		sh("nft delete table ip boxe_plant 2>/dev/null || true; nft -f - <<'EOF'\ntable ip boxe_plant {\n" + rules + "\n}\nEOF")
	}
	planted := func(comment string) int {
		t.Helper()
		out, _ := exec.Command("nft", "list", "table", "ip", "boxe_plant").CombinedOutput()
		m := regexp.MustCompile(`counter packets (\d+) bytes \d+ .*comment "` + comment + `"`).FindStringSubmatch(string(out))
		if m == nil {
			t.Fatalf("planted rule %q not found:\n%s", comment, out)
		}
		n, _ := strconv.Atoi(m[1])
		return n
	}

	t.Run("delivery-by-mark-reaches-the-sandbox", func(t *testing.T) {
		if got := markedDial("", "10.99.1.2:8080"); got != "SBX" {
			t.Fatalf("marked dial to the Sandbox: %q", got)
		}
		if got := dialTCP("", "10.99.1.2:8080"); !strings.HasPrefix(got, "ERR") {
			t.Fatalf("unmarked dial to the Sandbox: %q", got)
		}
	})

	t.Run("expectation-to-a-node-port", func(t *testing.T) {
		before := counters(t)
		// A node connection to the Sandbox (as ingress delivery opens)
		// gets an expectation for a connection from the Sandbox to the node
		// on 47995; a DNAT ahead of boxe's redirect keeps the expected
		// connection off the Tunnel.
		plant(`
	ct expectation back { protocol tcp; dport 47995; timeout 1m; size 4; l3proto ip; }
	chain out { type filter hook output priority 0; ip daddr 10.99.1.2 tcp dport 8080 counter ct expectation set "back" comment "expect"; }
	chain pre { type nat hook prerouting priority -120; iifname "vbxsbx" tcp dport 47995 counter dnat to 10.99.1.1:47995 comment "dnat"; }`)
		c, err := markedConn("", "10.99.1.2:8080")
		if err != nil {
			t.Fatalf("marked dial: %v", err)
		}
		defer c.Close()
		inNetns(t, sbxNS, func() {
			if got := dialTCP("", "10.99.1.1:47995"); !strings.HasPrefix(got, "ERR") {
				t.Errorf("the Sandbox reached the node's port through an expectation: %q", got)
			}
		})
		nothingEscaped(t, "expected connection")
		if planted("expect") == 0 || planted("dnat") == 0 {
			t.Errorf("the planted rules did not act: expect %d, dnat %d", planted("expect"), planted("dnat"))
		}
		if after := counters(t); after[CommentNotViaRedir] <= before[CommentNotViaRedir] {
			t.Errorf("counter %q did not increase", CommentNotViaRedir)
		}
	})

	t.Run("rewrite-after-the-redirect", func(t *testing.T) {
		// The second datagram of a redirected DNS flow is rewritten to
		// another port on the node, after boxe's redirect.
		plant(`
	chain pre { type filter hook prerouting priority -50; iifname "vbxsbx" ct state established udp dport 20001 counter udp dport set 31001 comment "rewrite"; }`)
		inNetns(t, sbxNS, func() {
			c, err := net.Dial("udp4", "8.8.8.8:53")
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(time.Second))
			buf := make([]byte, 64)
			if _, err := c.Write([]byte("one")); err != nil {
				t.Fatal(err)
			}
			if n, err := c.Read(buf); err != nil || string(buf[:n]) != "DNS" {
				t.Fatalf("first datagram: %q %v", buf[:n], err)
			}
			_, _ = c.Write([]byte("two"))
		})
		nothingEscaped(t, "rewritten datagram")
		if planted("rewrite") == 0 {
			t.Error("the planted rewrite did not act")
		}
	})

	t.Run("dup-copy-dropped", func(t *testing.T) {
		before := counters(t)
		plant(`
	chain pre { type filter hook prerouting priority -350; iifname "vbxsbx" udp dport 9999 counter dup to 10.99.2.2 comment "dup"; }`)
		inNetns(t, sbxNS, func() { _ = sendUDP("10.99.2.2:9999") })
		nothingEscaped(t, "dup copy")
		if planted("dup") == 0 {
			t.Error("the planted dup did not act")
		}
		if after := counters(t); after[CommentSandboxSource] <= before[CommentSandboxSource] {
			t.Errorf("counter %q did not increase", CommentSandboxSource)
		}
	})

	t.Run("fwmark-misroutes-delivery", func(t *testing.T) {
		defer sh(`ip rule del fwmark 0xb0e lookup 4242; ip route flush table 4242`)
		sh(`ip rule add fwmark 0xb0e lookup 4242; ip route add 10.99.4.2/32 dev vbxsbx table 4242`)
		// A marked socket routed by table 4242 out of sbx's veth to sb2's
		// address, which sbx claims: the output chain drops it.
		if got := markedDial("", "10.99.4.2:8080"); !strings.HasPrefix(got, "ERR") {
			t.Errorf("a delivery for sb2 misrouted to sbx's veth: %q", got)
		}
		// Bound to sb2's interface, as ingress delivery dials, it reaches sb2.
		if got := markedDial("vbxsb2", "10.99.4.2:8080"); got != "SB2" {
			t.Errorf("a delivery bound to sb2's interface: %q", got)
		}
		// Routed off the node, to a host that claims sbx's address: an
		// unbound socket reaches that host; bound, the delivery stays on
		// sbx's veth.
		sh(fmt.Sprintf(`ip route add 10.99.1.2/32 via 10.99.2.2 dev vbxup table 4242
ip -n %[1]s addr add 10.99.1.2/32 dev lo
echo 0 > /proc/sys/net/ipv4/conf/all/rp_filter; echo 0 > /proc/sys/net/ipv4/conf/vbxup/rp_filter`, upNS))
		inNetns(t, upNS, func() { listenTCP(t, 8080, func(c *net.TCPConn) { fmt.Fprintln(c, "UP") }) })
		if got := markedDial("", "10.99.1.2:8080"); got != "UP" {
			t.Errorf("the planted route does not take an unbound marked socket off the node: %q", got)
		}
		if got := markedDial("vbxsbx", "10.99.1.2:8080"); got != "SBX" {
			t.Errorf("a delivery bound to sbx's interface: %q", got)
		}
	})
}

// markedConn connects with the ingress-delivery mark, bound to iface if
// set, as ingress delivery does.
func markedConn(iface, addr string) (net.Conn, error) {
	d := net.Dialer{Timeout: time.Second, Control: func(_, _ string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, IngressDeliveryMark)
			if serr == nil && iface != "" {
				serr = unix.BindToDevice(int(fd), iface)
			}
		}); err != nil {
			return err
		}
		return serr
	}}
	return d.Dial("tcp4", addr)
}

func markedDial(iface, addr string) string {
	c, err := markedConn(iface, addr)
	if err != nil {
		return "ERR " + err.Error()
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	l, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		return "ERR read: " + err.Error()
	}
	return strings.TrimSpace(l)
}

// recvUDP reports each datagram that reaches port.
func recvUDP(t *testing.T, where string, port int, got chan<- string) {
	t.Helper()
	pc, err := net.ListenPacket("udp4", fmt.Sprintf("0.0.0.0:%d", port))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 512)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			got <- fmt.Sprintf("udp %s:%d %q from %s", where, port, buf[:n], from)
		}
	}()
}

// TestListenerAddress: on a pod veth whose host end has no address (as
// Cilium and the AWS VPC CNI leave it), a redirect drops the pod's
// connections, because it rewrites them to the receiving interface's
// address. With ListenerAddr the rule set sends them to that node address
// instead: the pod's TCP reaches its Tunnel port and its DNS its relay
// port, the table reads back as built, and the answers reach the pod.
func TestListenerAddress(t *testing.T) {
	requireScratchNetns(t)
	podNS := "bxla" + strconv.Itoa(os.Getpid())
	sh := func(script string) {
		t.Helper()
		if out, err := exec.Command("sh", "-ec", script).CombinedOutput(); err != nil {
			t.Fatalf("%v: %s\n%s", err, out, script)
		}
	}
	t.Cleanup(func() {
		_ = exec.Command("sh", "-c", fmt.Sprintf("ip netns del %s; ip link del vbxla; ip addr del 10.99.8.1/32 dev lo", podNS)).Run()
	})
	sh(fmt.Sprintf(`
ip link set lo up
ip addr add 10.99.8.1/32 dev lo
ip netns add %[1]s
ip -n %[1]s link set lo up
ip link add vbxla type veth peer name eth0 netns %[1]s
ip link set vbxla up
ip route add 10.99.7.2/32 dev vbxla
ip -n %[1]s addr add 10.99.7.2/32 dev eth0
ip -n %[1]s link set eth0 up
ip -n %[1]s route add 169.254.1.1 dev eth0
ip -n %[1]s route add default via 169.254.1.1 dev eth0
ip -n %[1]s neigh add 169.254.1.1 lladdr $(cat /sys/class/net/vbxla/address) dev eth0 nud permanent
`, podNS))
	listenTCP(t, 20000, func(c *net.TCPConn) { fmt.Fprintln(c, "TUNNEL") })
	echoUDP(t, 20001, "DNS")
	state := State{Sandboxes: []Sandbox{sb("vbxla", "uid-la", "10.99.7.2", 20000, 20001)}}
	try := func(addr netip.Addr) (tcp, udp string) {
		t.Helper()
		tbl := &Table{ListenerPorts: PortRange{Min: 20000, Max: 20009}, ListenerAddr: addr}
		_ = tbl.Delete()
		defer func() { _ = tbl.Delete(); _ = tbl.Close() }()
		cur, err := tbl.Read()
		if err != nil {
			t.Fatal(err)
		}
		if err := tbl.Apply(cur, ElementsOf(state)); err != nil {
			t.Fatalf("apply: %v", err)
		}
		if cur, err := tbl.Read(); err != nil || !cur.Current {
			t.Fatalf("table with listener address %v does not read back as built: %q %v", addr, cur.Mismatch, err)
		}
		inNetns(t, podNS, func() { tcp, udp = dialTCP("", "192.0.2.7:443"), sendUDP("192.0.2.53:53") })
		return tcp, udp
	}
	if tcp, udp := try(netip.Addr{}); tcp == "TUNNEL" || udp == "DNS" {
		t.Fatalf("control: a redirect on an interface without an address delivered (tcp %q, udp %q)", tcp, udp)
	}
	if tcp, udp := try(netip.MustParseAddr("10.99.8.1")); tcp != "TUNNEL" || udp != "DNS" {
		t.Fatalf("with a listener address: tcp %q, udp %q, want the Tunnel's and the relay's answers", tcp, udp)
	}
	// A table built for another address is not current.
	a := &Table{ListenerPorts: PortRange{Min: 20000, Max: 20009}, ListenerAddr: netip.MustParseAddr("10.99.8.1")}
	defer func() { _ = a.Delete(); _ = a.Close() }()
	cur, _ := a.Read()
	if err := a.Apply(cur, ElementsOf(state)); err != nil {
		t.Fatal(err)
	}
	b := &Table{ListenerPorts: PortRange{Min: 20000, Max: 20009}, ListenerAddr: netip.MustParseAddr("10.99.8.9")}
	if cur, err := b.Read(); err != nil || cur.Current {
		t.Fatalf("a table for another listener address reads as current: %v", err)
	}
}
