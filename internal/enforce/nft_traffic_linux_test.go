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
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/samueltorres/boxe/internal/origdst"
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
