//go:build linux

package enforce

import (
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/boxeai/boxe/internal/tcx"
)

// TestToGuestCheck: with table inet boxe and the to-Guest check on a
// Sandbox's veth, the pod gets the node's answers to its redirected
// connections and ingress delivery, and nothing that reaches the veth some
// other way than through the output chain:
//
//   - a frame sent out of another device whose tc filter redirects it into
//     the veth (mirred);
//   - a frame that arrives on another device whose TCX program redirects
//     it into the veth (bpf_redirect), as a CNI's datapath delivers;
//   - once the veth is no longer registered, what the node itself routes
//     to it.
//
// Each is dropped at the veth's egress hook. The controls: the same frame carrying the stamp gets through, and so does
// the unstamped one with the pass-only program in the check's place. The
// stated limit is shown too: bpf_redirect_peer delivers past the hook.
func TestToGuestCheck(t *testing.T) {
	requireScratchNetns(t)
	tag := strconv.Itoa(os.Getpid())
	podNS, srcNS := "bxtg"+tag, "bxts"+tag
	sh := func(script string) string {
		t.Helper()
		out, err := exec.Command("sh", "-ec", script).CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %s\n%s", err, out, script)
		}
		return strings.TrimSpace(string(out))
	}
	t.Cleanup(func() {
		_ = exec.Command("sh", "-c", fmt.Sprintf("ip netns del %s; ip netns del %s; ip link del vbxtg; ip link del vbxsrc; ip link del bxinj", podNS, srcNS)).Run()
	})
	sh(fmt.Sprintf(`
ip link set lo up
for ns in %[1]s %[2]s; do ip netns add $ns; ip -n $ns link set lo up; done
ip link add vbxtg type veth peer name eth0 netns %[1]s
ip addr add 10.98.3.1/32 dev vbxtg
ip link set vbxtg up
ip route add 10.98.3.2/32 dev vbxtg
ip -n %[1]s addr add 10.98.3.2/32 dev eth0
ip -n %[1]s link set eth0 up
ip -n %[1]s route add 169.254.1.1 dev eth0
ip -n %[1]s route add default via 169.254.1.1 dev eth0
ip -n %[1]s neigh add 169.254.1.1 lladdr $(cat /sys/class/net/vbxtg/address) dev eth0 nud permanent
ip netns exec %[1]s sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.eth0.rp_filter=0
# Another device with a peer: an uplink, as far as the rule set goes.
ip link add vbxsrc type veth peer name eth0 netns %[2]s
ip addr add 10.98.4.1/24 dev vbxsrc
ip link set vbxsrc up
ip -n %[2]s addr add 10.98.4.2/24 dev eth0
ip -n %[2]s link set eth0 up
# A device with none, to send frames out of.
ip link add bxinj type dummy
ip link set bxinj up
tc qdisc add dev bxinj clsact
`, podNS, srcNS))
	veth, err := net.InterfaceByName("vbxtg")
	if err != nil {
		t.Fatal(err)
	}
	idx := veth.Index
	if _, err := tcx.Programs(idx, tcx.Egress); err == tcx.ErrUnsupported {
		t.Skip("kernel without TCX")
	}
	podMAC, err := net.ParseMAC(sh(fmt.Sprintf("ip netns exec %s cat /sys/class/net/eth0/address", podNS)))
	if err != nil {
		t.Fatal(err)
	}

	tbl := &Table{ListenerPorts: PortRange{Min: 20000, Max: 20009}}
	_ = tbl.Delete()
	t.Cleanup(func() { _ = tbl.Delete(); _ = tbl.Close() })
	apply := func(s State) {
		t.Helper()
		cur, err := tbl.Read()
		if err != nil {
			t.Fatal(err)
		}
		if err := tbl.Apply(cur, ElementsOf(s)); err != nil {
			t.Fatalf("apply: %v", err)
		}
	}
	registered := State{NodeInterfaces: []string{"vbxsrc"}, Sandboxes: []Sandbox{sb("vbxtg", "uid-tg", "10.98.3.2", 20000, 20001)}}
	apply(registered)
	skip := func(n string) bool { return n == "vbxsrc" }
	scan := func() {
		t.Helper()
		if bs, errs, err := AttachAndScan(skip); err != nil || len(errs) > 0 || len(bs) != 0 {
			t.Fatalf("scan: %v %v %v", bs, errs, err)
		}
	}
	scan()

	listenTCP(t, 20000, func(c *net.TCPConn) { fmt.Fprintln(c, "TUNNEL") })
	got := make(chan string, 64)
	inNetns(t, podNS, func() {
		listenTCP(t, 8080, func(c *net.TCPConn) { fmt.Fprintln(c, "POD") })
		recvUDP(t, "pod", 4799, got)
	})
	// arrives reports whether a datagram with this payload reaches the pod.
	arrives := func(payload string) bool {
		t.Helper()
		deadline := time.After(700 * time.Millisecond)
		for {
			select {
			case g := <-got:
				if strings.Contains(g, payload) {
					return true
				}
			case <-deadline:
				return false
			}
		}
	}
	// frame is a UDP datagram to the pod's port 4799 from an address in
	// the other namespace, in an Ethernet frame to the pod's MAC.
	frame := func(payload string) []byte {
		udp := make([]byte, 8, 8+len(payload))
		binary.BigEndian.PutUint16(udp[0:], 40000)
		binary.BigEndian.PutUint16(udp[2:], 4799)
		binary.BigEndian.PutUint16(udp[4:], uint16(8+len(payload)))
		udp = append(udp, payload...)
		ip := []byte{0x45, 0, 0, 0, 0, 1, 0, 0, 64, unix.IPPROTO_UDP, 0, 0, 10, 98, 4, 2, 10, 98, 3, 2}
		binary.BigEndian.PutUint16(ip[2:], uint16(len(ip)+len(udp)))
		var sum uint32
		for i := 0; i < len(ip); i += 2 {
			sum += uint32(binary.BigEndian.Uint16(ip[i:]))
		}
		for sum>>16 != 0 {
			sum = sum&0xffff + sum>>16
		}
		binary.BigEndian.PutUint16(ip[10:], ^uint16(sum))
		eth := append(append([]byte{}, podMAC...), 0x02, 0, 0, 0, 0, 0x42, 0x08, 0x00)
		return append(append(eth, ip...), udp...)
	}
	// send puts a frame on dev, in namespace ns ("" for the node's).
	send := func(ns, dev string, f []byte) {
		t.Helper()
		do := func() {
			l, err := net.InterfaceByName(dev)
			if err != nil {
				t.Error(err)
				return
			}
			proto := binary.BigEndian.Uint16(binary.NativeEndian.AppendUint16(nil, unix.ETH_P_ALL))
			fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, int(proto))
			if err != nil {
				t.Error(err)
				return
			}
			defer unix.Close(fd)
			if err := unix.Sendto(fd, f, 0, &unix.SockaddrLinklayer{Ifindex: l.Index, Protocol: proto}); err != nil {
				t.Errorf("sending on %s: %v", dev, err)
			}
		}
		if ns == "" {
			do()
		} else {
			inNetns(t, ns, do)
		}
	}

	// What the output chain accepts reaches the pod.
	var tunnel string
	inNetns(t, podNS, func() { tunnel = dialTCP("", "192.0.2.7:443") })
	if tunnel != "TUNNEL" {
		t.Fatalf("the pod's redirected connection got %q, want its Tunnel's answer", tunnel)
	}
	if d := markedDial("vbxtg", "10.98.3.2:8080"); d != "POD" {
		t.Fatalf("a delivery-marked connection to the pod got %q", d)
	}

	t.Run("tc mirred from another device", func(t *testing.T) {
		sh("tc filter add dev bxinj egress matchall action mirred egress redirect dev vbxtg")
		send("", "bxinj", frame("MIRRED"))
		if arrives("MIRRED") {
			t.Error("a frame redirected into the veth reached the pod")
		}
		// Control: the same frame, stamped as the output chain stamps.
		sh(fmt.Sprintf(`tc filter del dev bxinj egress
tc filter add dev bxinj egress matchall action skbedit priority %s pipe action mirred egress redirect dev vbxtg`, stampClass))
		send("", "bxinj", frame("STAMPED"))
		if !arrives("STAMPED") {
			t.Error("control: a stamped frame redirected into the veth did not reach the pod")
		}
		// Control: the unstamped frame with the pass-only program in the
		// check's place, as before the check.
		sh(`tc filter del dev bxinj egress
tc filter add dev bxinj egress matchall action mirred egress redirect dev vbxtg`)
		checkFd, _, _ := toGuestProgram.load()
		passFd, _, err := passProgram.load()
		if err != nil {
			t.Fatal(err)
		}
		if err := tcx.Replace(idx, tcx.Egress, passFd, checkFd); err != nil {
			t.Fatal(err)
		}
		send("", "bxinj", frame("NOCHECK"))
		if !arrives("NOCHECK") {
			t.Error("control: without the check the redirected frame did not reach the pod")
		}
		scan() // puts the check back in the pass-only program's place
		send("", "bxinj", frame("AGAIN"))
		if arrives("AGAIN") {
			t.Error("with the check back, a redirected frame reached the pod")
		}
		sh("tc filter del dev bxinj egress")
	})

	// redirect loads `[skb->priority = stamp;] return helper(veth, 0)`.
	const funcRedirect, funcRedirectPeer = 23, 155
	redirect := func(helper int32, stamp bool) (int, error) {
		var insns []tcx.Insn
		if stamp {
			insns = append(insns, tcx.Insn{Code: unix.BPF_ST | unix.BPF_MEM | unix.BPF_W, Regs: 1, Off: 32, Imm: ToGuestPriority})
		}
		insns = append(insns,
			tcx.Insn{Code: unix.BPF_ALU64 | unix.BPF_MOV | unix.BPF_K, Regs: 1, Imm: int32(idx)},
			tcx.Insn{Code: unix.BPF_ALU64 | unix.BPF_MOV | unix.BPF_K, Regs: 2},
			tcx.Insn{Code: unix.BPF_JMP | unix.BPF_CALL, Imm: helper},
			tcx.Insn{Code: unix.BPF_JMP | unix.BPF_EXIT})
		return tcx.Load(insns, "bx_redirect")
	}
	src, err := net.InterfaceByName("vbxsrc")
	if err != nil {
		t.Fatal(err)
	}
	// from attaches the program to the other device's ingress hook, sends a
	// frame in from its peer and reports whether it reached the pod.
	from := func(t *testing.T, fd int, payload string) bool {
		t.Helper()
		if err := tcx.Attach(src.Index, tcx.Ingress, fd, true); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tcx.Detach(src.Index, tcx.Ingress, fd); unix.Close(fd) }()
		send(srcNS, "eth0", frame(payload))
		return arrives(payload)
	}

	t.Run("bpf_redirect from another device", func(t *testing.T) {
		fd, err := redirect(funcRedirect, false)
		if err != nil {
			t.Fatal(err)
		}
		if from(t, fd, "BPF") {
			t.Error("a frame a BPF program redirected into the veth reached the pod")
		}
		// Control: the same program, stamping first.
		if fd, err = redirect(funcRedirect, true); err != nil {
			t.Fatal(err)
		}
		if !from(t, fd, "BPF-STAMPED") {
			t.Error("control: a stamped frame a BPF program redirected into the veth did not reach the pod")
		}
	})

	t.Run("bpf_redirect_peer is not covered", func(t *testing.T) {
		fd, err := redirect(funcRedirectPeer, false)
		if err != nil {
			t.Skipf("kernel without bpf_redirect_peer: %v", err)
		}
		if !from(t, fd, "PEER") {
			t.Fatal("bpf_redirect_peer no longer delivers past the veth's egress hook: the documented limit is gone")
		}
	})

	t.Run("an unregistered veth receives nothing", func(t *testing.T) {
		apply(State{NodeInterfaces: []string{"vbxsrc"}})
		t.Cleanup(func() { apply(registered) })
		scan()
		c, err := net.Dial("udp4", "10.98.3.2:4799")
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if _, err := c.Write([]byte("ROUTED")); err != nil {
			t.Fatal(err)
		}
		if arrives("ROUTED") {
			t.Error("the node's datagram reached a pod that is not registered")
		}
	})
}
