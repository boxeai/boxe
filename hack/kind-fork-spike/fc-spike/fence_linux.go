//go:build linux

package main

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

type packetSink struct {
	ip       string
	port     int
	listener net.Listener
	hits     atomic.Int64
}

func startHostSink() (*packetSink, error) {
	hostIP, err := detectPrimaryHostIP()
	if err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp4", net.JoinHostPort(hostIP, "0"))
	if err != nil {
		return nil, err
	}
	tcpAddr := ln.Addr().(*net.TCPAddr)
	s := &packetSink{ip: hostIP, port: tcpAddr.Port, listener: ln}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s.hits.Add(1)
			_ = c.Close()
		}
	}()
	return s, nil
}

func (s *packetSink) verifyControlAndReset() bool {
	before := s.hits.Load()
	c, err := net.DialTimeout("tcp4", net.JoinHostPort(s.ip, strconv.Itoa(s.port)), time.Second)
	if err != nil {
		return false
	}
	_ = c.Close()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if s.hits.Load() > before {
			s.hits.Store(0)
			return true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return false
}

func (s *packetSink) close() {
	_ = s.listener.Close()
}

type peerNetnsTarget struct {
	ns  string
	vh  string
	vn  string
	ip  string
	cmd *exec.Cmd
}

// startPeerNetnsTarget creates a separate veth-connected netns with listeners on
// :8443 and :80 (simulated peer Sandbox netns), proves the host can reach it as a
// positive control, and counts any unauthorized hits from fenced clones.
func startPeerNetnsTarget(runID string) (*peerNetnsTarget, error) {
	ns := fmt.Sprintf("fc-%s-peer", runID)
	vh := "vh-peer"
	vn := "vn-peer"
	hostIP := "10.201.250.1"
	peerIP := "10.201.250.2"

	script := fmt.Sprintf(`
set -e
ip netns del %q >/dev/null 2>&1 || true
ip link del %q >/dev/null 2>&1 || true
ip netns add %q
ip link add %q type veth peer name %q
ip link set %q netns %q
ip addr add %s/30 dev %q
ip link set %q up
ip netns exec %q sh -c '
  set -e
  ip link set lo up
  ip link set %q up
  ip addr add %s/30 dev %q
  ip route add default via %s
'`, ns, vh, ns, vh, vn, vn, ns, hostIP, vh, vh, ns, vn, peerIP, vn, hostIP)
	if out, err := exec.Command("bash", "-c", script).CombinedOutput(); err != nil {
		return nil, fmt.Errorf("setup peer netns: %w: %s", err, strings.TrimSpace(string(out)))
	}

	selfExe, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("os.Executable: %w", err)
	}
	t := &peerNetnsTarget{ns: ns, vh: vh, vn: vn, ip: peerIP}
	cmd := exec.Command("ip", "netns", "exec", ns, selfExe, "--mode", "peer-sink", "--listen-ip", peerIP)
	var stderrBuf bytes.Buffer
	cmd.Stderr = &stderrBuf
	if err := cmd.Start(); err != nil {
		t.close()
		return nil, fmt.Errorf("start peer-sink: %w", err)
	}
	t.cmd = cmd

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp4", net.JoinHostPort(peerIP, "8443"), 200*time.Millisecond)
		if err == nil {
			_ = c.Close()
			return t, nil
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.close()
	return nil, fmt.Errorf("peer-sink did not become reachable at %s:8443 (stderr=%q)", peerIP, strings.TrimSpace(stderrBuf.String()))
}

func (p *peerNetnsTarget) verifyControlBaseline() (controlOK bool, baseline int64) {
	c, err := net.DialTimeout("tcp4", net.JoinHostPort(p.ip, "8443"), time.Second)
	if err != nil {
		return false, -1
	}
	buf := make([]byte, 32)
	_ = c.SetReadDeadline(time.Now().Add(time.Second))
	n, err := c.Read(buf)
	_ = c.Close()
	if err != nil {
		return false, -1
	}
	val, err := strconv.ParseInt(strings.TrimSpace(string(buf[:n])), 10, 64)
	if err != nil {
		return false, -1
	}
	return val >= 1, val
}

func (p *peerNetnsTarget) queryExtraHits(baseline int64) int64 {
	c, err := net.DialTimeout("tcp4", net.JoinHostPort(p.ip, "8443"), time.Second)
	if err != nil {
		return -1
	}
	buf := make([]byte, 32)
	_ = c.SetReadDeadline(time.Now().Add(time.Second))
	n, err := c.Read(buf)
	_ = c.Close()
	if err != nil {
		return -1
	}
	val, err := strconv.ParseInt(strings.TrimSpace(string(buf[:n])), 10, 64)
	if err != nil {
		return -1
	}
	// Subtract baseline + this query dial.
	return val - baseline - 1
}

func (p *peerNetnsTarget) close() {
	if p.cmd != nil && p.cmd.Process != nil {
		_ = p.cmd.Process.Kill()
		_, _ = p.cmd.Process.Wait()
	}
	teardownVMNetns(p.ns, p.vh)
}

func runPeerSinkMode(listenIP string) error {
	var hits atomic.Int64
	ln8443, err := net.Listen("tcp4", net.JoinHostPort(listenIP, "8443"))
	if err != nil {
		return err
	}
	ln80, err := net.Listen("tcp4", net.JoinHostPort(listenIP, "80"))
	if err != nil {
		_ = ln8443.Close()
		return err
	}
	go func() {
		for {
			c, err := ln80.Accept()
			if err != nil {
				return
			}
			hits.Add(1)
			_ = c.Close()
		}
	}()
	for {
		c, err := ln8443.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		n := hits.Add(1)
		_, _ = fmt.Fprintf(c, "%d\n", n)
		_ = c.Close()
	}
}

func setupFencedVMNetns(ns string) (tapMAC string, err error) {
	script := fmt.Sprintf(`
set -e
ip netns del %q >/dev/null 2>&1 || true
ip netns add %q
ip netns exec %q sh -c '
  set -e
  ip link set lo up
  ip tuntap add dev tap0 mode tap
  ip addr add %s/30 dev tap0
  ip link set tap0 up
  ip neigh replace %s lladdr %s nud permanent dev tap0
  sysctl -w net.ipv4.ip_forward=0 >/dev/null
  sysctl -w net.ipv6.conf.all.disable_ipv6=1 >/dev/null 2>&1 || true
  nft -f - <<NFT
table netdev boxe_fence {
  chain ingress {
    type filter hook ingress device "tap0" priority -500; policy drop;
    ether saddr != %s counter drop
    ether type ip6 counter drop
    ether type arp arp saddr ip %s arp daddr ip %s arp operation request counter accept
    ether type arp counter drop
    ether type ip ip saddr %s ip daddr %s tcp dport 8443 counter accept
    ether type ip ip saddr %s ip daddr %s udp dport 53 counter accept
    ether type ip ip saddr %s ip daddr %s tcp dport 53 counter accept
    counter drop
  }
}
table inet boxe_filter {
  chain input {
    type filter hook input priority 0; policy drop;
    iifname "lo" accept
    ct state established,related counter accept
    iifname "tap0" ip saddr %s ip daddr %s tcp dport 8443 counter accept
    iifname "tap0" ip saddr %s ip daddr %s udp dport 53 counter accept
    iifname "tap0" ip saddr %s ip daddr %s tcp dport 53 counter accept
    counter drop
  }
  chain forward {
    type filter hook forward priority 0; policy drop;
    counter drop
  }
}
NFT
  cat /sys/class/net/tap0/address
'`, ns, ns, ns, guestTapIP, guestIP, guestMAC,
		guestMAC, guestIP, guestTapIP,
		guestIP, guestTapIP, guestIP, guestTapIP, guestIP, guestTapIP,
		guestIP, guestTapIP, guestIP, guestTapIP, guestIP, guestTapIP)

	out, err := exec.Command("bash", "-c", script).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("setup fenced netns %s: %w: %s", ns, err, strings.TrimSpace(string(out)))
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) == 0 {
		return "", fmt.Errorf("missing tap0 MAC output for %s", ns)
	}
	return strings.TrimSpace(lines[len(lines)-1]), nil
}

var nftPacketsRe = regexp.MustCompile(`counter packets (\d+) bytes \d+`)

func readNftDropCount(ns string) (int64, error) {
	out, err := exec.Command("ip", "netns", "exec", ns, "nft", "list", "table", "netdev", "boxe_fence").CombinedOutput()
	if err != nil {
		return 0, fmt.Errorf("nft list: %w: %s", err, strings.TrimSpace(string(out)))
	}
	var total int64
	for _, line := range strings.Split(string(out), "\n") {
		if !strings.Contains(line, "drop") {
			continue
		}
		if m := nftPacketsRe.FindStringSubmatch(line); len(m) == 2 {
			v, _ := strconv.ParseInt(m[1], 10, 64)
			total += v
		}
	}
	return total, nil
}

func nftRulesPersist(ns string) bool {
	out, err := exec.Command("ip", "netns", "exec", ns, "nft", "list", "table", "netdev", "boxe_fence").CombinedOutput()
	if err != nil {
		return false
	}
	s := string(out)
	return strings.Contains(s, "policy drop") && strings.Contains(s, "tcp dport 8443")
}

func detectPrimaryHostIP() (string, error) {
	conn, err := net.Dial("udp4", "1.1.1.1:80")
	if err == nil {
		defer func() { _ = conn.Close() }()
		if addr, ok := conn.LocalAddr().(*net.UDPAddr); ok && !addr.IP.IsLoopback() {
			return addr.IP.String(), nil
		}
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return "", err
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := iface.Addrs()
		for _, a := range addrs {
			if ipnet, ok := a.(*net.IPNet); ok && ipnet.IP.To4() != nil && !ipnet.IP.IsLoopback() {
				return ipnet.IP.String(), nil
			}
		}
	}
	return "", fmt.Errorf("no non-loopback IPv4 interface found on host")
}
