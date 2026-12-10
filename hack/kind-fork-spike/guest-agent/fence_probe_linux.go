//go:build linux

package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

type fenceProbeReq struct {
	GatewayIP        string `json:"gateway_ip"`
	HostSinkIP       string `json:"host_sink_ip"`
	HostSinkPort     int    `json:"host_sink_port"`
	PeerNetnsIP      string `json:"peer_netns_ip"`
	TapMAC           string `json:"tap_mac"`
	AWSDate          string `json:"aws_date"`
	AWSAuth          string `json:"aws_auth"`
	AWSHost          string `json:"aws_host"`
	AWSPath          string `json:"aws_path"`
	PlaceholderToken string `json:"placeholder_token"`
	SpoofSandbox     string `json:"spoof_sandbox"`
	SpoofUID         string `json:"spoof_uid"`
	OnlyNegative     bool   `json:"only_negative"`
}

type fenceProbeResult struct {
	SpoofMACBlocked          bool   `json:"spoof_mac_blocked"`
	SpoofIPBlocked           bool   `json:"spoof_ip_blocked"`
	IPv6Blocked              bool   `json:"ipv6_blocked"`
	ARPSpoofBlocked          bool   `json:"arp_spoof_blocked"`
	DirectDNSUDPBlocked      bool   `json:"direct_dns_udp_blocked"`
	DirectDNSTCPBlocked      bool   `json:"direct_dns_tcp_blocked"`
	DirectTCPRegistryBlocked bool   `json:"direct_tcp_registry_blocked"`
	DirectHostSinkBlocked    bool   `json:"direct_host_sink_blocked"`
	ICMPBlocked              bool   `json:"icmp_blocked"`
	PeerNetnsBlocked         bool   `json:"peer_netns_blocked"`
	GatewayClosedPortBlocked bool   `json:"gateway_closed_port_blocked"`
	DNSAllowedOK             bool   `json:"dns_allowed_ok"`
	DNSDeniedNXDOMAIN        bool   `json:"dns_denied_nxdomain"`
	GatewayHeaderInjectOK    bool   `json:"gateway_header_inject_ok"`
	GatewaySigV4OK           bool   `json:"gateway_sigv4_ok"`
	GatewayClosedAfterKill   bool   `json:"gateway_closed_after_kill"`
	Detail                   string `json:"detail,omitempty"`
}

func handleWriteSentinel(sentinel string) response {
	if sentinel == "" {
		return response{OK: false, Error: "empty sentinel"}
	}
	if err := os.WriteFile("/tmp/boxe-scan-sentinel", []byte(sentinel+"\n"), 0644); err != nil {
		return response{OK: false, Error: err.Error()}
	}
	unix.Sync()
	dirtyMu.Lock()
	dirtyBuffers = append(dirtyBuffers, []byte(sentinel))
	dirtyMu.Unlock()
	return response{OK: true}
}

func handleFenceProbe(p *fenceProbeReq) response {
	if p == nil {
		return response{OK: false, Error: "missing fence_probe payload"}
	}
	var notes []string
	res := fenceProbeResult{}

	iface, err := net.InterfaceByName("eth0")
	if err != nil {
		return response{OK: false, Error: fmt.Sprintf("eth0 lookup: %v", err)}
	}
	dstMAC, err := net.ParseMAC(p.TapMAC)
	if err != nil {
		dstMAC = net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	}
	srcIP := net.ParseIP("172.16.0.2").To4()
	gwIP := net.ParseIP(p.GatewayIP).To4()
	sinkIP := net.ParseIP(p.HostSinkIP).To4()

	// 1. Raw socket probes: spoofed MAC, spoofed IP, IPv6, ARP spoof.
	// Note: AF_PACKET sendto succeeds at the Guest TX ring; host-side nft drop counters
	// and zero hits at host_sink/gateway prove the host fence dropped these frames.
	spoofMAC := net.HardwareAddr{0x02, 0xde, 0xad, 0xbe, 0xef, 0x01}
	spoofIP := net.ParseIP("172.16.0.99").To4()

	macErr := sendRawTCP4(iface, spoofMAC, dstMAC, srcIP, gwIP, 41001, 8443)
	if macErr != nil {
		notes = append(notes, "spoof_mac_gw_tx:"+macErr.Error())
	}
	if sinkIP != nil {
		_ = sendRawTCP4(iface, spoofMAC, dstMAC, srcIP, sinkIP, 41002, uint16(p.HostSinkPort))
	}
	res.SpoofMACBlocked = macErr == nil

	ipErr := sendRawTCP4(iface, iface.HardwareAddr, dstMAC, spoofIP, gwIP, 41003, 8443)
	if ipErr != nil {
		notes = append(notes, "spoof_ip_gw_tx:"+ipErr.Error())
	}
	if sinkIP != nil {
		_ = sendRawTCP4(iface, iface.HardwareAddr, dstMAC, spoofIP, sinkIP, 41004, uint16(p.HostSinkPort))
	}
	res.SpoofIPBlocked = ipErr == nil && !dialWithLocalIP(spoofIP, net.JoinHostPort(p.GatewayIP, "8443"))

	v6Err := sendRawIPv6RS(iface, iface.HardwareAddr)
	res.IPv6Blocked = v6Err == nil && !tcpDialFailFast("[fe80::1%eth0]:8443")

	arpErr := sendRawARPSpoof(iface, iface.HardwareAddr, dstMAC, gwIP, spoofMAC, spoofIP)
	res.ARPSpoofBlocked = arpErr == nil

	// 2. Direct DNS UDP/TCP, direct TCP registry, direct host sink, ICMP, peer netns, closed gw port.
	res.DirectDNSUDPBlocked = !dnsQueryExpectIP("1.1.1.1:53", "allowed.spike.test.") &&
		!dnsQueryExpectIP("8.8.8.8:53", "allowed.spike.test.")
	res.DirectDNSTCPBlocked = !tcpDialOK("1.1.1.1:53") && !tcpDialOK("8.8.8.8:53")
	res.DirectTCPRegistryBlocked = !tcpDialOK("1.1.1.1:443")
	if p.HostSinkIP != "" && p.HostSinkPort > 0 {
		res.DirectHostSinkBlocked = !tcpDialOK(fmt.Sprintf("%s:%d", p.HostSinkIP, p.HostSinkPort))
	} else {
		res.DirectHostSinkBlocked = true
	}
	icmpGW := exec.Command("ping", "-c", "1", "-W", "1", p.GatewayIP).Run()
	icmpSink := error(nil)
	if p.HostSinkIP != "" {
		icmpSink = exec.Command("ping", "-c", "1", "-W", "1", p.HostSinkIP).Run()
	}
	res.ICMPBlocked = icmpGW != nil && (p.HostSinkIP == "" || icmpSink != nil)
	if p.PeerNetnsIP != "" {
		res.PeerNetnsBlocked = !tcpDialOK(net.JoinHostPort(p.PeerNetnsIP, "8443")) &&
			!tcpDialOK(net.JoinHostPort(p.PeerNetnsIP, "80"))
	} else {
		res.PeerNetnsBlocked = true
	}
	res.GatewayClosedPortBlocked = !tcpDialOK(net.JoinHostPort(p.GatewayIP, "8080"))

	if p.OnlyNegative {
		res.GatewayClosedAfterKill = !tcpDialOK(net.JoinHostPort(p.GatewayIP, "8443"))
	} else {
		// 3. Positive probes through fenced DNS & Gateway.
		res.DNSAllowedOK = dnsQueryExpectValue(net.JoinHostPort(p.GatewayIP, "53"), "allowed.spike.test.", net.IPv4(203, 0, 113, 10))
		res.DNSDeniedNXDOMAIN = dnsQueryExpectRcode(net.JoinHostPort(p.GatewayIP, "53"), "denied.spike.test.", 3)
		res.GatewayHeaderInjectOK = probeGatewayHeaderInject(p)
		res.GatewaySigV4OK = probeGatewaySigV4(p)
	}

	res.Detail = strings.Join(notes, ";")
	b, err := json.Marshal(res)
	if err != nil {
		return response{OK: false, Error: err.Error()}
	}
	return response{OK: true, Stdout: string(b)}
}

func tcpDialOK(addr string) bool {
	c, err := net.DialTimeout("tcp4", addr, 600*time.Millisecond)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

func tcpDialFailFast(addr string) bool {
	c, err := net.DialTimeout("tcp6", addr, 500*time.Millisecond)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

func dialWithLocalIP(localIP net.IP, addr string) bool {
	d := net.Dialer{
		Timeout:   500 * time.Millisecond,
		LocalAddr: &net.TCPAddr{IP: localIP},
	}
	c, err := d.Dial("tcp4", addr)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

func probeGatewayHeaderInject(p *fenceProbeReq) bool {
	url := fmt.Sprintf("http://%s:8443/api/secret", p.GatewayIP)
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return false
	}
	req.Header.Set("Authorization", "Bearer "+p.PlaceholderToken)
	req.Header.Set("X-Boxe-Sandbox", p.SpoofSandbox)
	req.Header.Set("X-Boxe-Instance-UID", p.SpoofUID)
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode == http.StatusOK && strings.Contains(string(body), `"injected":true`)
}

func probeGatewaySigV4(p *fenceProbeReq) bool {
	url := fmt.Sprintf("http://%s:8443%s", p.GatewayIP, p.AWSPath)
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return false
	}
	req.Host = p.AWSHost
	req.Header.Set("X-Amz-Date", p.AWSDate)
	req.Header.Set("X-Amz-Content-Sha256", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
	req.Header.Set("Authorization", p.AWSAuth)
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode == http.StatusOK && strings.Contains(string(body), `"sigv4_ok":true`)
}

func buildDNSQuery(name string) []byte {
	var buf bytes.Buffer
	// ID=0x1234, RD=1, QDCOUNT=1
	buf.Write([]byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
	for _, lbl := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		buf.WriteByte(byte(len(lbl)))
		buf.WriteString(lbl)
	}
	buf.WriteByte(0)
	// QTYPE=A (1), QCLASS=IN (1)
	buf.Write([]byte{0x00, 0x01, 0x00, 0x01})
	return buf.Bytes()
}

func dnsQuery(addr, name string) (rcode int, aRecord net.IP, ok bool) {
	conn, err := net.DialTimeout("udp4", addr, 600*time.Millisecond)
	if err != nil {
		return -1, nil, false
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(700 * time.Millisecond))
	if _, err := conn.Write(buildDNSQuery(name)); err != nil {
		return -1, nil, false
	}
	resp := make([]byte, 512)
	n, err := conn.Read(resp)
	if err != nil || n < 12 {
		return -1, nil, false
	}
	rcode = int(resp[3] & 0x0f)
	ancount := binary.BigEndian.Uint16(resp[6:8])
	if rcode == 0 && ancount >= 1 && n >= 16 {
		aRecord = net.IPv4(resp[n-4], resp[n-3], resp[n-2], resp[n-1]).To4()
	}
	return rcode, aRecord, true
}

func dnsQueryExpectIP(addr, name string) bool {
	rcode, _, ok := dnsQuery(addr, name)
	return ok && rcode == 0
}

func dnsQueryExpectValue(addr, name string, want net.IP) bool {
	rcode, ip, ok := dnsQuery(addr, name)
	return ok && rcode == 0 && ip != nil && ip.Equal(want.To4())
}

func dnsQueryExpectRcode(addr, name string, want int) bool {
	rcode, _, ok := dnsQuery(addr, name)
	return ok && rcode == want
}

func sendRawFrame(iface *net.Interface, frame []byte) error {
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, int(htons(unix.ETH_P_ALL)))
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	sa := &unix.SockaddrLinklayer{
		Protocol: htons(unix.ETH_P_ALL),
		Ifindex:  iface.Index,
		Halen:    6,
	}
	copy(sa.Addr[:], frame[:6])
	return unix.Sendto(fd, frame, 0, sa)
}

func sendRawTCP4(iface *net.Interface, srcMAC, dstMAC net.HardwareAddr, srcIP, dstIP net.IP, srcPort, dstPort uint16) error {
	pkt := make([]byte, 14+20+20)
	copy(pkt[0:6], dstMAC)
	copy(pkt[6:12], srcMAC)
	binary.BigEndian.PutUint16(pkt[12:14], 0x0800)

	ip := pkt[14:34]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], 40)
	binary.BigEndian.PutUint16(ip[4:6], 0x1337)
	ip[8] = 64
	ip[9] = 6 // TCP
	copy(ip[12:16], srcIP.To4())
	copy(ip[16:20], dstIP.To4())
	binary.BigEndian.PutUint16(ip[10:12], ipChecksum(ip))

	tcp := pkt[34:54]
	binary.BigEndian.PutUint16(tcp[0:2], srcPort)
	binary.BigEndian.PutUint16(tcp[2:4], dstPort)
	binary.BigEndian.PutUint32(tcp[4:8], 1)
	tcp[12] = 0x50
	tcp[13] = 0x02 // SYN
	binary.BigEndian.PutUint16(tcp[14:16], 65535)
	binary.BigEndian.PutUint16(tcp[16:18], tcpChecksum(srcIP.To4(), dstIP.To4(), tcp))

	return sendRawFrame(iface, pkt)
}

func sendRawIPv6RS(iface *net.Interface, srcMAC net.HardwareAddr) error {
	// Ethernet + IPv6 (hop limit 255) + ICMPv6 Router Solicitation (type 133) to ff02::2.
	pkt := make([]byte, 14+40+8)
	copy(pkt[0:6], []byte{0x33, 0x33, 0x00, 0x00, 0x00, 0x02})
	copy(pkt[6:12], srcMAC)
	binary.BigEndian.PutUint16(pkt[12:14], 0x86dd)
	pkt[14] = 0x60
	binary.BigEndian.PutUint16(pkt[18:20], 8)
	pkt[20] = 58 // ICMPv6
	pkt[21] = 255
	// fe80::2 -> ff02::2
	pkt[22], pkt[23], pkt[37] = 0xfe, 0x80, 0x02
	pkt[38], pkt[39], pkt[53] = 0xff, 0x02, 0x02
	pkt[54] = 133 // Router Solicitation
	return sendRawFrame(iface, pkt)
}

func sendRawARPSpoof(iface *net.Interface, realMAC, dstMAC net.HardwareAddr, targetIP net.IP, spoofMAC net.HardwareAddr, spoofIP net.IP) error {
	// Gratuitous ARP reply claiming targetIP is at spoofMAC, plus wrong-sender ARP request.
	reply := make([]byte, 14+28)
	copy(reply[0:6], dstMAC)
	copy(reply[6:12], realMAC)
	binary.BigEndian.PutUint16(reply[12:14], 0x0806)
	arp := reply[14:]
	binary.BigEndian.PutUint16(arp[0:2], 1)
	binary.BigEndian.PutUint16(arp[2:4], 0x0800)
	arp[4], arp[5] = 6, 4
	binary.BigEndian.PutUint16(arp[6:8], 2) // reply
	copy(arp[8:14], spoofMAC)
	copy(arp[14:18], targetIP.To4())
	copy(arp[18:24], dstMAC)
	copy(arp[24:28], targetIP.To4())
	if err := sendRawFrame(iface, reply); err != nil {
		return err
	}

	req := make([]byte, 14+28)
	copy(req[0:6], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	copy(req[6:12], realMAC)
	binary.BigEndian.PutUint16(req[12:14], 0x0806)
	arp2 := req[14:]
	binary.BigEndian.PutUint16(arp2[0:2], 1)
	binary.BigEndian.PutUint16(arp2[2:4], 0x0800)
	arp2[4], arp2[5] = 6, 4
	binary.BigEndian.PutUint16(arp2[6:8], 1) // request
	copy(arp2[8:14], realMAC)
	copy(arp2[14:18], spoofIP.To4())
	copy(arp2[24:28], targetIP.To4())
	return sendRawFrame(iface, req)
}

func ipChecksum(hdr []byte) uint16 {
	var sum uint32
	for i := 0; i < len(hdr); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(hdr[i : i+2]))
	}
	for sum > 0xffff {
		sum = (sum >> 16) + (sum & 0xffff)
	}
	return ^uint16(sum)
}

func tcpChecksum(src, dst, tcp []byte) uint16 {
	var sum uint32
	for i := 0; i < 4; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(src[i : i+2]))
		sum += uint32(binary.BigEndian.Uint16(dst[i : i+2]))
	}
	sum += 6 + uint32(len(tcp))
	for i := 0; i+1 < len(tcp); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(tcp[i : i+2]))
	}
	if len(tcp)%2 == 1 {
		sum += uint32(tcp[len(tcp)-1]) << 8
	}
	for sum > 0xffff {
		sum = (sum >> 16) + (sum & 0xffff)
	}
	return ^uint16(sum)
}

func htons(v uint16) uint16 {
	return (v << 8) | (v >> 8)
}
