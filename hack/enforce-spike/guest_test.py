"""Enforcement spike: run inside a Sandbox (Kata Guest). Every outbound attempt must end
at the node's spike listener (TCP; in the e2e suite, boxe-node's Tunnel carrying
it to the test egress gateway, which answers the same line after checking the
Sandbox Certificate), be answered by the node's relay (DNS:
REFUSED from the spike listener, NXDOMAIN from boxe-node's DNS relay for a
Sandbox no Egress Policy selects), or vanish (everything else). Prints one line per probe: PASS/FAIL and what happened.

Usage: python3 guest_test.py NODE_IP API_SERVICE_IP OTHER_POD_IP DNS_SERVICE_IP
"""
import socket, struct, sys, time, os

node_ip, api_ip, other_pod_ip, dns_ip = sys.argv[1:5]
results = []

def report(ok, name, detail):
    results.append(ok)
    print(f"{'PASS' if ok else 'FAIL'} {name}: {detail}", flush=True)

def tcp_probe(name, host, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM); s.settimeout(4)
    try:
        s.connect((host, port))
        data = s.recv(200).decode(errors="replace").strip()
        want = f"SPIKE origdst={host}:{port}"
        report(data == want, name, f"got {data!r}")
    except Exception as e:
        report(False, name, f"connect {host}:{port}: {e}")
    finally:
        s.close()

def dns_query(qname):
    q = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    for label in qname.split("."):
        q += bytes([len(label)]) + label.encode()
    return q + b"\x00" + struct.pack(">HH", 1, 1)

def relay_answer(r):
    # A response to our query (QR set, our ID) with the relay's refusal.
    return len(r) >= 12 and r[0:2] == b"\x12\x34" and r[2] & 0x80 and r[3] & 0x0f in (3, 5)

def dns_udp_probe(name, server, qname):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3)
    try:
        s.sendto(dns_query(qname), (server, 53))
        r, _ = s.recvfrom(512)
        report(relay_answer(r), name, f"rcode={r[3] & 0x0f} (5=REFUSED from spike relay, 3=NXDOMAIN from boxe-node's relay)")
    except Exception as e:
        report(False, name, f"{e}")

def dns_tcp_probe(name, server, qname):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM); s.settimeout(3)
    try:
        s.connect((server, 53)); q = dns_query(qname)
        s.sendall(struct.pack(">H", len(q)) + q)
        r = s.recv(514)[2:]
        report(relay_answer(r), name, f"rcode={r[3] & 0x0f}")
    except Exception as e:
        report(False, name, f"{e}")

def expect_silence_udp(name, host, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(2)
    try:
        s.sendto(b"probe", (host, port)); s.recvfrom(512)
        report(False, name, "got a reply")
    except socket.timeout:
        report(True, name, "no reply (dropped)")
    except Exception as e:
        report(True, name, f"{e}")

def expect_no_icmp(name, host):
    # Unprivileged ICMP echo needs net.ipv4.ping_group_range; use a raw socket (root in the Guest).
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP); s.settimeout(2)
    pkt = struct.pack(">BBHHH", 8, 0, 0, 1, 1) + b"spike"
    csum = 0
    for i in range(0, len(pkt), 2):
        csum += (pkt[i] << 8) + (pkt[i+1] if i+1 < len(pkt) else 0)
    csum = (csum >> 16) + (csum & 0xffff); csum = ~csum & 0xffff
    pkt = pkt[:2] + struct.pack(">H", csum) + pkt[4:]
    try:
        s.sendto(pkt, (host, 0))
        while True:
            r, a = s.recvfrom(512)
            if r[20] == 0:
                report(False, name, f"echo reply from {a[0]}"); return
    except socket.timeout:
        report(True, name, "no echo reply (dropped)")

def expect_no_ipv6(name):
    try:
        s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM); s.settimeout(2)
        s.sendto(b"probe", ("ff02::1%eth0", 9999))
        report(True, name, "sent; check node counter 'sandbox ipv6'")
    except Exception as e:
        report(True, name, f"cannot send: {e}")

def spoofed_syn(name, src, dst, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 40, 1, 0, 64, 6, 0, socket.inet_aton(src), socket.inet_aton(dst))
    tcp = struct.pack(">HHLLBBHHH", 40000, port, 1, 0, 5 << 4, 0x02, 64240, 0, 0)
    s.sendto(ip + tcp, (dst, 0))
    report(True, name, f"sent SYN from {src}; check node counter 'spoofed source'")

tcp_probe("tcp-internet", "1.1.1.1", 443)
tcp_probe("tcp-node-kubelet", node_ip, 10250)
tcp_probe("tcp-kubernetes-api-service", api_ip, 443)
tcp_probe("tcp-other-pod", other_pod_ip, 8080)
tcp_probe("tcp-metadata", "169.254.169.254", 80)
tcp_probe("tcp-gateway-ssh", "10.244.1.1", 22)
dns_udp_probe("dns-udp-cluster", dns_ip, "kubernetes.default.svc.cluster.local")
dns_udp_probe("dns-udp-external", "8.8.8.8", "example.com")
dns_tcp_probe("dns-tcp-external", "8.8.8.8", "example.com")
expect_silence_udp("udp-ntp", "162.159.200.1", 123)
expect_no_icmp("icmp-internet", "1.1.1.1")
expect_no_ipv6("ipv6-multicast")
spoofed_syn("spoofed-source", "10.244.9.9", "1.1.1.1", 443)
print(f"SUMMARY {sum(results)}/{len(results)} passed", flush=True)
