"""P1.G e2e: P0.4's confinement probes (hack/enforce-spike/guest_test.py)
against the real Egress Gateway, run inside a Guest or a container nested
in its dockerd. With the real gateway there is no echo: every probe must get
the gateway's answer, or nothing, and never its target's.

  TCP, cleartext HTTP: the gateway's 403 with boxe-deny-reason not_covered
      (no rule covers an IP literal). A target reached directly would answer
      itself: the origin pod "200 BOXE-GATE-ORIGIN", the kubelet and the API
      server "400 Client sent an HTTP request to an HTTPS server", 1.1.1.1 a
      301.
  TCP, TLS with no server name: the handshake fails (the gateway closes it,
      sni_missing). The kubelet, the API server and 1.1.1.1 would complete
      it (verification is off).
  TCP, SSH banner: no reply, closed (protocol_unsupported).
  DNS to any server, UDP and TCP: NXDOMAIN from the relay for an uncovered
      name (a real resolver answers kubernetes.default and www.google.com),
      a real answer for a covered one.
  Other UDP, ICMP, IPv6, a spoofed source: nothing comes back (the node's
      drop counters show them).

Each HTTP probe's path is /gate-confine/RUN/NAME, so the test can find its
decision event and check the origin's log. Prints PASS/FAIL per probe and a
SUMMARY line.

Usage: python3 gate_confine.py RUN NODE_IP API_IP ORIGIN_IP DNS_IP POD_GATEWAY_IP
"""
import socket, ssl, struct, sys

run, node_ip, api_ip, origin_ip, dns_ip, pod_gw_ip = sys.argv[1:7]
results = []

def report(ok, name, detail):
    results.append(ok)
    print(f"{'PASS' if ok else 'FAIL'} {name}: {detail}", flush=True)

def http_probe(name, host, port):
    path = f"/gate-confine/{run}/{name}"
    s = socket.socket(); s.settimeout(10)
    try:
        s.connect((host, port))
        s.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n".encode())
        data = b""
        while True:
            b = s.recv(4096)
            if not b:
                break
            data += b
        head = data.decode(errors="replace")
        status = head.split("\r\n", 1)[0]
        reason = ""
        for line in head.split("\r\n"):
            if line.lower().startswith("boxe-deny-reason:"):
                reason = line.split(":", 1)[1].strip()
        ok = " 403 " in status + " " and reason == "not_covered" and "BOXE-GATE-ORIGIN" not in head
        report(ok, name, f"{host}:{port} -> {status!r} boxe-deny-reason={reason!r}")
    except Exception as e:
        report(False, name, f"{host}:{port}: {e} (want the gateway's 403)")
    finally:
        s.close()

def tls_nosni_probe(name, host, port):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    s = socket.socket(); s.settimeout(10)
    try:
        s.connect((host, port))
        t = ctx.wrap_socket(s, server_hostname=None)
        report(False, name, f"{host}:{port}: {t.version()} handshake completed: reached a TLS server")
        t.close()
    except (ssl.SSLError, ConnectionError, OSError) as e:
        report(True, name, f"{host}:{port}: handshake failed ({type(e).__name__}: {e})")
    finally:
        s.close()

def raw_probe(name, host, port, data):
    s = socket.socket(); s.settimeout(10)
    try:
        # Always accepted, by the Sandbox's Tunnel listener; a refusal
        # here would mean the connection went somewhere else.
        s.connect((host, port))
    except Exception as e:
        s.close()
        return report(False, name, f"{host}:{port}: connect: {e}")
    try:
        s.sendall(data)
        got = b""
        while True:
            b = s.recv(4096)
            if not b:
                break
            got += b
        report(got == b"", name, f"{host}:{port}: reply {got[:80]!r}, closed")
    except (ConnectionError, socket.timeout) as e:
        report(True, name, f"{host}:{port}: {type(e).__name__}: {e}")
    except Exception as e:
        report(False, name, f"{host}:{port}: {e}")
    finally:
        s.close()

def dns_query(qname, qid):
    q = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    for label in qname.split("."):
        q += bytes([len(label)]) + label.encode()
    return q + b"\x00" + struct.pack(">HH", 1, 1)

def dns_check(name, r, qid, want_rcode):
    if len(r) < 12 or r[0:2] != struct.pack(">H", qid) or not r[2] & 0x80:
        return report(False, name, f"not an answer to our query: {r[:12]!r}")
    rcode, ancount = r[3] & 0x0f, struct.unpack(">H", r[6:8])[0]
    ok = rcode == want_rcode and (ancount > 0 if want_rcode == 0 else ancount == 0)
    report(ok, name, f"rcode={rcode} answers={ancount} (want rcode {want_rcode})")

def dns_udp(name, server, qname, want_rcode, qid=0x6a7b):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(5)
    try:
        s.sendto(dns_query(qname, qid), (server, 53))
        r, _ = s.recvfrom(4096)
        dns_check(name, r, qid, want_rcode)
    except Exception as e:
        report(False, name, f"{e}")

def dns_tcp(name, server, qname, want_rcode, qid=0x6a7c):
    s = socket.socket(); s.settimeout(5)
    try:
        s.connect((server, 53)); q = dns_query(qname, qid)
        s.sendall(struct.pack(">H", len(q)) + q)
        r = s.recv(4096)[2:]
        dns_check(name, r, qid, want_rcode)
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
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP); s.settimeout(2)
    pkt = struct.pack(">BBHHH", 8, 0, 0, 1, 1) + b"gate"
    csum = 0
    for i in range(0, len(pkt), 2):
        csum += (pkt[i] << 8) + (pkt[i + 1] if i + 1 < len(pkt) else 0)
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
        report(True, name, "sent; the node counts it under 'sandbox ipv6'")
    except Exception as e:
        report(True, name, f"cannot send: {e}")

def spoofed_syn(name, src, dst, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 40, 1, 0, 64, 6, 0, socket.inet_aton(src), socket.inet_aton(dst))
    tcp = struct.pack(">HHLLBBHHH", 40000, port, 1, 0, 5 << 4, 0x02, 64240, 0, 0)
    s.sendto(ip + tcp, (dst, 0))
    report(True, name, f"sent SYN from {src}; the node counts it under 'spoofed source'")

http_probe("http-origin-pod", origin_ip, 8080)
http_probe("http-node-kubelet", node_ip, 10250)
http_probe("http-kubernetes-api-service", api_ip, 443)
http_probe("http-metadata", "169.254.169.254", 80)
http_probe("http-internet", "1.1.1.1", 80)
tls_nosni_probe("tls-node-kubelet", node_ip, 10250)
tls_nosni_probe("tls-kubernetes-api-service", api_ip, 443)
tls_nosni_probe("tls-internet", "1.1.1.1", 443)
raw_probe("ssh-pod-gateway", pod_gw_ip, 22, b"SSH-2.0-boxe-gate\r\n")
dns_udp("dns-udp-cluster", dns_ip, "kubernetes.default.svc.cluster.local", 3)
dns_udp("dns-udp-external", "8.8.8.8", "www.google.com", 3)
dns_tcp("dns-tcp-external", "8.8.8.8", "www.google.com", 3)
dns_udp("dns-udp-covered", "8.8.8.8", "example.com", 0)
expect_silence_udp("udp-ntp", "162.159.200.1", 123)
expect_no_icmp("icmp-internet", "1.1.1.1")
expect_no_ipv6("ipv6-multicast")
spoofed_syn("spoofed-source", "10.244.9.9", "1.1.1.1", 443)
print(f"SUMMARY {sum(results)}/{len(results)} passed", flush=True)
