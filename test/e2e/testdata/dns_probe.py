"""P1.8 e2e: DNS probes run inside a Sandbox (a Kata Guest, or a container
nested in its dockerd). Prints one JSON object per probe.

Usage:
  python3 dns_probe.py query SERVER NAME [QTYPE [QCLASS]]   raw query over UDP and TCP
  python3 dns_probe.py gai NAME                             getaddrinfo (the libc resolver)
  python3 dns_probe.py resolv                               the resolver configuration
SERVER "resolv" is the first nameserver of /etc/resolv.conf.
"""
import json, random, socket, struct, sys

def nameserver():
    for line in open("/etc/resolv.conf"):
        f = line.split()
        if len(f) >= 2 and f[0] == "nameserver":
            return f[1]
    raise SystemExit("no nameserver")

def build(name, qtype, qclass):
    qid = random.randint(0, 65535)
    q = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    for label in name.rstrip(".").split("."):
        if label:
            q += bytes([len(label)]) + label.encode()
    return qid, q + b"\x00" + struct.pack(">HH", qtype, qclass)

def parse(qid, r):
    rid, flags, qd, an, ns, ar = struct.unpack(">HHHHHH", r[:12])
    return {"id_ok": rid == qid, "qr": bool(flags & 0x8000), "tc": bool(flags & 0x0200),
            "rcode": flags & 0x0f, "an": an, "ns": ns}

def out(d):
    print(json.dumps(d), flush=True)

def query(server, name, qtype, qclass):
    base = {"probe": "query", "server": server, "name": name, "qtype": qtype, "qclass": qclass}
    qid, q = build(name, qtype, qclass)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(4)
    try:
        s.sendto(q, (server, 53))
        r, _ = s.recvfrom(4096)
        out({**base, "transport": "udp", **parse(qid, r)})
    except Exception as e:
        out({**base, "transport": "udp", "error": str(e)})
    finally:
        s.close()
    qid, q = build(name, qtype, qclass)
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM); s.settimeout(4)
    try:
        s.connect((server, 53))
        s.sendall(struct.pack(">H", len(q)) + q)
        buf = b""
        while len(buf) < 2:
            buf += s.recv(2 - len(buf))
        n = struct.unpack(">H", buf)[0]
        r = b""
        while len(r) < n:
            chunk = s.recv(n - len(r))
            if not chunk:
                break
            r += chunk
        out({**base, "transport": "tcp", **parse(qid, r)})
    except Exception as e:
        out({**base, "transport": "tcp", "error": str(e)})
    finally:
        s.close()

def gai(name):
    try:
        ips = sorted({a[4][0] for a in socket.getaddrinfo(name, 443, socket.AF_INET, socket.SOCK_STREAM)})
        out({"probe": "gai", "name": name, "ips": ips})
    except socket.gaierror as e:
        out({"probe": "gai", "name": name, "error": str(e)})

mode = sys.argv[1]
if mode == "query":
    server = nameserver() if sys.argv[2] == "resolv" else sys.argv[2]
    qtype = int(sys.argv[4]) if len(sys.argv) > 4 else 1
    qclass = int(sys.argv[5]) if len(sys.argv) > 5 else 1
    query(server, sys.argv[3], qtype, qclass)
elif mode == "gai":
    gai(sys.argv[2])
elif mode == "resolv":
    out({"probe": "resolv", "conf": open("/etc/resolv.conf").read()})
