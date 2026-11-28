"""P1.11 e2e: decisions driven from inside a Sandbox, one per probe, each
printing one JSON line. TCP probes dial a TEST-NET address (the Tunnel
carries every TCP connection to the gateway, which dials by name), and DNS
probes send raw queries, so the Guest makes no decision the test does not
count: no resolver lookups, no search list.

Usage:
  python3 decision_probe.py tls SNI PORT HOST PATH...    TLS (MITM CA), one HTTP/1.1 request per PATH on one connection
  python3 decision_probe.py hold SNI HOST PATH FLAG      as tls with one PATH, then keeps the connection until FLAG exists
  python3 decision_probe.py pass SNI                     TLS handshake only, public roots (passthrough)
  python3 decision_probe.py tlsfail SNI PORT             TLS handshake expected to fail (closed at chain selection)
  python3 decision_probe.py raw PORT DATA                send DATA, read until close
  python3 decision_probe.py http HOST PATH               cleartext HTTP/1.1 on port 80
  python3 decision_probe.py dns NAME COUNT               COUNT A queries over UDP, one at a time
"""
import json, os, random, socket, ssl, struct, sys, time

DIAL = "203.0.113.10"
MITM = "/trust/mitm.pem"

def out(d):
    print(json.dumps(d), flush=True)

def http_exchange(f, sock, host, path):
    sock.sendall(("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: boxe-e2e\r\n\r\n" % (path, host)).encode())
    status = f.readline().decode(errors="replace").split()
    code = int(status[1]) if len(status) > 1 else 0
    length, reason, close, chunked = 0, "", False, False
    while True:
        line = f.readline()
        if line in (b"\r\n", b"\n", b""):
            break
        k, _, v = line.decode(errors="replace").partition(":")
        k, v = k.strip().lower(), v.strip()
        if k == "content-length":
            length = int(v)
        elif k == "boxe-deny-reason":
            reason = v
        elif k == "connection" and v.lower() == "close":
            close = True
        elif k == "transfer-encoding" and "chunked" in v.lower():
            chunked = True
    if chunked:
        while True:
            n = int(f.readline().split(b";")[0].strip() or b"0", 16)
            f.read(n + 2)
            if n == 0:
                break
    elif length:
        f.read(length)
    return {"status": code, "reason": reason, "close": close}

def tls_conn(sni, port, cafile):
    ctx = ssl.create_default_context(cafile=cafile) if cafile else ssl.create_default_context()
    ctx.set_alpn_protocols(["http/1.1"])
    if not sni:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    raw = socket.create_connection((DIAL, port), timeout=15)
    return ctx.wrap_socket(raw, server_hostname=sni or None)

def tls(sni, port, host, paths, flag=None):
    s = tls_conn(sni, int(port), MITM)
    f = s.makefile("rb")
    res = []
    for p in paths:
        res.append(http_exchange(f, s, host, p))
    out({"probe": "tls", "responses": res})
    if flag:
        while not os.path.exists(flag):
            time.sleep(0.1)
    s.close()

def passthrough(sni):
    try:
        s = tls_conn(sni, 443, None)
        out({"probe": "pass", "ok": True, "issuer": dict(x[0] for x in s.getpeercert()["issuer"]).get("organizationName", "")})
        s.close()
    except Exception as e:
        out({"probe": "pass", "ok": False, "error": str(e)})

def tlsfail(sni, port):
    try:
        s = tls_conn(sni, int(port), MITM)
        s.close()
        out({"probe": "tlsfail", "failed": False})
    except Exception as e:
        out({"probe": "tlsfail", "failed": True, "error": str(e)})

def raw(port, data):
    s = socket.create_connection((DIAL, int(port)), timeout=15)
    s.sendall(data.encode())
    got = b""
    try:
        while True:
            b = s.recv(4096)
            if not b:
                break
            got += b
    except Exception as e:
        out({"probe": "raw", "reply": got.decode(errors="replace"), "error": str(e)})
        return
    out({"probe": "raw", "reply": got.decode(errors="replace"), "closed": True})

def http(host, path):
    s = socket.create_connection((DIAL, 80), timeout=15)
    out({"probe": "http", **http_exchange(s.makefile("rb"), s, host, path)})
    s.close()

def nameserver():
    for line in open("/etc/resolv.conf"):
        f = line.split()
        if len(f) >= 2 and f[0] == "nameserver":
            return f[1]
    raise SystemExit("no nameserver")

def dns(name, count):
    server = nameserver()
    rcodes = {}
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(4)
    s.connect((server, 53))
    q = b""
    for label in name.rstrip(".").split("."):
        q += bytes([len(label)]) + label.encode()
    q += b"\x00" + struct.pack(">HH", 1, 1)
    lost = 0
    for _ in range(int(count)):
        qid = random.randint(0, 65535)
        s.send(struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0) + q)
        while True:
            try:
                r = s.recv(4096)
            except socket.timeout:
                lost += 1
                break
            if struct.unpack(">H", r[:2])[0] == qid:
                rc = struct.unpack(">H", r[2:4])[0] & 0x0f
                rcodes[rc] = rcodes.get(rc, 0) + 1
                break
    out({"probe": "dns", "name": name, "rcodes": {str(k): v for k, v in rcodes.items()}, "lost": lost})

cmd, args = sys.argv[1], sys.argv[2:]
if cmd == "tls":
    tls(args[0], args[1], args[2], args[3:])
elif cmd == "hold":
    tls(args[0], 443, args[1], [args[2]], flag=args[3])
elif cmd == "pass":
    passthrough(args[0])
elif cmd == "tlsfail":
    tlsfail(args[0], args[1])
elif cmd == "raw":
    raw(args[0], args[1])
elif cmd == "http":
    http(args[0], args[1])
elif cmd == "dns":
    dns(args[0], args[1])
else:
    raise SystemExit("unknown probe " + cmd)
