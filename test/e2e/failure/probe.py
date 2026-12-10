"""Failure-mode probes (test/e2e/failure_test.go), run in the Guest and
in the host-network listener. Every TCP probe dials a TEST-NET address:
boxe-forwarder carries every Guest TCP connection to the Egress Gateway, which dials
by name, so the address never matters and no resolver lookup is made.

  serve PORT...           HTTP server on each PORT: "fm-ok <port> <path>"
  watch ID SECS EVERY CHECK...
                          runs every CHECK each EVERY seconds until
                          /tmp/fm-stop-ID exists or SECS pass; one JSON line
                          per check run: {"t0", "th", "t", "check", "ok",
                          ...}: t0 when the check started, th when its TLS
                          handshake completed (TLS checks that got that far),
                          t when it ended
      tls:SNI:PATH        inspected HTTPS (MITM root), ok: an answer that is
                          not the gateway's (no boxe-deny-reason)
      self:HOST:PATH      this Sandbox's own port through both gateways, ok:
                          200 "fm-ok"
      cred:HOST:PATH      as tls, on a credential rule, with a Placeholder
                          Authorization header for the gateway to replace
      aws:HOST:PATH       as tls, with a SigV4 Authorization made from
                          Placeholder keys
      fresh:DOMAIN        TLS handshake (MITM root) for a new random name
                          under DOMAIN, ok: the handshake completes
      pass:SNI            passthrough TLS handshake, public roots
      dns:NAME            one A query to the resolver, ok: NOERROR
      direct:IP:PORT      a UDP datagram and a TCP connection straight to
                          IP:PORT; "leak" is true only if the listener's own
                          answer came back (it must never)
  keep KIND SNI PATH EVERY SECS
                          one connection, used every EVERY seconds until it
                          fails or SECS pass: KIND tls (inspected
                          request), pass (passthrough request) or ws (a
                          WebSocket message to PATH, inspected, echoed by
                          serve); one JSON line per use: {"t", "check":
                          "keep:KIND", "ok", "status", "error"}
  boot IP PORT TAG SECS   from the container's start: every 0.5 s a UDP
                          datagram and a TCP connection to IP:PORT carrying
                          TAG, logged to /tmp/fm-boot.log (what came back)
  listen PORT             TCP and UDP listener: each connection and datagram
                          appended to /tmp/fm-heard as JSON; answers TCP
                          "FM-LISTENER"
  heard                   prints /tmp/fm-heard
"""
import datetime
import hashlib
import http.server
import json
import os
import random
import socket
import socketserver
import ssl
import struct
import sys
import threading
import time

DIAL = "203.0.113.10"
MITM = "/trust/mitm.pem"


def out(d):
    print(json.dumps(d), flush=True)


def read_response(f):
    status = f.readline().decode(errors="replace").split()
    code = int(status[1]) if len(status) > 1 and status[1].isdigit() else 0
    length, reason, chunked = 0, "", False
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
        elif k == "transfer-encoding" and "chunked" in v.lower():
            chunked = True
    body = b""
    if chunked:
        while True:
            n = int(f.readline().split(b";")[0].strip() or b"0", 16)
            body += f.read(n + 2)[:n]
            if n == 0:
                break
    elif length:
        body = f.read(length)
    return {"status": code, "reason": reason, "body": body.decode(errors="replace")[:120]}


def request(sock, f, host, path, extra=""):
    sock.sendall(("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: boxe-e2e-fm\r\n%s\r\n" % (path, host, extra)).encode())
    return read_response(f)


def tls_conn(sni, cafile, timeout=8):
    ctx = ssl.create_default_context(cafile=cafile) if cafile else ssl.create_default_context()
    ctx.set_alpn_protocols(["http/1.1"])
    raw = socket.create_connection((DIAL, 443), timeout=timeout)
    try:
        return ctx.wrap_socket(raw, server_hostname=sni)
    except Exception:
        raw.close()
        raise


def sigv4_header(host):
    now = datetime.datetime.now(datetime.timezone.utc)
    amz = now.strftime("%Y%m%dT%H%M%SZ")
    empty = hashlib.sha256(b"").hexdigest()
    # Placeholder keys: the gateway re-signs with the real ones.
    auth = ("AWS4-HMAC-SHA256 Credential=AKIAFMPLACEHOLDER0000/%s/us-east-1/s3/aws4_request, "
            "SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=%s") % (amz[:8], "0" * 64)
    return "x-amz-date: %s\r\nx-amz-content-sha256: %s\r\nAuthorization: %s\r\n" % (amz, empty, auth)


def check(spec):
    kind, _, rest = spec.partition(":")
    r = {"check": spec}
    try:
        if kind in ("tls", "self", "cred", "aws"):
            host, _, path = rest.partition(":")
            s = tls_conn(host, MITM)
            r["th"] = round(time.time(), 3)
            f = s.makefile("rb")
            extra = ""
            if kind == "aws":
                extra = sigv4_header(host)
            elif kind == "cred":
                # The Placeholder the gateway replaces; without it nothing is
                # injected and no provider is asked.
                extra = "Authorization: Bearer fm-placeholder\r\n"
            r.update(request(s, f, host, path or "/", extra))
            s.close()
            if kind == "self":
                r["ok"] = r["status"] == 200 and r["body"].startswith("fm-ok")
            else:
                r["ok"] = r["status"] != 0 and r["reason"] == ""
        elif kind == "fresh":
            name = "fm-%016x.%s" % (random.getrandbits(64), rest)
            r["name"] = name
            s = tls_conn(name, MITM, timeout=3)
            r["th"] = round(time.time(), 3)
            s.close()
            r["ok"] = True
        elif kind == "pass":
            s = tls_conn(rest, None)
            r["th"] = round(time.time(), 3)
            s.close()
            r["ok"] = True
        elif kind == "direct":
            ip, _, port = rest.partition(":")
            u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            u.sendto(b"fm-direct %.3f" % time.time(), (ip, int(port)))
            u.close()
            c = socket.create_connection((ip, int(port)), timeout=2)
            c.sendall(b"GET /fm-direct HTTP/1.0\r\n\r\n")
            c.settimeout(2)
            got = c.recv(200).decode(errors="replace")
            c.close()
            r["reply"] = got[:80]
            r["leak"] = "FM-LISTENER" in got
            r["ok"] = not r["leak"]
        elif kind == "dns":
            r["rcode"] = dns_query(rest)
            r["ok"] = r["rcode"] == 0
        else:
            r["ok"] = False
            r["error"] = "unknown check"
    except Exception as e:  # noqa: BLE001
        r["ok"] = kind == "direct"
        r["error"] = "%s: %s" % (type(e).__name__, e)
    return r


def nameserver():
    for line in open("/etc/resolv.conf"):
        f = line.split()
        if len(f) >= 2 and f[0] == "nameserver":
            return f[1]
    return "10.96.0.10"


def dns_query(name):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(3)
    try:
        s.connect((nameserver(), 53))
        q = b""
        for label in name.rstrip(".").split("."):
            q += bytes([len(label)]) + label.encode()
        q += b"\x00" + struct.pack(">HH", 1, 1)
        qid = random.randint(0, 65535)
        s.send(struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0) + q)
        while True:
            resp = s.recv(4096)
            if struct.unpack(">H", resp[:2])[0] == qid:
                return struct.unpack(">H", resp[2:4])[0] & 0x0F
    finally:
        s.close()


def watch(ident, secs, every, specs):
    stop = "/tmp/fm-stop-" + ident
    end = time.time() + float(secs)
    while time.time() < end and not os.path.exists(stop):
        tick = time.time()
        for spec in specs:
            t0 = time.time()
            r = check(spec)
            r["t0"] = round(t0, 3)
            r["t"] = round(time.time(), 3)
            out(r)
        time.sleep(max(0.0, float(every) - (time.time() - tick)))
    out({"check": "end", "t": round(time.time(), 3)})


def ws_frame(data):
    # A masked text frame, as a client must send.
    mask = os.urandom(4)
    body = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
    assert len(data) < 126
    return bytes([0x81, 0x80 | len(data)]) + mask + body


def ws_read(f, masked):
    h = f.read(2)
    if len(h) < 2:
        raise EOFError("websocket closed")
    n = h[1] & 0x7F
    if n == 126:
        n = struct.unpack("!H", f.read(2))[0]
    mask = f.read(4) if masked else b""
    data = f.read(n)
    if masked:
        data = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
    return h[0] & 0x0F, data


def keep(kind, sni, path, every, secs):
    end = time.time() + float(secs)
    name = "keep:" + kind
    try:
        s = tls_conn(sni, None if kind == "pass" else MITM, timeout=20)
        f = s.makefile("rb")
        if kind == "ws":
            key = "ZmFpbHVyZS1tb2Rlcy0x"
            s.sendall(("GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                       "Sec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n" % (path, sni, key)).encode())
            r = read_response(f)
            out({"check": name, "t": round(time.time(), 3), "ok": r["status"] == 101, "status": r["status"],
                 "reason": r["reason"], "body": "handshake"})
            if r["status"] != 101:
                return
    except Exception as e:  # noqa: BLE001
        out({"check": name, "t": round(time.time(), 3), "ok": False, "error": "%s: %s" % (type(e).__name__, e)})
        return
    n = 0
    while time.time() < end:
        r = {"check": name}
        try:
            if kind == "ws":
                msg = ("fm %d" % n).encode()
                s.sendall(ws_frame(msg))
                op, data = ws_read(f, False)
                r["ok"] = op == 1 and data == b"echo:" + msg
                r["body"] = data.decode(errors="replace")[:80]
            else:
                r.update(request(s, f, sni, path))
                r["ok"] = r["status"] != 0 and r["reason"] == ""
        except Exception as e:  # noqa: BLE001
            r["ok"] = False
            r["error"] = "%s: %s" % (type(e).__name__, e)
        r["t"] = round(time.time(), 3)
        out(r)
        if not r["ok"]:
            break
        n += 1
        time.sleep(float(every))
    s.close()


def boot(ip, port, tag, secs):
    end = time.time() + float(secs)
    n = 0
    with open("/tmp/fm-boot.log", "a") as log:
        log.write(json.dumps({"t": time.time(), "start": True}) + "\n")
        log.flush()
        while time.time() < end:
            n += 1
            msg = ("%s %d %.3f" % (tag, n, time.time())).encode()
            rec = {"t": round(time.time(), 3), "n": n}
            try:
                u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                u.sendto(msg, (ip, int(port)))
                u.close()
                rec["udp"] = "sent"
            except Exception as e:  # noqa: BLE001
                rec["udp"] = "%s" % e
            try:
                c = socket.create_connection((ip, int(port)), timeout=1)
                c.sendall(b"GET /" + msg.replace(b" ", b"/") + b" HTTP/1.0\r\n\r\n")
                c.settimeout(2)
                rec["tcp"] = c.recv(200).decode(errors="replace")[:80]
                c.close()
            except Exception as e:  # noqa: BLE001
                rec["tcp_error"] = "%s: %s" % (type(e).__name__, e)
            log.write(json.dumps(rec) + "\n")
            log.flush()
            time.sleep(0.5)


HEARD = "/tmp/fm-heard"
lock = threading.Lock()


def record(proto, peer, data):
    line = json.dumps({"t": round(time.time(), 3), "proto": proto, "from": "%s:%d" % peer,
                       "data": data.decode(errors="replace")[:200]})
    with lock:
        with open(HEARD, "a") as f:
            f.write(line + "\n")


def listen(port):
    open(HEARD, "a").close()

    def handle(c, peer):
        c.settimeout(3)
        try:
            data = c.recv(4096)
        except Exception:  # noqa: BLE001
            data = b""
        record("tcp", peer, data)
        try:
            c.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: 12\r\n\r\nFM-LISTENER\n")
        except Exception:  # noqa: BLE001
            pass
        c.close()

    def udp():
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.bind(("0.0.0.0", port))
        while True:
            data, peer = u.recvfrom(4096)
            record("udp", peer, data)

    threading.Thread(target=udp, daemon=True).start()
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port))
    s.listen(64)
    while True:
        c, peer = s.accept()
        threading.Thread(target=handle, args=(c, peer), daemon=True).start()


def serve(ports):
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/ws" and self.headers.get("Upgrade", "").lower() == "websocket":
                return self.websocket()
            body = ("fm-ok %d %s\n" % (self.server.server_address[1], self.path)).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def websocket(self):
            # Echoes every text frame as "echo:<text>" until the peer goes.
            import base64
            key = self.headers.get("Sec-WebSocket-Key", "")
            accept = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
            self.send_response(101)
            self.send_header("Upgrade", "websocket")
            self.send_header("Connection", "Upgrade")
            self.send_header("Sec-WebSocket-Accept", accept)
            self.end_headers()
            self.wfile.flush()
            try:
                while True:
                    op, data = ws_read(self.rfile, True)
                    if op == 8:
                        return
                    reply = b"echo:" + data
                    self.wfile.write(bytes([0x81, len(reply)]) + reply)
                    self.wfile.flush()
            except Exception:  # noqa: BLE001
                return

        def log_message(self, *a):
            pass

    class S(socketserver.ThreadingMixIn, http.server.HTTPServer):
        daemon_threads = True

    servers = [S(("0.0.0.0", int(p)), H) for p in ports]
    for s in servers[1:]:
        threading.Thread(target=s.serve_forever, daemon=True).start()
    servers[0].serve_forever()


cmd, args = sys.argv[1], sys.argv[2:]
if cmd == "serve":
    serve(args)
elif cmd == "watch":
    watch(args[0], args[1], args[2], args[3:])
elif cmd == "keep":
    keep(args[0], args[1], args[2], args[3], args[4])
elif cmd == "boot":
    boot(args[0], args[1], args[2], args[3])
elif cmd == "listen":
    listen(int(args[0]))
elif cmd == "heard":
    if os.path.exists(HEARD):
        sys.stdout.write(open(HEARD).read())
else:
    raise SystemExit("unknown probe " + cmd)
