# The Guest program of the P4.6 e2e (test/e2e/s2s_test.go): an agent that
# serves A2A-style endpoints on 8080 and, run with a command, is the client
# that calls another Sandbox through both gateways. Standard library only
# (python:3.13-alpine). Nothing in it knows about boxe beyond trusting the
# Egress Gateway's MITM root (/trust/mitm.pem) and reading the boxe-caller
# header the Ingress Gateway sets.
#
#   agent.py serve                       the server (the target, Sandbox B)
#   agent.py get URL [NAME:VALUE ...]    one HTTPS GET; prints JSON
#   agent.py resolve HOST                getaddrinfo; prints JSON
#   agent.py sse URL                     reads an SSE stream; prints JSON
#   agent.py ws URL N                    WebSocket: N messages; prints JSON
#   agent.py a2a URL                     agent card, then message/stream
#   agent.py cycle URL_TEMPLATE N        N GETs to new hostnames; prints JSON
#
# Server endpoints:
#   GET  /echo                   the request as received (headers in order)
#   GET  /sse?seconds=&every=&gap_at=&gap=
#                                SSE: an event every `every` s for `seconds`
#                                s, silent for `gap` s after `gap_at` s
#   GET  /ws                     WebSocket: a hello naming the Caller, then
#                                echoes every text frame
#   GET  /.well-known/agent.json the agent card
#   POST /a2a                    JSON-RPC 2.0: message/send, message/stream
#                                (SSE of status and artifact updates)
import base64
import hashlib
import http.client
import http.server
import json
import os
import socket
import ssl
import struct
import sys
import time
import urllib.parse

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC11B5B"
CA = "/trust/mitm.pem"


def caller_of(headers):
    vals = [v for k, v in headers.items() if k.lower() == "boxe-caller"]
    return vals[0] if len(vals) == 1 else ("MISSING" if not vals else "REPEATED")


def ws_read_frame(rf):
    h = rf.read(2)
    if len(h) < 2:
        return None, None
    op, ln = h[0] & 0x0F, h[1] & 0x7F
    masked = h[1] & 0x80
    if ln == 126:
        ln = struct.unpack("!H", rf.read(2))[0]
    elif ln == 127:
        ln = struct.unpack("!Q", rf.read(8))[0]
    mask = rf.read(4) if masked else b""
    data = bytearray(rf.read(ln))
    if masked:
        for i in range(len(data)):
            data[i] ^= mask[i % 4]
    return op, bytes(data)


def ws_frame(op, data, mask):
    b = bytearray([0x80 | op])
    m = 0x80 if mask else 0
    if len(data) < 126:
        b.append(m | len(data))
    elif len(data) < 65536:
        b.append(m | 126)
        b += struct.pack("!H", len(data))
    else:
        b.append(m | 127)
        b += struct.pack("!Q", len(data))
    if mask:
        key = os.urandom(4)
        b += key
        b += bytes(c ^ key[i % 4] for i, c in enumerate(data))
    else:
        b += data
    return bytes(b)


class Agent(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    def send_json(self, obj, status=200):
        body = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def chunk(self, data):
        self.wfile.write(b"%x\r\n%s\r\n" % (len(data), data))
        self.wfile.flush()

    def start_sse(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()
        self.wfile.flush()

    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        q = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
        if u.path == "/echo":
            return self.send_json({"path": self.path, "hostname": socket.gethostname(), "peer": self.client_address[0],
                                   "headers": [[k.lower(), v] for k, v in self.headers.items()]})
        if u.path == "/.well-known/agent.json":
            return self.send_json({"name": socket.gethostname(), "description": "boxe e2e agent",
                                   "url": "/a2a", "version": "1", "capabilities": {"streaming": True},
                                   "skills": [{"id": "echo", "name": "echo"}]})
        if u.path == "/sse":
            seconds, every = float(q.get("seconds", "30")), float(q.get("every", "5"))
            gap_at, gap = float(q.get("gap_at", "1e9")), float(q.get("gap", "0"))
            self.start_sse()
            start, i, sched = time.monotonic(), 0, 0.0
            while sched <= seconds:
                if sched >= gap_at and gap > 0:
                    sched += gap
                    gap = 0
                delay = start + sched - time.monotonic()
                if delay > 0:
                    time.sleep(delay)
                ev = json.dumps({"i": i, "sched": sched, "caller": caller_of(self.headers)})
                self.chunk(("id: %d\ndata: %s\n\n" % (i, ev)).encode())
                i += 1
                sched += every
            self.chunk(b"event: end\ndata: {}\n\n")
            self.wfile.write(b"0\r\n\r\n")
            return
        if u.path == "/ws":
            key = self.headers.get("Sec-WebSocket-Key", "")
            if self.headers.get("Upgrade", "").lower() != "websocket" or not key:
                return self.send_json({"error": "not a websocket handshake"}, 400)
            accept = base64.b64encode(hashlib.sha1((key + WS_GUID).encode()).digest()).decode()
            self.send_response(101)
            self.send_header("Upgrade", "websocket")
            self.send_header("Connection", "Upgrade")
            self.send_header("Sec-WebSocket-Accept", accept)
            self.end_headers()
            self.wfile.flush()
            self.wfile.write(ws_frame(1, ("hello " + caller_of(self.headers)).encode(), False))
            self.wfile.flush()
            while True:
                op, data = ws_read_frame(self.rfile)
                if op is None or op == 8:
                    try:
                        self.wfile.write(ws_frame(8, b"", False))
                        self.wfile.flush()
                    except OSError:
                        pass
                    self.close_connection = True
                    return
                if op == 9:
                    self.wfile.write(ws_frame(10, data, False))
                elif op == 1:
                    self.wfile.write(ws_frame(1, b"echo:" + data, False))
                self.wfile.flush()
        self.send_json({"error": "not found"}, 404)

    def do_POST(self):
        u = urllib.parse.urlparse(self.path)
        n = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(n) or b"{}")
        if u.path != "/a2a":
            return self.send_json({"error": "not found"}, 404)
        rid, method = body.get("id"), body.get("method")
        msg = body.get("params", {}).get("message", {})
        text = "".join(p.get("text", "") for p in msg.get("parts", []))
        caller = caller_of(self.headers)
        ctx = msg.get("contextId") or "ctx-" + os.urandom(4).hex()
        task = "task-" + os.urandom(4).hex()
        if method == "message/send":
            return self.send_json({"jsonrpc": "2.0", "id": rid, "result": {
                "kind": "message", "role": "agent", "messageId": os.urandom(4).hex(), "contextId": ctx,
                "parts": [{"kind": "text", "text": "you are " + caller + "; you said " + text}]}})
        if method != "message/stream":
            return self.send_json({"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "method not found"}})
        self.start_sse()

        def send(result):
            self.chunk(("data: %s\n\n" % json.dumps({"jsonrpc": "2.0", "id": rid, "result": result})).encode())

        send({"kind": "status-update", "taskId": task, "contextId": ctx, "status": {"state": "working"}, "final": False})
        words = ["you", "are", caller, "and", "you", "said:", text]
        for i, w in enumerate(words):
            time.sleep(1)
            send({"kind": "artifact-update", "taskId": task, "contextId": ctx, "append": i > 0, "lastChunk": i == len(words) - 1,
                  "artifact": {"artifactId": "reply", "parts": [{"kind": "text", "text": w + " "}]}})
        time.sleep(1)
        send({"kind": "status-update", "taskId": task, "contextId": ctx, "status": {"state": "completed"}, "final": True})
        self.wfile.write(b"0\r\n\r\n")


def https(url):
    u = urllib.parse.urlparse(url)
    ctx = ssl.create_default_context(cafile=CA)
    ctx.set_alpn_protocols(["http/1.1"])
    c = http.client.HTTPSConnection(u.hostname, u.port or 443, context=ctx, timeout=900)
    path = u.path + ("?" + u.query if u.query else "")
    return c, path or "/"


def out(obj):
    print(json.dumps(obj), flush=True)


def cmd_get(url, extra):
    c, path = https(url)
    try:
        c.putrequest("GET", path)
        for h in extra:
            k, v = h.split(":", 1)
            c.putheader(k, v)
        c.endheaders()
        r = c.getresponse()
        body = r.read().decode(errors="replace")
        out({"status": r.status, "headers": [[k.lower(), v] for k, v in r.getheaders()], "body": body})
    except Exception as e:
        out({"status": 0, "err": "%s: %s" % (type(e).__name__, e)})


def cmd_resolve(host):
    try:
        addrs = sorted({a[4][0] for a in socket.getaddrinfo(host, 443, socket.AF_INET)})
        out({"ok": True, "addrs": addrs})
    except Exception as e:
        out({"ok": False, "err": "%s: %s" % (type(e).__name__, e)})


def cmd_sse(url):
    c, path = https(url)
    t0 = time.monotonic()
    events, status, err, ended = [], 0, "", False
    try:
        c.request("GET", path, headers={"Accept": "text/event-stream"})
        r = c.getresponse()
        status = r.status
        headers_at = time.monotonic() - t0
        while True:
            line = r.readline()
            if not line:
                break
            line = line.decode().rstrip("\n")
            if line.startswith("event: end"):
                ended = True
            if line.startswith("data: ") and not ended:
                d = json.loads(line[6:])
                d["at"] = time.monotonic() - t0
                events.append(d)
    except Exception as e:
        err = "%s: %s" % (type(e).__name__, e)
        headers_at = -1
    out({"status": status, "headers_at": headers_at, "events": events, "ended": ended, "err": err,
         "elapsed": time.monotonic() - t0})


def cmd_ws(url, n):
    u = urllib.parse.urlparse(url)
    ctx = ssl.create_default_context(cafile=CA)
    ctx.set_alpn_protocols(["http/1.1"])
    res = {"status": 0, "received": [], "err": ""}
    try:
        raw = socket.create_connection((u.hostname, u.port or 443), timeout=60)
        s = ctx.wrap_socket(raw, server_hostname=u.hostname)
        key = base64.b64encode(os.urandom(16)).decode()
        s.sendall(("GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                   "Sec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n" % (u.path or "/", u.hostname, key)).encode())
        rf = s.makefile("rb")
        status_line = rf.readline().decode()
        res["status"] = int(status_line.split()[1])
        hdrs = {}
        while True:
            l = rf.readline().decode().rstrip("\r\n")
            if not l:
                break
            k, v = l.split(":", 1)
            hdrs[k.strip().lower()] = v.strip()
        res["headers"] = hdrs
        if res["status"] != 101:
            ln = int(hdrs.get("content-length", "0"))
            res["body"] = rf.read(ln).decode(errors="replace") if ln else ""
            out(res)
            return
        want = base64.b64encode(hashlib.sha1((key + WS_GUID).encode()).digest()).decode()
        res["accept_ok"] = hdrs.get("sec-websocket-accept") == want
        op, data = ws_read_frame(rf)
        res["received"].append(data.decode())
        for i in range(n):
            s.sendall(ws_frame(1, ("message %d" % i).encode(), True))
            op, data = ws_read_frame(rf)
            res["received"].append(data.decode() if data is not None else None)
        s.sendall(ws_frame(8, b"", True))
        op, _ = ws_read_frame(rf)
        res["closed"] = op == 8
    except Exception as e:
        res["err"] = "%s: %s" % (type(e).__name__, e)
    out(res)


def cmd_a2a(base):
    res = {"err": ""}
    try:
        c, _ = https(base)
        c.request("GET", "/.well-known/agent.json")
        r = c.getresponse()
        res["card_status"] = r.status
        card = json.loads(r.read())
        res["card"] = card
        c.close()
        c, _ = https(base)
        req = {"jsonrpc": "2.0", "id": 1, "method": "message/stream", "params": {"message": {
            "kind": "message", "role": "user", "messageId": os.urandom(4).hex(),
            "parts": [{"kind": "text", "text": "hello from " + socket.gethostname()}]}}}
        t0 = time.monotonic()
        c.request("POST", card["url"], body=json.dumps(req), headers={"Content-Type": "application/json", "Accept": "text/event-stream"})
        r = c.getresponse()
        res["stream_status"] = r.status
        res["content_type"] = r.getheader("Content-Type")
        events = []
        while True:
            line = r.readline()
            if not line:
                break
            line = line.decode().rstrip("\n")
            if line.startswith("data: "):
                d = json.loads(line[6:])
                events.append({"at": time.monotonic() - t0, "result": d.get("result"), "error": d.get("error")})
        res["events"] = events
        # A second turn on the same context, without streaming.
        ctx = events[0]["result"]["contextId"] if events and events[0]["result"] else None
        c, _ = https(base)
        req2 = {"jsonrpc": "2.0", "id": 2, "method": "message/send", "params": {"message": {
            "kind": "message", "role": "user", "messageId": os.urandom(4).hex(), "contextId": ctx,
            "parts": [{"kind": "text", "text": "thanks"}]}}}
        c.request("POST", card["url"], body=json.dumps(req2), headers={"Content-Type": "application/json"})
        r = c.getresponse()
        res["send_status"] = r.status
        res["send"] = json.loads(r.read())
    except Exception as e:
        res["err"] = "%s: %s" % (type(e).__name__, e)
    out(res)


def cmd_cycle(template, n):
    res = []
    for i in range(n):
        url = template % i
        c, path = https(url)
        try:
            c.request("GET", path)
            r = c.getresponse()
            r.read()
            res.append({"i": i, "status": r.status, "reason": r.getheader("boxe-deny-reason", "")})
        except Exception as e:
            res.append({"i": i, "status": 0, "err": "%s: %s" % (type(e).__name__, e)})
        finally:
            c.close()
    out(res)


def main():
    cmd = sys.argv[1]
    if cmd == "serve":
        http.server.ThreadingHTTPServer(("0.0.0.0", 8080), Agent).serve_forever()
    elif cmd == "get":
        cmd_get(sys.argv[2], sys.argv[3:])
    elif cmd == "resolve":
        cmd_resolve(sys.argv[2])
    elif cmd == "sse":
        cmd_sse(sys.argv[2])
    elif cmd == "ws":
        cmd_ws(sys.argv[2], int(sys.argv[3]))
    elif cmd == "a2a":
        cmd_a2a(sys.argv[2])
    elif cmd == "cycle":
        cmd_cycle(sys.argv[2], int(sys.argv[3]))
    else:
        sys.exit("unknown command " + cmd)


if __name__ == "__main__":
    main()
