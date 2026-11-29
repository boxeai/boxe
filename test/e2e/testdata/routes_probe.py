"""P2.2 e2e: one HTTP/1.1 request from inside a Sandbox, printing one JSON
line. The request-target is sent byte for byte as given (so non-canonical
paths reach the gateway unchanged), to a TEST-NET address: the Tunnel carries
every TCP connection to the gateway, which dials by name.

Usage:
  python3 routes_probe.py http HOST METHOD TARGET      cleartext, port 80
  python3 routes_probe.py tls  HOST METHOD TARGET      TLS (MITM CA), port 443
  python3 routes_probe.py prober HOST TARGET LOG STOP  cleartext GETs in a
      loop, one JSON line each appended to LOG (status 0 when the request
      failed), until the file STOP exists (D80's invariant prober)

TARGET may hold \\xNN escapes for raw bytes.
"""
import json, os, socket, ssl, sys, time

DIAL = "203.0.113.10"
MITM = "/trust/mitm.pem"

def request(mode, host, method, target, timeout=15):
    target = target.encode("latin-1").decode("unicode_escape").encode("latin-1")
    raw = socket.create_connection((DIAL, 443 if mode == "tls" else 80), timeout=timeout)
    s = raw
    if mode == "tls":
        ctx = ssl.create_default_context(cafile=MITM)
        ctx.set_alpn_protocols(["http/1.1"])
        s = ctx.wrap_socket(raw, server_hostname=host)
    body = b"{}" if method in ("POST", "PUT", "PATCH") else b""
    s.sendall(method.encode() + b" " + target + b" HTTP/1.1\r\nHost: " + host.encode() +
              b"\r\nUser-Agent: boxe-e2e\r\nConnection: close\r\nContent-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)
    f = s.makefile("rb")
    status = f.readline().decode(errors="replace").split()
    code = int(status[1]) if len(status) > 1 else 0
    reason, length = "", None
    while True:
        line = f.readline()
        if line in (b"\r\n", b"\n", b""):
            break
        k, _, v = line.decode(errors="replace").partition(":")
        k, v = k.strip().lower(), v.strip()
        if k == "boxe-deny-reason":
            reason = v
        elif k == "content-length":
            length = int(v)
    data = b""
    if method != "HEAD":
        data = f.read(length) if length is not None else f.read()
    return {"status": code, "reason": reason, "body": data[:200].decode(errors="replace")}

def prober(host, target, log, stop):
    n = 0
    with open(log, "a") as out:
        while not os.path.exists(stop):
            n += 1
            try:
                r = request("http", host, "GET", "%s-%d" % (target, n), timeout=5)
            except Exception as e:
                r = {"status": 0, "reason": "", "body": type(e).__name__}
            r["t"] = time.time()
            out.write(json.dumps(r) + "\n")
            out.flush()
            time.sleep(0.2)

def main():
    if sys.argv[1] == "prober":
        prober(*sys.argv[2:6])
        return
    mode, host, method, target = sys.argv[1:5]
    print(json.dumps(request(mode, host, method, target)), flush=True)

main()
