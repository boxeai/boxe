"""e2e (test/e2e/credexfil_test.go): probes run inside the Guest. Each prints
one JSON line holding everything the Guest received, so the test can show
that none of it is a secret.

  python3 gate2_probe.py http SPEC
      One HTTP/1.1 request. SPEC is JSON: mode (http, tls: verified against
      the trust bundle, pass: not verified), sni (default host), port, method,
      target, host (the Host header; "" sends none), headers (list of
      "Name: value", sent in order), body, raw (bytes sent verbatim after the
      handshake instead of a built request). boxe-forwarder carries every TCP
      connection to the gateway, which dials by name, so the probe dials a
      TEST-NET address.
  python3 gate2_probe.py dns NAME QTYPE
      One DNS query (UDP) to the Guest's resolver; the reply as hex.
"""
import json, random, socket, ssl, struct, sys

DIAL = "203.0.113.10"
BUNDLE = "/etc/boxe/trust/ca-bundle.pem"


def http(spec):
    host = spec["host"] if "host" in spec else spec["sni"]
    sni = spec.get("sni") or host
    port, method, target = spec.get("port", 443), spec.get("method", "GET"), spec.get("target", "/")
    raw = socket.create_connection((DIAL, port), timeout=20)
    s = raw
    if spec["mode"] in ("tls", "pass"):
        ctx = ssl.create_default_context(cafile=BUNDLE)
        if spec["mode"] == "pass":
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        ctx.set_alpn_protocols(["http/1.1"])
        s = ctx.wrap_socket(raw, server_hostname=sni)
    if "raw" in spec:
        s.sendall(spec["raw"].encode())
    else:
        body = spec.get("body", "").encode()
        req = f"{method} {target} HTTP/1.1\r\n".encode()
        if host:
            req += f"Host: {host}\r\n".encode()
        for h in spec.get("headers") or []:
            req += h.encode() + b"\r\n"
        req += b"User-Agent: boxe-e2e-gate2\r\nConnection: close\r\nContent-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body
        s.sendall(req)
    s.settimeout(spec.get("read_timeout", 20))
    data = b""
    try:
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            data += chunk
    except (socket.timeout, ssl.SSLError, ConnectionError):
        pass
    head, _, body = data.partition(b"\r\n\r\n")
    lines = head.decode(errors="replace").split("\r\n")
    status = lines[0].split() if lines and lines[0] else []
    headers = [[k.strip().lower(), v.strip()] for k, _, v in (l.partition(":") for l in lines[1:]) if k]
    reason = next((v for k, v in headers if k == "boxe-deny-reason"), "")
    return {"status": int(status[1]) if len(status) > 1 and status[1].isdigit() else 0, "reason": reason,
            "headers": headers, "body": body.decode(errors="replace")[:65536], "raw_len": len(data)}


def dns(name, qtype):
    server = next(l.split()[1] for l in open("/etc/resolv.conf") if l.split()[:1] == ["nameserver"])
    qid = random.randint(0, 65535)
    q = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    for label in name.rstrip(".").split("."):
        q += bytes([len(label)]) + label.encode()
    q += b"\x00" + struct.pack(">HH", {"A": 1, "TXT": 16, "ANY": 255, "AAAA": 28, "SRV": 33}[qtype], 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(5)
    s.sendto(q, (server, 53))
    r, _ = s.recvfrom(65535)
    return {"rcode": r[3] & 0x0f, "an": struct.unpack(">H", r[6:8])[0], "reply_hex": r.hex(),
            "reply_text": r.decode("latin-1")}


def main():
    try:
        if sys.argv[1] == "http":
            out = http(json.loads(sys.argv[2]))
        else:
            out = dns(sys.argv[2], sys.argv[3])
    except Exception as e:  # a refused or reset connection is an answer too
        out = {"status": 0, "reason": "", "headers": [], "body": "", "error": repr(e)}
    print(json.dumps(out), flush=True)


main()
