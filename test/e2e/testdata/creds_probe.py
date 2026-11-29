"""P2.4 e2e: one HTTP/1.1 request from inside a Sandbox, printing one JSON
line with the status, boxe-deny-reason, every response header and the body,
so the test can show nothing the Guest receives holds a secret. The Tunnel
carries every TCP connection to the gateway, which dials by name, so the
probe dials a TEST-NET address.

Usage:
  python3 creds_probe.py MODE HOST PORT METHOD TARGET ["Name: value" ...]

MODE is http (cleartext), tls (TLS verified against the MITM root) or pass
(TLS not verified: a passthrough host's own certificate). Header arguments
are sent in order, so a name given twice is sent twice.
"""
import json, socket, ssl, sys

DIAL = "203.0.113.10"
MITM = "/trust/mitm.pem"

def main():
    mode, host, port, method, target = sys.argv[1:6]
    extra = sys.argv[6:]
    try:
        raw = socket.create_connection((DIAL, int(port)), timeout=20)
        s = raw
        if mode == "tls":
            ctx = ssl.create_default_context(cafile=MITM)
            ctx.set_alpn_protocols(["http/1.1"])
            s = ctx.wrap_socket(raw, server_hostname=host)
        elif mode == "pass":
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            s = ctx.wrap_socket(raw, server_hostname=host)
        body = b"{}" if method in ("POST", "PUT", "PATCH") else b""
        req = method.encode() + b" " + target.encode() + b" HTTP/1.1\r\nHost: " + host.encode() + b"\r\n"
        for h in extra:
            req += h.encode() + b"\r\n"
        req += b"User-Agent: boxe-e2e\r\nConnection: close\r\nContent-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body
        s.sendall(req)
        f = s.makefile("rb")
        status = f.readline().decode(errors="replace").split()
        code = int(status[1]) if len(status) > 1 else 0
        reason, length, headers = "", None, []
        while True:
            line = f.readline()
            if line in (b"\r\n", b"\n", b""):
                break
            k, _, v = line.decode(errors="replace").partition(":")
            k, v = k.strip().lower(), v.strip()
            headers.append([k, v])
            if k == "boxe-deny-reason":
                reason = v
            elif k == "content-length":
                length = int(v)
        data = b""
        if method != "HEAD":
            data = f.read(length) if length is not None else f.read()
        print(json.dumps({"status": code, "reason": reason, "headers": headers, "body": data[:4096].decode(errors="replace")}), flush=True)
    except Exception as e:  # a closed connection is an answer too
        print(json.dumps({"status": 0, "reason": "", "headers": [], "body": "", "error": repr(e)}), flush=True)

main()
