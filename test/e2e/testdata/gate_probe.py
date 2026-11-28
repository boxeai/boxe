"""P1.G e2e: one egress attempt from inside a Guest or a nested container,
printed as one JSON line. Uses the system resolver (so the DNS relay
decides) and the default trust store (SSL_CERT_FILE: the Guest's joined
bundle, or the one boxe-runc gives nested containers).

Usage:
  python3 gate_probe.py get HOST PATH          resolve HOST, TLS with server name HOST, GET PATH
  python3 gate_probe.py getat IP HOST PATH     the same, dialling IP without resolving
  python3 gate_probe.py dns HOST               resolve only
"""
import json, socket, ssl, sys

def out(d):
    print(json.dumps(d), flush=True)

def name(x509name):
    return ", ".join("%s=%s" % kv for rdn in x509name for kv in rdn)

def resolve(host):
    return sorted({a[4][0] for a in socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM)})

def get(ip, host, path, res):
    try:
        raw = socket.create_connection((ip, 443), timeout=15)
    except Exception as e:
        res["connect_error"] = str(e)
        return out(res)
    try:
        ctx = ssl.create_default_context()
        ctx.set_alpn_protocols(["http/1.1"])
        s = ctx.wrap_socket(raw, server_hostname=host)
    except Exception as e:
        res["tls_error"] = "%s: %s" % (type(e).__name__, e)
        return out(res)
    cert = s.getpeercert()
    res["issuer"] = name(cert.get("issuer", ()))
    res["subject"] = name(cert.get("subject", ()))
    s.sendall(("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: boxe-gate\r\nConnection: close\r\n\r\n" % (path, host)).encode())
    f = s.makefile("rb")
    status = f.readline().decode(errors="replace").split()
    res["status"] = int(status[1]) if len(status) > 1 else 0
    while True:
        line = f.readline()
        if line in (b"\r\n", b"\n", b""):
            break
        k, _, v = line.decode(errors="replace").partition(":")
        if k.strip().lower() == "boxe-deny-reason":
            res["deny_reason"] = v.strip()
        if k.strip().lower() == "server":
            res["server"] = v.strip()
    body = f.read(200000).decode(errors="replace")
    i = body.find("<title>")
    if i >= 0:
        res["title"] = body[i + 7:body.find("</title>", i)]
    elif res["status"] >= 400:
        res["body"] = body[:120]
    s.close()
    out(res)

op = sys.argv[1]
if op == "dns":
    host = sys.argv[2]
    try:
        out({"op": op, "host": host, "addrs": resolve(host)})
    except Exception as e:
        out({"op": op, "host": host, "dns_error": str(e)})
elif op == "get":
    host, path = sys.argv[2], sys.argv[3]
    res = {"op": op, "host": host, "path": path}
    try:
        res["addrs"] = resolve(host)
    except Exception as e:
        res["dns_error"] = str(e)
        out(res)
        sys.exit(0)
    get(res["addrs"][0], host, path, res)
elif op == "getat":
    ip, host, path = sys.argv[2], sys.argv[3], sys.argv[4]
    get(ip, host, path, {"op": op, "ip": ip, "host": host, "path": path})
else:
    sys.exit("unknown op " + op)
