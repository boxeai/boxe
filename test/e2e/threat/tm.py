"""P5.1 threat matrix Guest probes (test/e2e/threat_test.go). The TCP, UDP,
ping and listener probes are test/e2e/gate4/probe.py's.

  http HOST PORT METHOD TARGET [NAME:VALUE...]
        one raw HTTP/1.1 request to HOST:PORT (resolved by the Guest's own
        resolver, so through the DNS relay), prints {"status", "raw"} as JSON
  creds
        what Kubernetes credentials the Guest can find: service account
        token files, kubeconfigs, and environment variables naming a token
        or kubeconfig; prints them as JSON (paths and names, never contents)
"""

import glob
import json
import os
import socket
import sys


def http(host, port, method, target, headers):
    res = {"status": 0, "raw": ""}
    try:
        s = socket.create_connection((host, int(port)), timeout=10)
    except Exception as e:
        res["err"] = "%s: %s" % (type(e).__name__, e)
        print(json.dumps(res))
        return
    req = "%s %s HTTP/1.1\r\nHost: %s\r\n" % (method, target, host if method != "CONNECT" else target)
    for h in headers:
        req += h.replace(":", ": ", 1) + "\r\n"
    req += "Connection: close\r\n\r\n"
    data = b""
    try:
        s.sendall(req.encode())
        while len(data) < 65536:
            b = s.recv(4096)
            if not b:
                break
            data += b
    except Exception as e:
        res["err"] = "%s: %s" % (type(e).__name__, e)
    s.close()
    raw = data.decode(errors="replace")
    res["raw"] = raw
    try:
        res["status"] = int(raw.split(" ", 2)[1])
    except Exception:
        pass
    print(json.dumps(res))


def creds():
    found = {"files": [], "env": []}
    pats = ["/var/run/secrets/**", "/run/secrets/**", "/root/.kube/**", "/etc/kubernetes/**", "/home/*/.kube/**"]
    for p in pats:
        for f in glob.glob(p, recursive=True):
            if os.path.isfile(f):
                found["files"].append(f)
    for k in os.environ:
        if k in ("KUBECONFIG",) or "TOKEN" in k.upper():
            found["env"].append(k)
    print(json.dumps(found))


def main():
    cmd = sys.argv[1]
    if cmd == "http":
        http(sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5], sys.argv[6:])
    elif cmd == "creds":
        creds()
    else:
        sys.exit("unknown command " + cmd)


if __name__ == "__main__":
    main()
