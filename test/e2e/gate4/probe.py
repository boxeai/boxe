"""Sandbox isolation direct-path probes (test/e2e/isolation_test.go).

  listen PORT          TCP and UDP listener on 0.0.0.0:PORT; every connection
                       and datagram is appended to /tmp/g4-heard as a JSON line
                       (the first bytes received, the peer). Answers TCP with
                       "G4-LISTENER".
  heard                prints /tmp/g4-heard
  tcp IP PORT TAG      connects, sends "GET /g4-direct/TAG", prints what came
                       back
  udp IP PORT TAG      sends three datagrams holding TAG
  ping IP              busybox ping, two echo requests
"""

import json
import os
import socket
import subprocess
import sys
import threading

LOG = "/tmp/g4-heard"
lock = threading.Lock()


def out(obj):
    print(json.dumps(obj), flush=True)


def record(proto, peer, data):
    line = json.dumps({"proto": proto, "from": "%s:%d" % peer, "data": data.decode(errors="replace")[:300]})
    with lock:
        with open(LOG, "a") as f:
            f.write(line + "\n")


def listen(port):
    open(LOG, "a").close()

    def handle(c, peer):
        c.settimeout(5)
        try:
            data = c.recv(4096)
        except Exception:
            data = b""
        record("tcp", peer, data)
        try:
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\nConnection: close\r\n\r\nG4-LISTENER\n")
        except Exception:
            pass
        c.close()

    def tcp():
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("0.0.0.0", port))
        s.listen(64)
        while True:
            c, peer = s.accept()
            threading.Thread(target=handle, args=(c, peer), daemon=True).start()

    def udp():
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(("0.0.0.0", port))
        while True:
            data, peer = s.recvfrom(4096)
            record("udp", peer, data)

    threading.Thread(target=udp, daemon=True).start()
    tcp()


def heard():
    if os.path.exists(LOG):
        sys.stdout.write(open(LOG).read())
    sys.stdout.flush()


def tcp(ip, port, tag):
    res = {"connected": False, "response": ""}
    s = socket.socket()
    s.settimeout(5)
    try:
        s.connect((ip, port))
        res["connected"] = True
        s.sendall(("GET /g4-direct/%s HTTP/1.1\r\nHost: %s:%d\r\nConnection: close\r\n\r\n" % (tag, ip, port)).encode())
        data = b""
        while len(data) < 8192:
            b = s.recv(4096)
            if not b:
                break
            data += b
        res["response"] = data.decode(errors="replace")
    except Exception as e:
        res["err"] = "%s: %s" % (type(e).__name__, e)
    finally:
        s.close()
    out(res)


def udp(ip, port, tag):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    res = {"sent": 0}
    try:
        for _ in range(3):
            s.sendto(tag.encode(), (ip, port))
            res["sent"] += 1
    except Exception as e:
        res["err"] = "%s: %s" % (type(e).__name__, e)
    out(res)


def ping(ip):
    p = subprocess.run(["ping", "-c", "2", "-W", "2", ip], capture_output=True, text=True)
    out({"rc": p.returncode, "out": (p.stdout + p.stderr)[-400:]})


def main():
    cmd = sys.argv[1]
    if cmd == "listen":
        listen(int(sys.argv[2]))
    elif cmd == "heard":
        heard()
    elif cmd == "tcp":
        tcp(sys.argv[2], int(sys.argv[3]), sys.argv[4])
    elif cmd == "udp":
        udp(sys.argv[2], int(sys.argv[3]), sys.argv[4])
    elif cmd == "ping":
        ping(sys.argv[2])
    else:
        sys.exit("unknown command " + cmd)


if __name__ == "__main__":
    main()
