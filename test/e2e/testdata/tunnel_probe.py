"""Tunnel e2e probe: run inside a Guest (or a container nested in it).

Usage: python3 tunnel_probe.py DST [DST ...]
DST is IP:PORT, optionally followed by ":echo" to send a message and expect it
back (the test gateway's echo port) instead of reading the gateway's first
line. Prints one JSON line per DST: the bytes received, whether the
connection was reset, and any other error.
"""
import errno, json, socket, sys

def probe(spec):
    parts = spec.split(":")
    host, port, mode = parts[0], int(parts[1]), (parts[2] if len(parts) > 2 else "line")
    out = {"dst": f"{host}:{port}", "mode": mode, "data": "", "reset": False, "error": ""}
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(8)
    connected = False
    try:
        s.connect((host, port))
        connected = True
        if mode == "echo":
            msg = b"echo-" + spec.encode()
            s.sendall(msg)
            got = b""
            while len(got) < len(msg):
                b = s.recv(4096)
                if not b:
                    break
                got += b
            out["data"] = got.decode(errors="replace")
        else:
            buf = b""
            while b"\n" not in buf:
                b = s.recv(4096)
                if not b:
                    break
                buf += b
            out["data"] = buf.decode(errors="replace").strip()
            # Then end our side and wait for the stream's end: END_STREAM
            # arrives as EOF, a reset as ConnectionResetError.
            s.shutdown(socket.SHUT_WR)
            if s.recv(4096) == b"":
                out["eof"] = True
    except ConnectionResetError as e:
        out["reset"] = True
        out["error"] = str(e)
    except OSError as e:
        # A connected socket the peer reset reports ENOTCONN to shutdown().
        out["reset"] = e.errno == errno.ENOTCONN and connected
        out["error"] = f"{type(e).__name__}: {e}"
    except Exception as e:
        out["error"] = f"{type(e).__name__}: {e}"
    finally:
        s.close()
    print(json.dumps(out), flush=True)

for spec in sys.argv[1:]:
    probe(spec)
