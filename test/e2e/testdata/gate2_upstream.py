"""P2.G e2e (test/e2e/gate2_test.go): the test upstreams on the control plane.

  python3 gate2_upstream.py api
      TLS on 8443, the credential's upstream, for every model and Git host:
      - POST /v1/messages: a model API. Requires x-api-key or
        "Authorization: Bearer" equal to the real key (/secrets/model/api-key)
        and answers 401 otherwise. With ?redirect=URL it answers 307 to URL
        once authenticated.
      - /<repo>.git/...: Git smart HTTP (upload-pack and receive-pack in
        stateless-RPC mode, as git http-backend runs them; pushes accepted). Requires "Authorization: Bearer" equal to the real token
        (/secrets/git/token) and answers 401 otherwise.
      - /debug/echo...: echoes every request header and the body back, the
        "echoing upstream" a policy's routes must keep the Guest away from.
      Logs one JSON line per request: method, path, Host and, per credential
      header, "real" when it carried the real value (never the value), the
      value itself when it is a Placeholder ("placeholder-..."), or a hash.

  python3 gate2_upstream.py echo
      Another allowed host: TLS on 8443 and cleartext on 8080. Every method
      (TRACE too) on every path answers 200 with the request line, every
      header and the body; /redirect?to=URL answers 307 to URL. Logs each
      request with its headers verbatim: they are what the Guest sent, so the
      test's secret scan reads this log as well.
"""
import gzip, hashlib, http.server, json, os, ssl, subprocess, sys, threading, urllib.parse

ROLE = sys.argv[1]
GIT_ROOT = "/srv/git"


def secret(path):
    try:
        return open(path).read()
    except OSError:
        return None


def read_body(h):
    if "chunked" in (h.headers.get("Transfer-Encoding") or "").lower():
        out = b""
        while True:
            size = int(h.rfile.readline().split(b";")[0].strip() or b"0", 16)
            if size == 0:
                while h.rfile.readline() not in (b"\r\n", b"\n", b""):
                    pass
                return out
            out += h.rfile.read(size)
            h.rfile.readline()
    n = int(h.headers.get("Content-Length") or 0)
    return h.rfile.read(n) if n else b""


def seen(value, *reals):
    if value is None:
        return None
    if any(r and r in value for r in reals):
        return "real"
    if value.startswith("placeholder-") or " placeholder-" in value:
        return value
    return "sha256:" + hashlib.sha256(value.encode()).hexdigest()[:16]


def handler(port):
    class H(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def send(self, code, body, ctype="application/json", extra=()):
            if isinstance(body, str):
                body = body.encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            for k, v in extra:
                self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def echo(self, body):
            doc = {"echo": ROLE, "port": port, "requestline": self.requestline,
                   "headers": [[k, v] for k, v in self.headers.items()],
                   "body": body.decode(errors="replace")}
            self.send(200, json.dumps(doc) + "\n")

        def handle_api(self):
            body = read_body(self)
            u = urllib.parse.urlsplit(self.path)
            key, tok = secret("/secrets/model/api-key"), secret("/secrets/git/token")
            auth, xkey = self.headers.get("Authorization"), self.headers.get("x-api-key")
            print(json.dumps({"upstream": "api", "port": port, "method": self.command, "path": u.path,
                              "query": u.query, "host": self.headers.get("Host"),
                              "authorization": seen(auth, key, tok),
                              "x-api-key": seen(xkey, key)}), flush=True)
            if u.path.startswith("/debug/echo"):
                return self.echo(body)
            if u.path.startswith("/v1/"):
                ok = key is not None and (xkey == key or auth == "Bearer " + key)
                if not ok:
                    return self.send(401, '{"type":"error","error":{"type":"authentication_error","message":"invalid x-api-key"}}\n')
                if self.command != "POST" or u.path != "/v1/messages":
                    return self.send(404, '{"type":"error","error":{"type":"not_found_error"}}\n')
                q = urllib.parse.parse_qs(u.query)
                if "redirect" in q:
                    return self.send(307, "", extra=[("Location", q["redirect"][0])])
                return self.send(200, json.dumps({"type": "message", "role": "assistant", "model": "boxe-gate2",
                                                  "content": [{"type": "text", "text": "BOXE-GATE2-MODEL-OK"}]}) + "\n")
            if ".git/" in u.path:
                if tok is None or auth != "Bearer " + tok:
                    return self.send(401, "unauthorized\n", "text/plain", [("WWW-Authenticate", 'Basic realm="gate2"')])
                return self.git(u, body)
            return self.send(404, "not found\n", "text/plain")

        def git(self, u, body):
            # Smart HTTP, as git http-backend does it (the image's git has no
            # http-backend): upload-pack and receive-pack in stateless-RPC
            # mode. The server accepts pushes; only the gateway refuses them.
            repo, _, rest = u.path.lstrip("/").partition("/")
            path = f"{GIT_ROOT}/{repo}"
            q = urllib.parse.parse_qs(u.query)
            env = dict(os.environ)
            if self.headers.get("Git-Protocol"):
                env["GIT_PROTOCOL"] = self.headers["Git-Protocol"]
            if not repo.endswith(".git") or not os.path.isdir(path):
                return self.send(404, "no such repository\n", "text/plain")
            if self.command == "GET" and rest == "info/refs" and q.get("service", [""])[0] in ("git-upload-pack", "git-receive-pack"):
                svc = q["service"][0]
                out = subprocess.run(["git", svc[4:], "--stateless-rpc", "--advertise-refs", path], env=env, capture_output=True).stdout
                if "version=2" not in env.get("GIT_PROTOCOL", "") or svc == "git-receive-pack":
                    line = f"# service={svc}\n".encode()
                    out = b"%04x" % (len(line) + 4) + line + b"0000" + out
                return self.send(200, out, f"application/x-{svc}-advertisement", [("Cache-Control", "no-cache")])
            if self.command == "POST" and rest in ("git-upload-pack", "git-receive-pack"):
                if (self.headers.get("Content-Encoding") or "").lower() == "gzip":
                    body = gzip.decompress(body)
                out = subprocess.run(["git", rest[4:], "--stateless-rpc", path], input=body, env=env, capture_output=True).stdout
                return self.send(200, out, f"application/x-{rest}-result", [("Cache-Control", "no-cache")])
            return self.send(404, "not found\n", "text/plain")

        def handle_echo(self):
            body = read_body(self)
            u = urllib.parse.urlsplit(self.path)
            print(json.dumps({"upstream": "echo", "port": port, "method": self.command, "path": u.path,
                              "host": self.headers.get("Host"), "headers": [[k, v] for k, v in self.headers.items()]}), flush=True)
            q = urllib.parse.parse_qs(u.query)
            if u.path == "/redirect" and "to" in q:
                return self.send(307, "", extra=[("Location", q["to"][0])])
            if self.command == "TRACE":
                return self.send(200, self.requestline + "\r\n" + str(self.headers), "message/http")
            return self.echo(body)

        def answer(self):
            (self.handle_api if ROLE == "api" else self.handle_echo)()

        do_GET = do_HEAD = do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = do_TRACE = answer

        def log_message(self, *a):
            pass
    return H


def init_git():
    for repo in ("repo", "control"):
        bare = f"{GIT_ROOT}/{repo}.git"
        if os.path.exists(bare):
            continue
        work = f"/tmp/seed-{repo}"
        g = ["git", "-c", "user.name=gate2", "-c", "user.email=gate2@boxe.invalid", "-c", "init.defaultBranch=main"]
        subprocess.run(g + ["init", "-q", "--bare", bare], check=True)
        subprocess.run(g + ["init", "-q", work], check=True)
        open(f"{work}/README", "w").write(f"BOXE-GATE2-REPO {repo}\n")
        subprocess.run(g + ["-C", work, "add", "README"], check=True)
        subprocess.run(g + ["-C", work, "commit", "-q", "-m", "seed"], check=True)
        subprocess.run(g + ["-C", work, "push", "-q", bare, "HEAD:main"], check=True)


def serve(port, tls):
    srv = http.server.ThreadingHTTPServer(("", port), handler(port))
    if tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain("/tls/tls.crt", "/tls/tls.key")
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    srv.serve_forever()


if ROLE == "api":
    init_git()
else:
    threading.Thread(target=serve, args=(8080, False), daemon=True).start()
serve(8443, True)
