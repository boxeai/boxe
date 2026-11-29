"""P5.1 threat matrix (test/e2e/threat_test.go): an upstream behind an allowed
credential rule whose /echo route reflects the request headers, the residual
risk of architecture section 11 (D59).

  GET /ok      200 "TM-OK", reflects nothing
  any /echo*   200, the body is the request line and every header as received
  TRACE *      200, the request echoed back (what TRACE is for)
  anything     else 404

One JSON line per request on stdout: method, path, host, and whether the
x-api-key it carried is the real secret (from $TM_SECRET) or not. The value
itself is never printed.
"""

import http.server
import json
import os

SECRET = os.environ["TM_SECRET"]


class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def answer(self):
        keys = self.headers.get_all("x-api-key") or []
        print(json.dumps({"method": self.command, "path": self.path, "host": self.headers.get("Host"),
                          "x_api_key": ["real" if k == SECRET else "other" for k in keys]}), flush=True)
        n = int(self.headers.get("Content-Length") or 0)
        if n:
            self.rfile.read(n)
        if self.command == "TRACE" or self.path.startswith("/echo"):
            body = ("%s %s %s\r\n" % (self.command, self.path, self.request_version) + str(self.headers)).encode()
            code = 200
        elif self.path == "/ok":
            body, code = b"TM-OK\n", 200
        else:
            body, code = b"not found\n", 404
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    do_GET = do_HEAD = do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = do_TRACE = do_CONNECT = answer

    def log_message(self, *a):
        pass


http.server.ThreadingHTTPServer(("", 8080), H).serve_forever()
