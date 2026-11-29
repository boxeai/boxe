# The Guest's HTTP server for test/e2e/ingress_test.go: answers every GET
# with the request it received (headers in order, as the Guest saw them),
# the Sandbox's hostname, and, for /hold?s=N, only after N seconds.
import http.server
import json
import socket
import time
import urllib.parse


class Echo(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        if u.path == "/hold":
            q = urllib.parse.parse_qs(u.query)
            time.sleep(min(float(q.get("s", ["5"])[0]), 120))
        body = json.dumps({
            "path": self.path,
            "hostname": socket.gethostname(),
            "peer": self.client_address[0],
            "headers": [[k.lower(), v] for k, v in self.headers.items()],
        }).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        pass


http.server.ThreadingHTTPServer(("0.0.0.0", 8080), Echo).serve_forever()
