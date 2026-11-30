"""P5.9 e2e (TestCredentialURIs): the upstream. Plain HTTP on 8080; one JSON
line per request on stdout with the method, path, Host and, for each
credential header, the SHA-256 of every value it received (never a value).
A Bearer token in x-caller is verified as a relying party of the boxe
issuer would (docs/dev/contracts/sandbox-token.md, Verifying): the discovery
document and JWKS over HTTPS against the issuer CA, RS256 with the key its
kid names, iss, aud, nbf and exp. The line gives the outcome and the
claims sub and sandbox.boxe.dev, never the token.

Usage: python3 origin.py ISSUER AUDIENCE ISSUER_CA_FILE
"""
import base64, hashlib, http.server, json, ssl, sys, time, urllib.request

ISSUER, AUDIENCE, CA = sys.argv[1:4]
HEADERS = ("authorization", "x-api-key", "x-caller")
DIGEST_INFO = bytes.fromhex("3031300d060960864801650304020105000420")


def b64(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def fetch(url):
    ctx = ssl.create_default_context(cafile=CA)
    with urllib.request.urlopen(url, context=ctx, timeout=10) as r:
        return json.load(r)


def verify(token):
    try:
        h, p, s = token.split(".")
        header, claims, sig = json.loads(b64(h)), json.loads(b64(p)), b64(s)
        if header.get("alg") != "RS256":
            return {"ok": False, "error": "alg " + str(header.get("alg"))}
        conf = fetch(ISSUER + "/.well-known/openid-configuration")
        if conf.get("issuer") != ISSUER:
            return {"ok": False, "error": "issuer of the discovery document"}
        key = next((k for k in fetch(conf["jwks_uri"])["keys"] if k.get("kid") == header.get("kid")), None)
        if key is None:
            return {"ok": False, "error": "no JWKS key for kid"}
        n, e = int.from_bytes(b64(key["n"]), "big"), int.from_bytes(b64(key["e"]), "big")
        k = (n.bit_length() + 7) // 8
        em = pow(int.from_bytes(sig, "big"), e, n).to_bytes(k, "big")
        want = DIGEST_INFO + hashlib.sha256((h + "." + p).encode()).digest()
        if em != b"\x00\x01" + b"\xff" * (k - len(want) - 3) + b"\x00" + want:
            return {"ok": False, "error": "signature"}
        now = time.time()
        if claims.get("iss") != ISSUER:
            return {"ok": False, "error": "iss"}
        if claims.get("aud") != AUDIENCE:
            return {"ok": False, "error": "aud " + str(claims.get("aud"))}
        if not (claims.get("nbf", 0) <= now < claims.get("exp", 0)):
            return {"ok": False, "error": "lifetime"}
        return {"ok": True, "sub": claims.get("sub"), "sandbox": claims.get("sandbox.boxe.dev"),
                "lifetime": claims["exp"] - claims["iat"]}
    except Exception as ex:
        return {"ok": False, "error": repr(ex)[:200]}


class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def answer(self):
        seen = {k: [hashlib.sha256(v.encode()).hexdigest() for v in (self.headers.get_all(k) or [])] for k in HEADERS}
        line = {"origin": True, "method": self.command, "path": self.path, "host": self.headers.get("Host"), "sha256": seen}
        caller = self.headers.get("x-caller") or ""
        if caller.startswith("Bearer "):
            line["jwt"] = verify(caller[len("Bearer "):])
        print(json.dumps(line), flush=True)
        n = int(self.headers.get("Content-Length") or 0)
        if n:
            self.rfile.read(n)
        b = b"BOXE-CURI-ORIGIN\n"
        self.send_response(200)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(b)

    do_GET = do_HEAD = do_POST = do_PUT = answer

    def log_message(self, *a):
        pass


http.server.ThreadingHTTPServer(("", 8080), H).serve_forever()
