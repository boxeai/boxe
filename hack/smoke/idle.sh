#!/usr/bin/env bash
# Idle check: open one inspected TLS connection to example.com from a Guest,
# send a request, leave the connection idle for IDLE seconds (default 360, past
# Envoy's 5-minute default), then send a second request on the same connection.
# Passes if the second request is answered on the same connection.
set -euo pipefail
IDLE="${IDLE:-360}"
kubectl --context kind-boxe apply -f "$(dirname "$0")/idle.yaml" >/dev/null
kubectl --context kind-boxe -n boxe-smoke wait --for=jsonpath='{.status.phase}'=Ready sandboxes.boxe.boxeai.github.io/idle --timeout=180s >/dev/null
kubectl --context kind-boxe -n boxe-smoke exec idle -- python3 -c "
import socket, ssl, time, sys
ctx = ssl.create_default_context(cafile='/etc/boxe/trust/boxe-mitm.pem')
s = ctx.wrap_socket(socket.create_connection(('example.com', 443), timeout=15), server_hostname='example.com')
def req():
    s.sendall(b'GET / HTTP/1.1\r\nHost: example.com\r\nConnection: keep-alive\r\n\r\n')
    data = b''
    while b'</html>' not in data:
        chunk = s.recv(65536)
        if not chunk:
            raise SystemExit('connection closed by the gateway')
        data += chunk
    return data.split(b'\r\n', 1)[0].decode()
print('first request:', req(), flush=True)
t0 = time.time()
time.sleep($IDLE)
try:
    print('after %ds idle, same connection:' % (time.time() - t0), req(), flush=True)
    print('PASS')
except Exception as e:
    print('after %ds idle: FAIL (%s)' % (time.time() - t0, e)); sys.exit(1)
"
