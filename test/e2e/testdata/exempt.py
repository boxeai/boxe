"""P1.6 e2e: run in an exempt system pod. DNS and Services must work."""
import socket, sys
api_ip = sys.argv[1]
ok = True
try:
    print("dns", socket.gethostbyname("kubernetes.default.svc.cluster.local"))
except Exception as e:
    print("FAIL dns", e); ok = False
s = socket.socket(); s.settimeout(3)
try:
    s.connect((api_ip, 443)); print("tcp api ok")
except Exception as e:
    print("FAIL tcp api", e); ok = False
print("EXEMPT", "OK" if ok else "FAIL")
