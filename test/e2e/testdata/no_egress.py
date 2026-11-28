"""P1.6 e2e: run in a pod that must have no connectivity at all (an
unregistered pod, an unclaimed warm-pool Sandbox). Every probe must time out:
no listener answers, no RST, no DNS reply. Prints PASS/FAIL per probe.

Usage: python3 no_egress.py API_SERVICE_IP DNS_SERVICE_IP
"""
import socket, struct, sys

api_ip, dns_ip = sys.argv[1:3]
results = []

def report(ok, name, detail):
    results.append(ok)
    print(f"{'PASS' if ok else 'FAIL'} {name}: {detail}", flush=True)

def tcp(name, host, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM); s.settimeout(3)
    try:
        s.connect((host, port))
        report(False, name, "connected")
    except socket.timeout:
        report(True, name, "timed out (dropped)")
    except Exception as e:
        report(False, name, f"{e} (expected a silent drop)")
    finally:
        s.close()

def dns(name, server):
    q = struct.pack(">HHHHHH", 0x4242, 0x0100, 1, 0, 0, 0) + b"\x07example\x03com\x00" + struct.pack(">HH", 1, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3)
    try:
        s.sendto(q, (server, 53)); s.recvfrom(512)
        report(False, name, "got a DNS answer")
    except socket.timeout:
        report(True, name, "no answer (dropped)")

tcp("tcp-internet", "1.1.1.1", 443)
tcp("tcp-kubernetes-api-service", api_ip, 443)
dns("dns-cluster", dns_ip)
dns("dns-external", "8.8.8.8")
print(f"SUMMARY {sum(results)}/{len(results)} passed", flush=True)
