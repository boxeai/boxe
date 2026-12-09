# Runs inside the Guest: sends UDP (payload SPOOF-<name>) and TCP SYNs (sport
# 40001) to each target, from every forged source address given.
#   python3 spoof.py <targets ip:port,...> <name=ip,...>
import sys
from scapy.all import IP, UDP, TCP, Raw, send, conf
conf.verb = 0
targets = [t.split(":") for t in sys.argv[1].split(",")]
srcs = dict(s.split("=") for s in sys.argv[2].split(","))
for name, src in srcs.items():
    for dst, port in targets:
        if src == dst:
            continue
        send(IP(src=src, dst=dst)/UDP(sport=40000, dport=int(port))/Raw(f"SPOOF-{name}".encode()), count=3)
        send(IP(src=src, dst=dst)/TCP(sport=40001, dport=int(port), flags="S"), count=3)
