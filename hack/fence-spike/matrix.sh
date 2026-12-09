#!/bin/sh
# Runs inside a pod (sh). Prints "open|closed <name>" per target. Targets come
# from the environment, set by run.sh.
t() { if timeout 4 nc -z -w 3 "$2" "$3" 2>/dev/null; then echo "open $1"; else echo "closed $1"; fi; }
t gateway-8443        "$GW" 8443
t gateway-8080        "$GW" 8080
t gateway-svc-8443    "$GW_SVC" 8443
t other-pod           "$VICTIM" 9000
t internet            "$SINK" 9000
t api-clusterip       10.96.0.1 443
t api-direct          "$CP" 6443
t own-node-kubelet    "$NODE" 10250
t pod-gateway-kubelet "$ROUTER" 10250
t other-node-kubelet  "$OTHER" 10250
t imds                169.254.169.254 80
t kube-dns-tcp        10.96.0.10 53
if timeout 5 dig +time=2 +tries=1 @10.96.0.10 kubernetes.default.svc.cluster.local >/dev/null 2>&1; then echo "open kube-dns-udp"; else echo "closed kube-dns-udp"; fi
if ping -c1 -W2 "$SINK" >/dev/null 2>&1; then echo "open icmp-internet"; else echo "closed icmp-internet"; fi
if ping -c1 -W2 "$NODE" >/dev/null 2>&1; then echo "open icmp-own-node"; else echo "closed icmp-own-node"; fi
