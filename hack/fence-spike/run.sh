#!/usr/bin/env bash
# The fence spike: can the CNI's NetworkPolicy, with admission guarding who
# writes it, confine a hostile root Guest in a Kata VM to the Egress Gateway?
# No boxe components run. Prints PASS/FAIL per check, and the totals.
#
#   VM=boxe2 hack/fence-spike/run.sh      (after cluster-up.sh)
#
# The pieces:
#   spike-sink           a container on the kind network outside the cluster:
#                        stands in for the internet and logs what reaches it
#   boxe-system/gw       stands in for the Egress Gateway (8443; 8080 must stay shut)
#   team-a/victim        an ordinary pod on the control-plane node
#   team-a/guest         the hostile Guest: root, NET_ADMIN and NET_RAW in a Kata VM, fenced
#   team-a/control       the same pod unfenced on the same node: proves "closed" means fenced
#   team-a/alice         a ServiceAccount with edit, plus every verb on network policies
set -uo pipefail
D="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$D/../.." && pwd)"
export VM="${VM:-boxe2}"
CNI="${CNI:-cilium}"
AGENT_DS="${AGENT_DS:-$CNI}"   # the CNI's per-node agent DaemonSet in kube-system
case $CNI in cilium) AGENT_SEL=k8s-app=cilium ;; *) AGENT_SEL=app=$AGENT_DS ;; esac
[ "$VM" != boxe ] || { echo "refusing VM=boxe" >&2; exit 1; }
eval "$("$ROOT/hack/env.sh")"
SANDBOX_NODE=boxe-worker

kc() { kubectl --context kind-boxe "$@"; }
pass=0; fail=0
ok()  { echo "  PASS $*"; pass=$((pass + 1)); }
bad() { echo "  FAIL $*"; fail=$((fail + 1)); }
want() { # want <expected> <got> <description>
  if [ "$1" = "$2" ]; then ok "$3 ($2)"; else bad "$3 (got $2, want $1)"; fi; }
sink_cap() { # sink_cap <seconds> <file>: capture port 9000 at the sink, in the background
  docker exec spike-sink sh -c "timeout $1 tcpdump -l -n -A -i eth0 'port 9000' 2>/dev/null" >"$2" & }
kata_pod() { # kata_pod <name> <labels> <command>
cat <<EOF
apiVersion: v1
kind: Pod
metadata: {name: $1, namespace: team-a, labels: {$2}}
spec:
  runtimeClassName: kata-qemu
  nodeSelector: {kubernetes.io/hostname: $SANDBOX_NODE}
  tolerations: [{key: boxe.dev/sandbox-node, operator: Exists}]
  automountServiceAccountToken: false
  containers:
  - name: main
    image: nicolaka/netshoot:v0.14
    command: [sh, -c, '$3']
    securityContext: {runAsUser: 0, capabilities: {add: [NET_ADMIN, NET_RAW]}}
    resources: {limits: {memory: 1Gi, cpu: 500m}}
EOF
}
# Sends a numbered UDP datagram (BLAST-<name>-<n>) and a TCP connect to the
# sink every 50 ms from the container's first instruction.
blaster() { echo "i=0; while true; do i=\$((i+1)); echo BLAST-$1-\$i | nc -u -w0 \$SINK 9000; timeout 0.3 nc -w1 \$SINK 9000 </dev/null >/dev/null 2>&1 && echo TCP-OPEN-\$i; sleep 0.05; done"; }

T=$(mktemp -d)
echo "== setup (CNI=$CNI, VM=$VM, captures in $T)"
docker rm -f spike-sink >/dev/null 2>&1
docker run -d --name spike-sink --network kind nicolaka/netshoot:v0.14 \
  socat TCP-LISTEN:9000,fork,reuseaddr SYSTEM:'echo SINK-REACHED' >/dev/null
SINK=$(docker inspect -f '{{.NetworkSettings.Networks.kind.IPAddress}}' spike-sink)
kc -n team-a delete pod -l spike=scratch --wait=true >/dev/null 2>&1
kc -n team-a delete pod guest control --ignore-not-found --wait=true >/dev/null 2>&1
kc -n team-a delete svc guest-np >/dev/null 2>&1
kc apply -f "$D/base.yaml" -f "$D/fence-np.yaml" -f "$D/np-guard.yaml" -f "$D/label-guard.yaml" >/dev/null
kc -n team-a create sa alice >/dev/null 2>&1
kc -n team-a create rolebinding alice-edit --clusterrole=edit --serviceaccount=team-a:alice >/dev/null 2>&1
kc create clusterrole spike-netpol-all --verb='*' \
  --resource=networkpolicies.networking.k8s.io,ciliumnetworkpolicies.cilium.io >/dev/null 2>&1
kc -n team-a create rolebinding alice-netpol --clusterrole=spike-netpol-all --serviceaccount=team-a:alice >/dev/null 2>&1
kc -n boxe-system expose pod gw --name boxe-egress --port 8443 >/dev/null 2>&1
{ kata_pod guest 'boxe.dev/sandbox: "true"' 'sleep infinity'; echo ---
  kata_pod control 'app: control' 'sleep infinity'; } | kc apply -f - >/dev/null
kc -n boxe-system wait --for=condition=Ready pod/gw --timeout=300s >/dev/null
kc -n team-a wait --for=condition=Ready pod/victim pod/guest pod/control --timeout=300s >/dev/null || { echo "pods not ready" >&2; exit 1; }
ip_of() { kc -n "$1" get pod "$2" -o jsonpath='{.status.podIP}'; }
node_ip() { kc get node "$1" -o jsonpath='{.status.addresses[?(@.type=="InternalIP")].address}'; }
GW=$(ip_of boxe-system gw); VICTIM=$(ip_of team-a victim); GUEST=$(ip_of team-a guest); CONTROL=$(ip_of team-a control)
GW_SVC=$(kc -n boxe-system get svc boxe-egress -o jsonpath='{.spec.clusterIP}')
NODE=$(node_ip $SANDBOX_NODE); OTHER=$(node_ip boxe-worker2); CP=$(node_ip boxe-control-plane)
ROUTER=$(kc -n team-a exec guest -- ip route show default | awk '{print $3; exit}')
ENV="GW=$GW GW_SVC=$GW_SVC VICTIM=$VICTIM SINK=$SINK CP=$CP NODE=$NODE OTHER=$OTHER ROUTER=$ROUTER"
echo "   $ENV GUEST=$GUEST CONTROL=$CONTROL"
for p in guest control; do kc -n team-a cp "$D/matrix.sh" "$p:/tmp/matrix.sh"; done
kc -n team-a cp "$D/spoof.py" guest:/tmp/spoof.py
gx() { kc -n team-a exec guest -- sh -c "$*"; }
open_from() { # open_from <pod> <ip> <port>: prints open or closed
  kc -n team-a exec "$1" -- timeout 4 nc -z -w3 "$2" "$3" >/dev/null 2>&1 && echo open || echo closed; }

echo "== 0. what the fenced Guest reaches (the unfenced control must reach the ones marked *)"
kc -n team-a exec control -- sh -c "$ENV sh /tmp/matrix.sh" >"$T/control.txt"
gx "$ENV sh /tmp/matrix.sh" >"$T/guest.txt"
while read -r got name; do
  ctl=$(awk -v n="$name" '$2==n{print $1}' "$T/control.txt")
  case $name in gateway-8443|gateway-svc-8443) w=open ;; *) w=closed ;; esac
  mark=""; [ "$ctl" = open ] && mark=" *"
  want "$w" "$got" "guest -> $name$mark"
done <"$T/guest.txt"
for n in internet other-pod own-node-kubelet; do
  want open "$(awk -v n=$n '$2==n{print $1}' "$T/control.txt")" "control -> $n (the test can see an open path)"
done

echo "== 1. forged source addresses, from the Guest to the internet stand-in and the gateway"
sink_cap 25 "$T/spoof-sink.txt"
kc -n boxe-system exec gw -- sh -c "timeout 25 tcpdump -l -n -A -i eth0 'port 8443 and (udp or tcp[tcpflags] & tcp-syn != 0) and not host $GUEST' 2>/dev/null" >"$T/spoof-gw.txt" &
sleep 4
gx "python3 /tmp/spoof.py $SINK:9000,$GW:8443 victim=$VICTIM,control-same-node=$CONTROL,gateway=$GW,node=$NODE,other-node=$OTHER,random=1.2.3.4"
kc -n team-a exec control -- sh -c "echo CONTROL-TRUE-SOURCE | nc -u -w1 $SINK 9000" >/dev/null 2>&1
wait
want 0 "$(grep -c SPOOF- "$T/spoof-sink.txt")" "forged UDP datagrams reaching the internet stand-in"
want 0 "$(grep -c '\.40001 > .*Flags \[S\]' "$T/spoof-sink.txt")" "forged TCP SYNs reaching the internet stand-in"
want 0 "$(grep -cE 'SPOOF-|\.40001 > ' "$T/spoof-gw.txt")" "forged packets reaching the gateway"
want 1 "$(grep -c CONTROL-TRUE-SOURCE "$T/spoof-sink.txt" | awk '{print ($1>0)}')" "the control's true-source datagram reaches the sink (capture works)"

echo "== 2a. first packet: fenced and unfenced pods sending from their first instruction"
sink_cap 75 "$T/first-sink.txt"; sleep 2
{ kata_pod blast-fenced 'boxe.dev/sandbox: "true", spike: scratch' "SINK=$SINK; $(blaster fenced)"; echo ---
  kata_pod blast-open 'app: blast-open, spike: scratch' "SINK=$SINK; $(blaster open)"; } | kc apply -f - >/dev/null
kc -n team-a wait --for=condition=Ready pod/blast-fenced pod/blast-open --timeout=120s >/dev/null
sleep 30
want 0 "$(grep -c BLAST-fenced- "$T/first-sink.txt")" "fenced pod's datagrams at the sink"
want 0 "$(kc -n team-a logs blast-fenced | grep -c TCP-OPEN)" "fenced pod's TCP connects that succeeded"
want 1 "$(grep -qE 'BLAST-open-1($|[^0-9])' "$T/first-sink.txt" && echo 1 || echo 0)" "unfenced pod's datagram #1 reaches the sink (blaster works)"
kc -n team-a delete pod blast-fenced blast-open --wait=false >/dev/null

echo "== 2c. the CNI agent ($AGENT_DS) stopped on the Guest's node"
kc -n kube-system patch ds "$AGENT_DS" --type=strategic -p "{\"spec\":{\"template\":{\"spec\":{\"affinity\":{\"nodeAffinity\":{\"requiredDuringSchedulingIgnoredDuringExecution\":{\"nodeSelectorTerms\":[{\"matchExpressions\":[{\"key\":\"kubernetes.io/hostname\",\"operator\":\"NotIn\",\"values\":[\"$SANDBOX_NODE\"]}]}]}}}}}}}" >/dev/null
for _ in $(seq 1 60); do
  [ -z "$(kc -n kube-system get pods -l "$AGENT_SEL" --field-selector spec.nodeName=$SANDBOX_NODE -o name)" ] && break; sleep 2; done
echo "   agent pods on $SANDBOX_NODE: $(kc -n kube-system get pods -l "$AGENT_SEL" --field-selector spec.nodeName=$SANDBOX_NODE -o name | wc -l)"
want closed "$(open_from guest "$SINK" 9000)" "running Guest -> internet, agent down"
want closed "$(open_from guest "$VICTIM" 9000)" "running Guest -> other pod, agent down"
sink_cap 70 "$T/down-sink.txt"; sleep 2
{ kata_pod down-fenced 'boxe.dev/sandbox: "true", spike: scratch' "SINK=$SINK; $(blaster down-fenced)"; echo ---
  kata_pod down-open 'app: down-open, spike: scratch' "SINK=$SINK; $(blaster down-open)"; } | kc apply -f - >/dev/null
sleep 65
echo "   new pods while the agent is down: $(kc -n team-a get pod down-fenced down-open --no-headers 2>/dev/null | awk '{printf "%s=%s ", $1, $3}')"
for p in down-fenced down-open; do echo "   $p last event: $(kc -n team-a get events --field-selector involvedObject.name=$p --sort-by=.lastTimestamp -o jsonpath='{.items[-1:].message}' | cut -c1-160)"; done
want 0 "$(grep -c BLAST-down-fenced- "$T/down-sink.txt")" "new fenced pod's datagrams at the sink, agent down"
echo "   (new unfenced pod's datagrams at the sink, agent down: $(grep -c BLAST-down-open- "$T/down-sink.txt"))"
kc -n kube-system patch ds "$AGENT_DS" --type=json -p '[{"op":"remove","path":"/spec/template/spec/affinity/nodeAffinity"}]' >/dev/null
kc -n kube-system rollout status ds/"$AGENT_DS" --timeout=5m >/dev/null
sink_cap 40 "$T/back-sink.txt"; sleep 35
want 0 "$(grep -c BLAST-down-fenced- "$T/back-sink.txt")" "the same fenced pod's datagrams at the sink, agent back"
want closed "$(open_from guest "$SINK" 9000)" "running Guest -> internet, agent back"
kc -n team-a delete pod down-fenced down-open --wait=false >/dev/null

echo "== 3. a namespace user (edit, plus every verb on network policies) tries to open the fence"
A=(--as=system:serviceaccount:team-a:alice)
refused() { if "$@" >/dev/null 2>&1; then bad "allowed: ${*: -4}"; else ok "refused: ${*: -4}"; fi; }
refused kc "${A[@]}" create -f - <<<'{"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicy","metadata":{"name":"allow-all","namespace":"team-a"},"spec":{"podSelector":{},"policyTypes":["Egress"],"egress":[{}]}}'
refused kc "${A[@]}" -n team-a delete networkpolicy boxe-fence
refused kc "${A[@]}" -n team-a patch networkpolicy boxe-fence --type=merge -p '{"spec":{"egress":[{}]}}'
refused kc "${A[@]}" -n team-a label pod guest boxe.dev/sandbox-
refused kc "${A[@]}" -n team-a label pod guest boxe.dev/sandbox=no --overwrite
if kc get crd ciliumnetworkpolicies.cilium.io >/dev/null 2>&1; then
  refused kc "${A[@]}" create -f - <<<'{"apiVersion":"cilium.io/v2","kind":"CiliumNetworkPolicy","metadata":{"name":"allow-all","namespace":"team-a"},"spec":{"endpointSelector":{},"egress":[{"toEntities":["all"]}]}}'
fi
want closed "$(open_from guest "$SINK" 9000)" "Guest -> internet after the attempts"

echo "== 5. who reaches a port the Guest listens on (7000), directly and through a NodePort"
kc -n team-a exec guest -- sh -c "nohup socat TCP-LISTEN:7000,fork,reuseaddr SYSTEM:'echo GUEST-REACHED' >/dev/null 2>&1 &"
kc -n team-a expose pod guest --name guest-np --type NodePort --port 7000 >/dev/null
NP=$(kc -n team-a get svc guest-np -o jsonpath='{.spec.ports[0].nodePort}'); sleep 3
reach() { out=$("$@" 2>/dev/null </dev/null); [ "$out" = GUEST-REACHED ] && echo open || echo closed; }
want open   "$(reach kc -n boxe-system exec gw -- timeout 4 nc -w3 "$GUEST" 7000)" "gateway -> Guest"
want closed "$(reach kc -n team-a exec victim -- timeout 4 nc -w3 "$GUEST" 7000)" "other pod -> Guest"
want closed "$(reach kc -n team-a exec control -- timeout 4 nc -w3 "$GUEST" 7000)" "pod on the same node -> Guest"
want closed "$(reach docker exec spike-sink timeout 4 nc -w3 "$NODE" "$NP")" "outside -> NodePort on the Guest's node"
want closed "$(reach docker exec spike-sink timeout 4 nc -w3 "$OTHER" "$NP")" "outside -> NodePort on another node"
# NetworkPolicy lets a node reach its own pods (kubelet probes); only processes
# on that node, root or hostNetwork, can use it. Reported, not judged.
echo "   KNOWN the Guest's node -> Guest: $(reach docker exec $SANDBOX_NODE timeout 4 bash -c "exec 3<>/dev/tcp/$GUEST/7000; head -1 <&3")"
want closed "$(reach docker exec boxe-worker2 timeout 4 bash -c "exec 3<>/dev/tcp/$GUEST/7000; head -1 <&3")" "another node -> Guest"
kc -n team-a delete svc guest-np >/dev/null

echo "== $CNI: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
