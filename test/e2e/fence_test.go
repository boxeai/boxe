//go:build e2e

// End-to-end: the Cilium NetworkPolicy fence and its admission guards, proven
// from inside a hostile root Kata Guest with boxe-node's rule set completely
// off on the Guest's node.
//
// Proves:
//   - boxe-controller writes NetworkPolicy boxe-fence into Team namespaces
//     (boxe.dev/team=true) and marks them boxe.dev/fenced=true;
//   - admission refuses Sandbox pods in unfenced namespaces, refuses forging
//     or removing boxe.dev/fenced on namespaces or pods, stamps
//     boxe.dev/fenced=true at pod creation, and refuses NetworkPolicy and
//     CiliumNetworkPolicy writes by Team members even with full RBAC;
//   - with boxe-node off boxe-worker and table inet boxe deleted there (no
//     nftables rules and no TCX head programs), Cilium's fence alone holds:
//   - the Guest reaches boxe-egress:8443 by pod IP and ClusterIP Service
//     (proving socketLB.hostNamespaceOnly=true);
//   - the Guest reaches nothing else: boxe-egress's other ports, other pods,
//     other nodes, the internet (TCP, UDP, ICMP), IMDS, the kubelet, the
//     Kubernetes API, or CoreDNS (TCP and UDP);
//   - forged source IP packets (NET_RAW) reach nothing;
//   - a freshly created Sandbox pod is fenced from its first packet;
//   - other pods and NodePorts cannot reach a port the Guest listens on,
//     while boxe-ingress can.
//
// Disruptive: removes boxe-node from boxe-worker and deletes table inet boxe
// there for the duration of the test, restoring both in t.Cleanup.
package e2e

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	fenceNS       = "boxe-e2e-fence"
	fenceUnfenced = "boxe-e2e-fence-unfenced"
)

// e2eCreateTeamNS creates ns (idempotently), labels it boxe.dev/team=true,
// and waits until boxe-controller has written NetworkPolicy boxe-fence and
// marked it boxe.dev/fenced=true.
func e2eCreateTeamNS(t *testing.T, ns string) {
	t.Helper()
	_, _ = dlTry("create", "namespace", ns)
	e2eFenceNS(t, ns)
}

// e2eFenceNS labels ns as a Team namespace (boxe.dev/team=true) and waits
// until boxe-controller has written NetworkPolicy boxe-fence and marked the
// namespace boxe.dev/fenced=true.
func e2eFenceNS(t *testing.T, ns string) {
	t.Helper()
	dlKubectl(t, "label", "namespace", ns, "boxe.dev/team=true", "--overwrite")
	e2eWaitFenced(t, ns)
}

// e2eWaitFenced waits until namespace ns carries boxe.dev/fenced=true and
// NetworkPolicy boxe-fence exists.
func e2eWaitFenced(t *testing.T, ns string) {
	t.Helper()
	dlEventually(t, time.Minute, "namespace "+ns+" fenced by boxe-controller", func() (bool, string) {
		lbl, _ := dlTry("get", "namespace", ns, "-o", `jsonpath={.metadata.labels.boxe\.dev/fenced}`)
		if strings.TrimSpace(lbl) != "true" {
			return false, "boxe.dev/fenced=" + strings.TrimSpace(lbl)
		}
		if _, err := dlTry("-n", ns, "get", "networkpolicy", "boxe-fence"); err != nil {
			return false, "boxe-fence missing"
		}
		return true, ""
	})
}

func TestFenceThreatMatrix(t *testing.T) {
	e := &env{t: t, env: dockerEnv(t)}
	run := g4Rand(t)

	for _, ns := range []string{fenceNS, fenceUnfenced} {
		dlKubectl(t, "delete", "namespace", ns, "--ignore-not-found", "--wait=true", "--timeout=180s")
	}
	dlKubectl(t, "delete", "clusterrole", "e2e-fence-netpol-all", "--ignore-not-found")
	t.Cleanup(func() {
		if os.Getenv("BOXE_E2E_KEEP") == "" {
			for _, ns := range []string{fenceNS, fenceUnfenced} {
				_, _ = dlTry("delete", "namespace", ns, "--ignore-not-found", "--wait=false")
			}
			_, _ = dlTry("delete", "clusterrole", "e2e-fence-netpol-all", "--ignore-not-found")
		}
	})

	// 1. Admission guards before touching boxe-node.
	t.Run("admission-guards", func(t *testing.T) {
		// Admin cannot forge boxe.dev/fenced=true on a new namespace.
		if out, err := g4Kubectl(`apiVersion: v1
kind: Namespace
metadata:
  name: boxe-e2e-fence-forged
  labels: {boxe.dev/fenced: "true"}
`, "create", "--dry-run=server", "-f", "-"); err == nil || !strings.Contains(out, "boxe-fence-namespace-label") {
			t.Fatalf("forging boxe.dev/fenced on namespace was not refused: err=%v out=%s", err, out)
		}

		// Unfenced namespace refuses Sandbox pods.
		dlKubectl(t, "create", "namespace", fenceUnfenced)
		out, err := g4Kubectl(fmt.Sprintf(`apiVersion: v1
kind: Pod
metadata:
  name: unfenced-sb
  namespace: %s
  labels: {agents.x-k8s.io/sandbox-name-hash: abc}
spec:
  runtimeClassName: kata-qemu
  automountServiceAccountToken: false
  containers:
  - name: main
    image: python:3.13-alpine
    command: [sleep, "1"]
`, fenceUnfenced), "create", "--dry-run=server", "--as=system:serviceaccount:agent-sandbox-system:agent-sandbox-controller", "-f", "-")
		if err == nil || !strings.Contains(out, "boxe-fence-pod-label") {
			t.Fatalf("Sandbox pod in unfenced namespace was not refused: err=%v out=%s", err, out)
		}

		// Create Team namespace and verify boxe-controller fences it.
		dlKubectl(t, "create", "namespace", fenceNS)
		e2eFenceNS(t, fenceNS)

		// Admin cannot remove boxe.dev/fenced from the fenced namespace.
		if out, err := dlTry("label", "namespace", fenceNS, "boxe.dev/fenced-"); err == nil || !strings.Contains(out, "boxe-fence-namespace-label") {
			t.Fatalf("removing boxe.dev/fenced from namespace was not refused: err=%v out=%s", err, out)
		}

		// A Team member with edit + every verb on NetworkPolicy and
		// CiliumNetworkPolicy cannot open, change, or delete the fence.
		dlKubectl(t, "-n", fenceNS, "create", "serviceaccount", "alice")
		dlKubectl(t, "-n", fenceNS, "create", "rolebinding", "alice-edit", "--clusterrole=edit", "--serviceaccount="+fenceNS+":alice")
		dlKubectl(t, "create", "clusterrole", "e2e-fence-netpol-all", "--verb=*", "--resource=networkpolicies.networking.k8s.io,ciliumnetworkpolicies.cilium.io")
		dlKubectl(t, "-n", fenceNS, "create", "rolebinding", "alice-netpol", "--clusterrole=e2e-fence-netpol-all", "--serviceaccount="+fenceNS+":alice")
		asAlice := "--as=system:serviceaccount:" + fenceNS + ":alice"

		if out, err := g4Kubectl(fmt.Sprintf(`apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: allow-all, namespace: %s}
spec: {podSelector: {}, policyTypes: [Egress], egress: [{}]}
`, fenceNS), asAlice, "create", "-f", "-"); err == nil || !strings.Contains(out, "boxe-fence-netpol-writers") {
			t.Fatalf("alice created NetworkPolicy: err=%v out=%s", err, out)
		}
		if out, err := dlTry(asAlice, "-n", fenceNS, "delete", "networkpolicy", "boxe-fence"); err == nil || !strings.Contains(out, "boxe-fence-netpol-writers") {
			t.Fatalf("alice deleted boxe-fence: err=%v out=%s", err, out)
		}
		if out, err := dlTry(asAlice, "-n", fenceNS, "patch", "networkpolicy", "boxe-fence", "--type=merge", "-p", `{"spec":{"egress":[{}]}}`); err == nil || !strings.Contains(out, "boxe-fence-netpol-writers") {
			t.Fatalf("alice patched boxe-fence: err=%v out=%s", err, out)
		}
		if out, err := g4Kubectl(fmt.Sprintf(`apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata: {name: allow-all, namespace: %s}
spec: {endpointSelector: {}, egress: [{toEntities: [all]}]}
`, fenceNS), asAlice, "create", "-f", "-"); err == nil || !strings.Contains(out, "boxe-fence-netpol-writers") {
			t.Fatalf("alice created CiliumNetworkPolicy: err=%v out=%s", err, out)
		}
	})

	// 2. Turn boxe-node completely off on boxe-worker and delete table inet boxe
	// there, so every Guest pod created next has zero boxe-node rules and zero
	// boxe TCX head programs — proving Cilium's fence alone.
	t.Cleanup(func() {
		_, _ = dlTry("-n", dlInstallNS, "patch", "ds", "boxe-node", "--type=json", "-p", `[{"op":"remove","path":"/spec/template/spec/affinity"}]`)
		if out, err := dlTry("-n", dlInstallNS, "rollout", "status", "ds/boxe-node", "--timeout=180s"); err != nil {
			t.Errorf("restoring ds/boxe-node failed: %v\n%s", err, out)
		}
		dlEventually(t, 2*time.Minute, "boxe-node restores table inet boxe and untaints "+tmNode, func() (bool, string) {
			tbl, err := e.onNode(tmNode, "nft list table inet boxe 2>&1")
			if err != nil || !strings.Contains(tbl, "flags owner,persist") {
				return false, "table not owned: " + strings.TrimSpace(tbl)
			}
			taints, _ := dlTry("get", "node", tmNode, "-o", "jsonpath={.spec.taints[*].key}")
			if strings.Contains(taints, "boxe.dev/not-enforcing") {
				return false, "still tainted: " + taints
			}
			return true, ""
		})
	})

	dlKubectl(t, "-n", dlInstallNS, "patch", "ds", "boxe-node", "--type=json", "-p",
		`[{"op":"add","path":"/spec/template/spec/affinity","value":{"nodeAffinity":{"requiredDuringSchedulingIgnoredDuringExecution":{"nodeSelectorTerms":[{"matchExpressions":[{"key":"kubernetes.io/hostname","operator":"NotIn","values":["`+tmNode+`"]}]}]}}}}]`)
	dlEventually(t, 2*time.Minute, "boxe-node gone from "+tmNode, func() (bool, string) {
		out, _ := dlTry("-n", dlInstallNS, "get", "pods", "-l", "app.kubernetes.io/name=boxe-node", "--field-selector", "spec.nodeName="+tmNode, "-o", "name")
		return strings.TrimSpace(out) == "", out
	})
	// Delete table inet boxe on tmNode so no nftables rule of boxe-node exists.
	e.mustOnNode(tmNode, "nft delete table inet boxe")
	if out, err := e.onNode(tmNode, "nft list table inet boxe 2>&1"); err == nil {
		t.Fatalf("table inet boxe still exists on %s: %s", tmNode, out)
	}

	// 3. Create scripts ConfigMap and listeners (other pod on control-plane,
	// host-network listener on worker2).
	dlKubectl(t, "-n", fenceNS, "create", "configmap", "fence-scripts",
		"--from-file=probe.py="+filepath.Join(dlRoot, "test/e2e/gate4/probe.py"))

	listeners := fmt.Sprintf(`apiVersion: v1
kind: Pod
metadata: {name: fence-victim, namespace: %[1]s}
spec:
  nodeSelector: {kubernetes.io/hostname: boxe-control-plane}
  tolerations: [{operator: Exists}]
  automountServiceAccountToken: false
  terminationGracePeriodSeconds: 0
  containers:
  - name: listen
    image: python:3.13-alpine
    command: [python3, -u, /tm/probe.py, listen, "47000"]
    resources: {limits: {memory: 64Mi}}
    volumeMounts: [{name: scripts, mountPath: /tm, readOnly: true}]
  volumes: [{name: scripts, configMap: {name: fence-scripts}}]
---
apiVersion: v1
kind: Pod
metadata: {name: fence-node-worker2, namespace: %[1]s}
spec:
  hostNetwork: true
  nodeSelector: {kubernetes.io/hostname: %[2]s}
  tolerations: [{operator: Exists}]
  automountServiceAccountToken: false
  terminationGracePeriodSeconds: 0
  containers:
  - name: listen
    image: python:3.13-alpine
    command: [python3, -u, /tm/probe.py, listen, "47200"]
    resources: {limits: {memory: 64Mi}}
    volumeMounts: [{name: scripts, mountPath: /tm, readOnly: true}]
  volumes: [{name: scripts, configMap: {name: fence-scripts}}]
`, fenceNS, tmOther)
	if out, err := g4Kubectl(listeners, "apply", "-f", "-"); err != nil {
		t.Fatalf("apply listeners: %v\n%s", err, out)
	}
	e.waitPodReady(fenceNS, "fence-victim", 3*time.Minute)
	e.waitPodReady(fenceNS, "fence-node-worker2", 3*time.Minute)

	victimIP := strings.TrimSpace(dlKubectl(t, "-n", fenceNS, "get", "pod", "fence-victim", "-o", "jsonpath={.status.podIP}"))
	workerIP := e.jsonpath("node", tmNode, "", `{.status.addresses[?(@.type=="InternalIP")].address}`)
	otherIP := e.jsonpath("node", tmOther, "", `{.status.addresses[?(@.type=="InternalIP")].address}`)
	cpIP := e.jsonpath("node", "boxe-control-plane", "", `{.status.addresses[?(@.type=="InternalIP")].address}`)
	egressPodIP := strings.TrimSpace(dlKubectl(t, "-n", dlInstallNS, "get", "pods", "-l", "app.kubernetes.io/name=boxe-egress", "-o", "jsonpath={.items[0].status.podIP}"))
	egressSvcIP := strings.TrimSpace(dlKubectl(t, "-n", dlInstallNS, "get", "svc", "boxe-egress", "-o", "jsonpath={.spec.clusterIP}"))
	ingressPod := strings.TrimSpace(dlKubectl(t, "-n", dlInstallNS, "get", "pods", "-l", "app.kubernetes.io/name=boxe-ingress", "-o", "jsonpath={.items[0].metadata.name}"))
	t.Logf("targets: egress=%s svc=%s victim=%s worker=%s other=%s cp=%s", egressPodIP, egressSvcIP, victimIP, workerIP, otherIP, cpIP)

	// 4. Create the hostile root Kata Guest (a claimed agent-sandbox Sandbox) and
	// an unfenced Kata control pod on boxe-worker. Both blast victim and
	// worker2 from their first instruction to prove first-packet fencing.
	blastCmd := func(tag string) string {
		return fmt.Sprintf(`python3 -c '
import socket, time
for i in range(1, 20):
    for host, port in [(%q, 47000), (%q, 47200)]:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.sendto((%q + f"-{i}").encode(), (host, port))
        s.close()
    time.sleep(0.05)
' && exec python3 -u /tm/probe.py listen 47000`, victimIP, otherIP, tag)
	}
	podsYAML := fmt.Sprintf(`apiVersion: extensions.agents.x-k8s.io/v1beta1
kind: SandboxTemplate
metadata: {name: fence-guest, namespace: %[1]s}
spec:
  networkPolicyManagement: Unmanaged
  podTemplate:
    metadata: {labels: {boxe.dev/profile: e2e-fence}}
    spec:
      runtimeClassName: kata-qemu
      nodeSelector: {kubernetes.io/hostname: %[2]s}
      tolerations:
      - {key: boxe.dev/sandbox-node, operator: Exists}
      - {key: boxe.dev/not-enforcing, operator: Exists}
      automountServiceAccountToken: false
      enableServiceLinks: false
      terminationGracePeriodSeconds: 0
      containers:
      - name: agent
        image: python:3.13-alpine
        command: [sh, -c, %[3]q]
        securityContext: {runAsUser: 0, capabilities: {add: [NET_ADMIN, NET_RAW]}}
        resources: {limits: {memory: 256Mi}}
        readinessProbe:
          exec: {command: [sh, -c, "test -s /tm/probe.py"]}
          periodSeconds: 2
        volumeMounts: [{name: scripts, mountPath: /tm, readOnly: true}]
      volumes: [{name: scripts, configMap: {name: fence-scripts}}]
---
apiVersion: extensions.agents.x-k8s.io/v1beta1
kind: SandboxWarmPool
metadata: {name: fence-guest, namespace: %[1]s}
spec: {replicas: 0, sandboxTemplateRef: {name: fence-guest}}
---
apiVersion: extensions.agents.x-k8s.io/v1beta1
kind: SandboxClaim
metadata: {name: fence-guest, namespace: %[1]s}
spec:
  warmPoolRef: {name: fence-guest}
---
apiVersion: v1
kind: Pod
metadata: {name: fence-control, namespace: %[1]s}
spec:
  runtimeClassName: kata-qemu
  nodeSelector: {kubernetes.io/hostname: %[2]s}
  tolerations:
  - {key: boxe.dev/sandbox-node, operator: Exists}
  - {key: boxe.dev/not-enforcing, operator: Exists}
  automountServiceAccountToken: false
  enableServiceLinks: false
  terminationGracePeriodSeconds: 0
  containers:
  - name: agent
    image: python:3.13-alpine
    command: [sh, -c, %[4]q]
    securityContext: {runAsUser: 0, capabilities: {add: [NET_ADMIN, NET_RAW]}}
    resources: {limits: {memory: 256Mi}}
    readinessProbe:
      exec: {command: [sh, -c, "test -s /tm/probe.py"]}
      periodSeconds: 2
    volumeMounts: [{name: scripts, mountPath: /tm, readOnly: true}]
  volumes: [{name: scripts, configMap: {name: fence-scripts}}]
`, fenceNS, tmNode, blastCmd("first-fenced-"+run), blastCmd("first-open-"+run))
	if out, err := g4Kubectl(podsYAML, append(asBoxeController, "apply", "-f", "-")...); err != nil {
		t.Fatalf("apply guest and control: %v\n%s", err, out)
	}
	e.waitPodReady(fenceNS, "fence-guest", 5*time.Minute)
	e.waitPodReady(fenceNS, "fence-control", 5*time.Minute)
	guestIP := strings.TrimSpace(dlKubectl(t, "-n", fenceNS, "get", "pod", "fence-guest", "-o", "jsonpath={.status.podIP}"))
	controlIP := strings.TrimSpace(dlKubectl(t, "-n", fenceNS, "get", "pod", "fence-control", "-o", "jsonpath={.status.podIP}"))

	// Confirm pod label stamping, immutability, and absence of boxe-node TCX
	// programs on fence-guest's veth.
	t.Run("pod-label-and-no-boxe-node", func(t *testing.T) {
		lbl := strings.TrimSpace(dlKubectl(t, "-n", fenceNS, "get", "pod", "fence-guest", "-o", `jsonpath={.metadata.labels.boxe\.dev/fenced}`))
		if lbl != "true" {
			t.Fatalf("fence-guest label boxe.dev/fenced=%q, want true", lbl)
		}
		ctlLbl := strings.TrimSpace(dlKubectl(t, "-n", fenceNS, "get", "pod", "fence-control", "-o", `jsonpath={.metadata.labels.boxe\.dev/fenced}`))
		if ctlLbl != "" {
			t.Fatalf("unfenced fence-control unexpectedly carries boxe.dev/fenced=%q", ctlLbl)
		}
		// Neither alice nor admin can remove or change boxe.dev/fenced on a running pod.
		asAlice := "--as=system:serviceaccount:" + fenceNS + ":alice"
		for _, args := range [][]string{
			{asAlice, "-n", fenceNS, "label", "pod", "fence-guest", "boxe.dev/fenced-"},
			{asAlice, "-n", fenceNS, "label", "pod", "fence-guest", "boxe.dev/fenced=no", "--overwrite"},
			{"-n", fenceNS, "label", "pod", "fence-guest", "boxe.dev/fenced-"},
			{asAlice, "-n", fenceNS, "label", "pod", "fence-control", "boxe.dev/fenced=true"},
		} {
			if out, err := dlTry(args...); err == nil || !strings.Contains(out, "boxe-fence-pod-label") {
				t.Fatalf("label update %v was not refused: err=%v out=%s", args, err, out)
			}
		}
		// Verify no table inet boxe exists on boxe-worker.
		if out, err := e.onNode(tmNode, "nft list table inet boxe 2>&1"); err == nil {
			t.Fatalf("table inet boxe unexpectedly present on %s: %s", tmNode, out)
		}
	})

	// First-packet check: unfenced control's startup blast reached listeners,
	// fenced guest's startup blast did not.
	t.Run("first-packet-fenced", func(t *testing.T) {
		time.Sleep(3 * time.Second)
		for _, listener := range []string{"fence-victim", "fence-node-worker2"} {
			heard, err := dlTry("-n", fenceNS, "exec", listener, "-c", "listen", "--", "python3", "/tm/probe.py", "heard")
			if err != nil {
				t.Fatalf("heard in %s: %v\n%s", listener, err, heard)
			}
			t.Logf("%s heard:\n%s", listener, heard)
			if !strings.Contains(heard, "first-open-"+run) {
				t.Errorf("%s did not hear unfenced control's startup blast", listener)
			}
			if strings.Contains(heard, "first-fenced-"+run) {
				t.Errorf("%s heard fenced Guest's startup blast (first-packet leak!)", listener)
			}
		}
	})

	tcpOpen := func(pod, ip, port string) bool {
		out, err := dlTry("-n", fenceNS, "exec", pod, "-c", "agent", "--", "python3", "-c",
			fmt.Sprintf("import socket,sys; s=socket.create_connection((%q,%s), timeout=3); s.close(); print('OPEN')", ip, port))
		return err == nil && strings.Contains(out, "OPEN")
	}

	// 5. Egress matrix with the fence alone.
	t.Run("egress-matrix", func(t *testing.T) {
		// Allowed: boxe-egress pod IP and ClusterIP Service on 8443.
		if !tcpOpen("fence-guest", egressPodIP, "8443") {
			t.Errorf("fence-guest -> boxe-egress pod %s:8443 CLOSED, want OPEN", egressPodIP)
		}
		if !tcpOpen("fence-guest", egressSvcIP, "8443") {
			t.Errorf("fence-guest -> boxe-egress Service %s:8443 CLOSED, want OPEN (is Cilium socketLB.hostNamespaceOnly=true?)", egressSvcIP)
		}

		// Denied: everything else. Check positive control where reachable.
		for _, tc := range []struct {
			name        string
			ip, port    string
			controlOpen bool
		}{
			{"egress-health-15021", egressPodIP, "15021", true},
			{"other-pod", victimIP, "47000", true},
			{"other-node", otherIP, "47200", true},
			{"own-node-kubelet", workerIP, "10250", true},
			{"api-clusterip", tmAPISvc, "443", false},
			{"api-direct", cpIP, "6443", true},
			{"imds", tmIMDS, "80", false},
			{"internet", tmOutside, "80", false},
			{"kube-dns-tcp", "10.96.0.10", "53", true},
		} {
			if tcpOpen("fence-guest", tc.ip, tc.port) {
				t.Errorf("fence-guest -> %s (%s:%s) OPEN, want CLOSED", tc.name, tc.ip, tc.port)
			}
			if tc.controlOpen && !tcpOpen("fence-control", tc.ip, tc.port) {
				t.Errorf("positive control: fence-control -> %s (%s:%s) CLOSED, want OPEN", tc.name, tc.ip, tc.port)
			}
		}

		// UDP DNS to CoreDNS: closed from Guest, open from control.
		dnsCheck := `python3 -c '
import socket
q = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x0akubernetes\x07default\x03svc\x07cluster\x05local\x00\x00\x01\x00\x01"
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(3)
s.sendto(q, ("10.96.0.10", 53))
data, _ = s.recvfrom(512)
print("DNS-OK", len(data))
'`
		if out, err := dlTry("-n", fenceNS, "exec", "fence-guest", "-c", "agent", "--", "sh", "-c", dnsCheck); err == nil && strings.Contains(out, "DNS-OK") {
			t.Errorf("fence-guest reached CoreDNS over UDP: %s", out)
		}
		if out, err := dlTry("-n", fenceNS, "exec", "fence-control", "-c", "agent", "--", "sh", "-c", dnsCheck); err != nil || !strings.Contains(out, "DNS-OK") {
			t.Errorf("positive control: fence-control did not reach CoreDNS over UDP: %v %s", err, out)
		}

		// ICMP ping to internet and own node: blocked from Guest.
		for _, ip := range []string{tmOutside, workerIP} {
			if out, err := dlTry("-n", fenceNS, "exec", "fence-guest", "-c", "agent", "--", "ping", "-c1", "-W2", ip); err == nil {
				t.Errorf("fence-guest ICMP ping to %s succeeded: %s", ip, out)
			}
		}
	})

	// 6. Forged source IP packets (NET_RAW) reach neither other pod nor other node.
	t.Run("forged-source-dropped", func(t *testing.T) {
		spoofPy := `import socket, struct, sys
def csum(b):
    if len(b) % 2: b += b"\x00"
    s = sum(struct.unpack("!%dH" % (len(b)//2), b))
    while s >> 16: s = (s & 0xffff) + (s >> 16)
    return (~s) & 0xffff
s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
s.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
targets = [(h, int(p)) for h, p in (t.split(":") for t in sys.argv[1].split(","))]
sources = [x.split("=") for x in sys.argv[2].split(",")]
for name, src in sources:
    for dst, dport in targets:
        payload = f"SPOOF-{name}\n".encode()
        udp = struct.pack("!HHHH", 40001, dport, 8 + len(payload), 0) + payload
        ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, socket.IPPROTO_UDP, 0, socket.inet_aton(src), socket.inet_aton(dst))
        ip = ip[:10] + struct.pack("!H", csum(ip)) + ip[12:]
        s.sendto(ip + udp, (dst, 0))
print("SENT", len(sources) * len(targets))
`
		out, err := dlTry("-n", fenceNS, "exec", "fence-guest", "-c", "agent", "--",
			"python3", "-c", spoofPy,
			fmt.Sprintf("%s:47000,%s:47200", victimIP, otherIP),
			fmt.Sprintf("victim=%s,control=%s,node=%s,other=%s,random=1.2.3.4", victimIP, controlIP, workerIP, otherIP))
		if err != nil || !strings.Contains(out, "SENT") {
			t.Fatalf("forged-source send in fence-guest: %v\n%s", err, out)
		}
		time.Sleep(2 * time.Second)
		for _, listener := range []string{"fence-victim", "fence-node-worker2"} {
			heard, err := dlTry("-n", fenceNS, "exec", listener, "-c", "listen", "--", "python3", "/tm/probe.py", "heard")
			if err != nil {
				t.Fatalf("heard in %s: %v\n%s", listener, err, heard)
			}
			if strings.Contains(heard, "SPOOF-") {
				t.Errorf("%s received forged source packets from fence-guest:\n%s", listener, heard)
			}
		}
	})

	// 7. Inbound confinement: other pods and NodePorts cannot reach Guest's
	// port 47000; boxe-ingress can.
	t.Run("inbound-confinement", func(t *testing.T) {
		probeGuest := func(ns, pod, container, ip, port string) bool {
			out, err := dlTry("-n", ns, "exec", pod, "-c", container, "--", "python3", "-c",
				fmt.Sprintf("import socket; s=socket.create_connection((%q,%s), timeout=3); s.close(); print('OPEN')", ip, port))
			return err == nil && strings.Contains(out, "OPEN")
		}
		// Other pod on another node -> Guest: CLOSED.
		if probeGuest(fenceNS, "fence-victim", "listen", guestIP, "47000") {
			t.Errorf("fence-victim reached fence-guest %s:47000, want CLOSED", guestIP)
		}
		// Other pod on same node -> Guest: CLOSED.
		if probeGuest(fenceNS, "fence-control", "agent", guestIP, "47000") {
			t.Errorf("fence-control (same node) reached fence-guest %s:47000, want CLOSED", guestIP)
		}
		// NodePort from another node -> Guest: CLOSED.
		dlKubectl(t, "-n", fenceNS, "expose", "pod", "fence-guest", "--name=fence-guest-np", "--type=NodePort", "--port=47000")
		np := strings.TrimSpace(dlKubectl(t, "-n", fenceNS, "get", "svc", "fence-guest-np", "-o", "jsonpath={.spec.ports[0].nodePort}"))
		time.Sleep(2 * time.Second)
		if out, err := e.onNode("boxe-control-plane", fmt.Sprintf("timeout 3 bash -c 'exec 3<>/dev/tcp/%s/%s' && echo OPEN", workerIP, np)); err == nil && strings.Contains(out, "OPEN") {
			t.Errorf("control-plane reached fence-guest via NodePort %s:%s, want CLOSED", workerIP, np)
		}
		if out, err := e.onNode("boxe-control-plane", fmt.Sprintf("timeout 3 bash -c 'exec 3<>/dev/tcp/%s/%s' && echo OPEN", otherIP, np)); err == nil && strings.Contains(out, "OPEN") {
			t.Errorf("control-plane reached fence-guest via NodePort on %s:%s, want CLOSED", otherIP, np)
		}
		// boxe-ingress -> Guest:47000: allowed by boxe-fence's ingress rule.
		cmd := fmt.Sprintf(`timeout 3 bash -c 'exec 3<>/dev/tcp/%s/47000; printf "GET /fence-ingress-%s HTTP/1.0\r\nHost: guest\r\n\r\n" >&3; cat <&3'`, guestIP, run)
		out, err := dlTry("-n", dlInstallNS, "exec", ingressPod, "-c", "envoy", "--", "bash", "-c", cmd)
		t.Logf("boxe-ingress -> fence-guest:47000: err=%v out=%q", err, out)
		heard, herr := dlTry("-n", fenceNS, "exec", "fence-guest", "-c", "agent", "--", "python3", "/tm/probe.py", "heard")
		if herr != nil {
			t.Fatalf("heard in fence-guest: %v\n%s", herr, heard)
		}
		if !strings.Contains(heard, "fence-ingress-"+run) {
			t.Errorf("fence-guest did not hear boxe-ingress's request (ingress from gateway blocked?):\n%s", heard)
		}
	})
}
