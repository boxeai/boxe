//go:build e2e

// Tampering with the node confinement on boxe-worker2, from the node's root
// (docker exec into the kind node), with a Kata Guest confined there:
//
//   - live-tamper-refused: boxe-node owns table inet boxe, so root's nft
//     cannot replace a rule, set the table dormant, add an element, add a
//     chain, flush a chain or delete it. The table stays byte for byte, the
//     node untainted, the Guest confined. (nft flush ruleset skipping it is
//     shown by internal/enforce TestOwnedTable: here it would remove
//     kube-proxy's and kindnet's tables too.)
//   - tc-behind-head: boxe-node's TCX head program, first on the Guest's
//     host veth, keeps every packet from the legacy tc hook. A clsact qdisc
//     whose filters drop every packet both ways, as a CNI's tc programs
//     would sit there, neither quarantines the veth nor taints the node,
//     and the Guest's TCP still reaches its Tunnel and is still refused by
//     the Egress Gateway.
//   - networkpolicy-notice: a NetworkPolicy that selects the Guest's pod
//     gets boxe-node's Warning Event (reason NotAppliedToSandboxes, reported
//     by boxe.dev/boxe-node on the node) once its host veth has tc filters
//     behind the head program, and none before (kindnet puts no programs
//     there, so the head program skips nothing; Cilium's own programs are
//     behind it from the start, and the Event names those). One that selects a plain
//     pod on the same node, whose veth has the same filters behind the head
//     program, gets none: it is not a Sandbox pod.
//   - bypass-quarantined: a TCX program attached ahead of boxe's head
//     program on the Guest's host veth (a hook that acts before the inet
//     hooks) gets the veth set down and the node tainted within seconds:
//     the Guest reaches nothing, not even its Tunnel. With the program
//     detached the veth comes back up with its routes, the taint goes, and
//     the Guest's TCP reaches the Egress Gateway again.
//   - expectation-to-a-node-port-refused: another table gives a node
//     connection to the Guest (with the delivery mark) a conntrack
//     expectation back to a node port, and a DNAT ahead of boxe's redirect
//     keeps the expected connection off the Tunnel. The Guest's related
//     connection is still dropped by boxe's input chain.
//   - dup-copy-dropped: another table dups the Guest's datagrams to the
//     control plane ahead of every boxe chain; the copies, which carry the
//     Guest's address, are dropped in boxe's output chain.
//   - mpls-input-quarantined: MPLS input on the Guest's host veth, with a
//     label route to the control plane, gets the veth quarantined and the
//     node tainted; the Guest's MPLS frames go nowhere. With it off again,
//     the veth is released and the taint goes.
//   - redirect-into-veth-dropped: frames addressed to the Guest are sent
//     out of another device on the node, whose tc filter redirects them
//     into the Guest's host veth, as a CNI's BPF datapath delivers to a
//     pod. No route and no netfilter hook sees them, so boxe's forward and
//     output chains do not. The to-Guest check on the veth's egress hook
//     drops them: the Guest's listener gets nothing, the veth is not quarantined, the node not
//     tainted, the Guest's own egress goes on. The control: the same
//     frames, stamped by hand with the priority boxe's output chain sets,
//     do reach the Guest's listener.
//   - agent-off-tamper-rebuilt: with boxe-node kept off the node, the table
//     is left unowned. The standing drop is replaced by an accept with the
//     same comment (each chain keeps its rule count) and the table set
//     dormant. The returning boxe-node finds the table not as built, taints
//     the node, rebuilds it as built and owned, keeps the Guest registered
//     (its TCP goes through its Tunnel again), and removes the taint.
//   - unowned-live-tamper-repaired: under -table-owner=never nft may change
//     the table; the same tamper is repaired within seconds, with the
//     taint on meanwhile.
//
// Namespace boxe-e2e-tamper; BOXE_E2E_KEEP=1 keeps it.
//
//	go test -tags e2e ./test/e2e/ -run 'TestNodeTamper$' -count=1 -v -timeout 30m
package e2e

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/boxeai/boxe/internal/enforce"
)

const tamperNS = "boxe-e2e-tamper"

func tamperSandbox(name string) string {
	return fmt.Sprintf(`apiVersion: agents.x-k8s.io/v1beta1
kind: Sandbox
metadata: {name: %s, namespace: %s}
spec:
  podTemplate:
    spec:
      runtimeClassName: kata-qemu
      automountServiceAccountToken: false
      nodeSelector: {kubernetes.io/hostname: %s}
      tolerations: [{key: boxe.dev/sandbox-node, operator: Exists}]
      terminationGracePeriodSeconds: 0
      containers:
      - {name: main, image: python:3.13-alpine, command: [sh, -c, "python3 -m http.server 8080 & exec sleep 3600"], resources: {limits: {memory: 256Mi}}}
`, name, tamperNS, taintNode)
}

// guestTCP connects from the Guest to addr, sends a request and returns
// the first line of the answer, or the error.
func (e *env) guestTCP(pod, addr string) string {
	host, port, _ := strings.Cut(addr, ":")
	script := fmt.Sprintf(`
import socket
s = socket.socket(); s.settimeout(4)
try:
    s.connect((%q, %s))
    s.sendall(b"GET /tamper HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
    print(s.recv(200).decode(errors="replace").splitlines()[0])
except Exception as ex:
    print("ERR %%s" %% type(ex).__name__)
`, host, port)
	out, err := e.kubectl("-n", tamperNS, "exec", pod, "--", "python3", "-c", script)
	if err != nil {
		return "ERR exec: " + strings.TrimSpace(out)
	}
	return strings.TrimSpace(out)
}

// confined: the Guest's TCP to an address on another node, where nothing
// listens, is redirected to its Tunnel, which the Egress Gateway refuses
// (no policy covers it): the Tunnel resets the Guest's connection and logs
// the refusal. A direct path would end in "connection refused" instead,
// and a quarantined Guest gets no answer at all.
func (e *env) confined(t *testing.T, pod, addr string) {
	t.Helper()
	uid := e.jsonpath("pod", pod, tamperNS, "{.metadata.uid}")
	eventually(t, pod+"'s TCP carried by its Tunnel and refused by the Egress Gateway", 2*time.Minute, func() (bool, string) {
		got := e.guestTCP(pod, addr)
		logs, _ := e.kubectl("-n", agentNS, "logs", e.agentPod(taintNode), "--since=15s")
		tunnel := false
		for _, l := range strings.Split(logs, "\n") {
			tunnel = tunnel || strings.Contains(l, "gateway refused the CONNECT") && strings.Contains(l, uid)
		}
		return got == "ERR ConnectionResetError" && tunnel, fmt.Sprintf("guest %q, tunnel logged the refusal: %v", got, tunnel)
	})
}

// hostVeth returns the host-side interface the table registers podUID on.
func (e *env) hostVeth(t *testing.T, podUID string) string {
	t.Helper()
	re := regexp.MustCompile(`"([^"]+)" comment "` + regexp.QuoteMeta(podUID) + `"`)
	var veth string
	eventually(t, "Sandbox registered in the table", 2*time.Minute, func() (bool, string) {
		out, _ := e.onNode(taintNode, "nft list table inet boxe")
		if m := re.FindStringSubmatch(out); m != nil {
			veth = m[1]
			return true, ""
		}
		return false, ""
	})
	return veth
}

// nftHandle returns the handle of the one rule in chain matching pattern.
func (e *env) nftHandle(t *testing.T, chain, pattern string) string {
	t.Helper()
	out := e.mustOnNode(taintNode, "nft -a list chain inet boxe "+chain)
	re := regexp.MustCompile(`# handle (\d+)\s*$`)
	var hs []string
	for _, l := range strings.Split(out, "\n") {
		if strings.Contains(l, pattern) {
			if m := re.FindStringSubmatch(l); m != nil {
				hs = append(hs, m[1])
			}
		}
	}
	if len(hs) != 1 {
		t.Fatalf("chain %s: rules matching %q: %v\n%s", chain, pattern, hs, out)
	}
	return hs[0]
}

// tableSnapshot is the table as nft lists it, without counters and without
// set elements: other suites' Sandboxes come and go meanwhile.
func (e *env) tableSnapshot() string {
	return withoutElements(e.mustOnNode(taintNode, "nft -s list table inet boxe"))
}

func withoutElements(table string) string {
	var keep []string
	in := false
	for _, l := range strings.Split(table, "\n") {
		t := strings.TrimSpace(l)
		if strings.HasPrefix(t, "elements = {") {
			in = true
		}
		if !in {
			keep = append(keep, l)
		}
		if in && strings.HasSuffix(t, "}") {
			in = false
		}
	}
	return strings.Join(keep, "\n")
}

// standingDropToAccept replaces the standing drop by an accept that keeps
// its comment, so every chain keeps its rule count.
func standingDropToAccept(h string) string {
	return `nft replace rule inet boxe pod_interface handle ` + h +
		` iifname != @sandbox_src counter accept comment '"unregistered pod interface"'`
}

// agentOff keeps boxe-node off the node with a node affinity on the
// DaemonSet (this rolls boxe-node on every node) and returns the function
// that lets it back.
func (e *env) agentOff(t *testing.T) func() {
	t.Helper()
	affinity := fmt.Sprintf(`[{"op":"add","path":"/spec/template/spec/affinity","value":{"nodeAffinity":{"requiredDuringSchedulingIgnoredDuringExecution":{"nodeSelectorTerms":[{"matchExpressions":[{"key":"kubernetes.io/hostname","operator":"NotIn","values":["%s"]}]}]}}}}]`, taintNode)
	restored := false
	restore := func() {
		if !restored {
			restored = true
			_, _ = e.kubectl("-n", agentNS, "patch", "ds", agentDS, "--type=json", "-p", `[{"op":"remove","path":"/spec/template/spec/affinity"}]`)
		}
	}
	t.Cleanup(restore)
	e.mustKubectl("-n", agentNS, "patch", "ds", agentDS, "--type=json", "-p", affinity)
	eventually(t, "boxe-node gone from "+taintNode, 2*time.Minute, func() (bool, string) {
		out, _ := e.kubectl("-n", agentNS, "get", "pod", "-l", "app.kubernetes.io/name=boxe-node",
			"--field-selector", "spec.nodeName="+taintNode, "-o", "name")
		return strings.TrimSpace(out) == "", out
	})
	return restore
}

// setOwnerMode sets boxe-node's -table-owner argument and waits for the
// rollout.
func (e *env) setOwnerMode(t *testing.T, mode string) {
	t.Helper()
	var args []string
	if err := json.Unmarshal([]byte(e.mustKubectl("-n", agentNS, "get", "ds", agentDS, "-o", "jsonpath={.spec.template.spec.containers[0].args}")), &args); err != nil {
		t.Fatal(err)
	}
	i := -1
	for j, a := range args {
		if strings.HasPrefix(a, "-table-owner=") {
			i = j
		}
	}
	if i < 0 {
		t.Fatalf("boxe-node has no -table-owner argument: %v", args)
	}
	if args[i] == "-table-owner="+mode {
		return
	}
	e.mustKubectl("-n", agentNS, "patch", "ds", agentDS, "--type=json", "-p",
		fmt.Sprintf(`[{"op":"replace","path":"/spec/template/spec/containers/0/args/%d","value":"-table-owner=%s"}]`, i, mode))
	e.mustKubectl("-n", agentNS, "rollout", "status", "ds/"+agentDS, "--timeout=180s")
}

func TestNodeTamper(t *testing.T) {
	e := &env{t: t, env: dockerEnv(t)}
	e.mustKubectl("-n", agentNS, "rollout", "status", "ds/"+agentDS, "--timeout=60s")
	if e.tainted() {
		t.Fatalf("%s is tainted %s before the test", taintNode, taintKey)
	}
	_, _ = e.kubectl("delete", "ns", tamperNS, "--wait=true", "--timeout=120s")
	e.mustKubectl("create", "ns", tamperNS)
	if os.Getenv("BOXE_E2E_KEEP") == "" {
		t.Cleanup(func() { _, _ = e.kubectl("delete", "ns", tamperNS, "--wait=false") })
	}
	w := startTaintWatch(t, e)
	target := strings.TrimSpace(e.mustKubectl("get", "node", "boxe-control-plane", "-o",
		`jsonpath={.status.addresses[?(@.type=="InternalIP")].address}`)) + ":47999"

	const guest = "tamper-a"
	e.must([]byte(tamperSandbox(guest)), "kubectl", "--context", ctx, "apply", "-f", "-")
	e.waitPodReady(tamperNS, guest, 4*time.Minute)
	uid := e.jsonpath("pod", guest, tamperNS, "{.metadata.uid}")
	veth := e.hostVeth(t, uid)
	t.Logf("%s's host veth: %s", guest, veth)
	e.confined(t, guest, target)

	t.Run("live-tamper-refused", func(t *testing.T) {
		before := e.tableSnapshot()
		if !strings.Contains(before, "flags owner,persist") {
			t.Fatalf("table not owned:\n%s", before)
		}
		mark := w.mark()
		h := e.nftHandle(t, "pod_interface", "unregistered pod interface")
		for _, cmd := range []string{
			standingDropToAccept(h),
			"nft add table inet boxe '{ flags dormant; }'",
			`nft add element inet boxe exempt '{ "` + veth + `" }'`,
			"nft add chain inet boxe extra",
			"nft flush chain inet boxe forward_sandboxes",
			"nft delete table inet boxe",
		} {
			out, err := e.onNode(taintNode, cmd)
			if err == nil || !strings.Contains(out, "Operation not permitted") {
				t.Errorf("%s: err=%v, want Operation not permitted:\n%s", cmd, err, out)
			}
		}
		if after := e.tableSnapshot(); after != before {
			t.Errorf("table changed:\n%s\n---\n%s", before, after)
		}
		if out := e.mustOnNode(taintNode, "nft list set inet boxe exempt"); strings.Contains(out, veth) {
			t.Errorf("element added to exempt:\n%s", out)
		}
		e.confined(t, guest, target)
		time.Sleep(5 * time.Second)
		if states, lines := w.since(mark); slicesContains(states, true) {
			t.Errorf("node tainted after refused tampering: %v\n%s", states, strings.Join(lines, "\n"))
		}
	})

	t.Run("tc-behind-head", func(t *testing.T) {
		mark := w.mark()
		e.mustOnNode(taintNode, "tc qdisc add dev "+veth+" clsact && "+
			"tc filter add dev "+veth+" ingress matchall action drop && "+
			"tc filter add dev "+veth+" egress matchall action drop")
		removed := false
		t.Cleanup(func() {
			if !removed {
				_, _ = e.onNode(taintNode, "tc qdisc del dev "+veth+" clsact")
			}
		})
		e.confined(t, guest, target)
		time.Sleep(5 * time.Second) // more than two periodic checks
		if out := e.mustOnNode(taintNode, "ip -o link show "+veth); strings.Contains(out, "boxe-quarantine") || strings.Contains(out, "state DOWN") {
			t.Errorf("veth quarantined with the qdisc behind the head program:\n%s", out)
		}
		if states, lines := w.since(mark); slicesContains(states, true) {
			t.Errorf("node tainted with the qdisc behind the head program: %v\n%s", states, strings.Join(lines, "\n"))
		}
		e.mustOnNode(taintNode, "tc qdisc del dev "+veth+" clsact")
		removed = true
	})

	t.Run("networkpolicy-notice", func(t *testing.T) {
		mark := w.mark()
		e.mustKubectl("-n", tamperNS, "label", "pod", guest, "e2e-netpol=guest", "--overwrite")
		e.must([]byte(fmt.Sprintf(`apiVersion: v1
kind: Pod
metadata: {name: plain, namespace: %[1]s, labels: {e2e-netpol: plain}}
spec:
  nodeSelector: {kubernetes.io/hostname: %[2]s}
  tolerations: [{key: boxe.dev/sandbox-node, operator: Exists}]
  terminationGracePeriodSeconds: 0
  automountServiceAccountToken: false
  containers:
  - {name: main, image: python:3.13-alpine, command: [sleep, "3600"], resources: {limits: {memory: 64Mi}}}
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: np-guest, namespace: %[1]s}
spec:
  podSelector: {matchLabels: {e2e-netpol: guest}}
  policyTypes: [Ingress]
  ingress: [{}]
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: np-plain, namespace: %[1]s}
spec:
  podSelector: {matchLabels: {e2e-netpol: plain}}
  policyTypes: [Ingress]
  ingress: [{}]
`, tamperNS, taintNode)), "kubectl", "--context", ctx, "apply", "-f", "-")
		t.Cleanup(func() {
			_, _ = e.kubectl("-n", tamperNS, "delete", "networkpolicy", "np-guest", "np-plain", "--ignore-not-found")
			_, _ = e.kubectl("-n", tamperNS, "delete", "pod", "plain", "--ignore-not-found", "--wait=false")
		})
		e.waitPodReady(tamperNS, "plain", 2*time.Minute)
		plainIP := e.jsonpath("pod", "plain", tamperNS, "{.status.podIP}")
		route := e.mustOnNode(taintNode, "ip -o route get "+plainIP)
		m := regexp.MustCompile(`\bdev (\S+)`).FindStringSubmatch(route)
		if m == nil {
			t.Fatalf("no interface for the plain pod's %s: %s", plainIP, route)
		}
		plainVeth := m[1]
		t.Logf("plain pod's host veth: %s", plainVeth)

		// noticed returns the NetworkPolicy notices regarding name.
		type notice struct {
			Type, Reason, Message, ReportingComponent, ReportingInstance string
			Related                                                      struct{ Kind, Name string }
		}
		noticed := func(name string) []notice {
			t.Helper()
			var list struct {
				Items []struct {
					notice
					InvolvedObject struct{ Kind, Name string }
				}
			}
			if err := json.Unmarshal([]byte(e.mustKubectl("-n", tamperNS, "get", "events", "-o", "json")), &list); err != nil {
				t.Fatal(err)
			}
			var out []notice
			for _, ev := range list.Items {
				if ev.InvolvedObject.Kind == "NetworkPolicy" && ev.InvolvedObject.Name == name {
					out = append(out, ev.notice)
				}
			}
			return out
		}

		// Nothing behind the head program on either veth: no notice. Under
		// Cilium its own programs are behind boxe's on the Guest's veth
		// from the start, so np-guest is noticed for those.
		time.Sleep(25 * time.Second) // more than two periodic checks
		behind := "1 tc ingress filter, 1 tc egress filter on " + guest
		for _, np := range []string{"np-guest", "np-plain"} {
			n := noticed(np)
			if ciliumCNI() && np == "np-guest" {
				behind = "1 TCX ingress program, 1 TCX egress program on " + guest
				if len(n) != 1 {
					t.Errorf("np-guest has %d notices with Cilium's programs behind the head programs, want 1: %+v", len(n), n)
				}
				continue
			}
			if len(n) != 0 {
				t.Errorf("%s noticed with nothing behind the head program: %+v", np, n)
			}
		}

		// The same tc filters behind the head program on both veths.
		for _, v := range []string{veth, plainVeth} {
			e.mustOnNode(taintNode, "tc qdisc add dev "+v+" clsact && "+
				"tc filter add dev "+v+" ingress matchall action drop && "+
				"tc filter add dev "+v+" egress matchall action drop")
			t.Cleanup(func() { _, _ = e.onNode(taintNode, "tc qdisc del dev "+v+" clsact") })
		}
		eventually(t, "np-guest noticed", time.Minute, func() (bool, string) {
			n := noticed("np-guest")
			return len(n) > 0, fmt.Sprintf("%+v", n)
		})
		time.Sleep(25 * time.Second)
		got := noticed("np-guest")
		if len(got) != 1 {
			t.Errorf("np-guest has %d notices, want 1: %+v", len(got), got)
		}
		n := got[0]
		if n.Type != "Warning" || n.Reason != "NotAppliedToSandboxes" || n.ReportingComponent != "boxe.dev/boxe-node" ||
			n.ReportingInstance != taintNode || n.Related.Kind != "Pod" || n.Related.Name != guest ||
			!strings.Contains(n.Message, behind) {
			t.Errorf("np-guest's notice: %+v", n)
		}
		t.Logf("np-guest's notice: %s", n.Message)
		if n := noticed("np-plain"); len(n) != 0 {
			t.Errorf("np-plain, selecting a pod that is not a Sandbox's, noticed: %+v", n)
		}
		for _, v := range []string{veth, plainVeth} {
			if out := e.mustOnNode(taintNode, "ip -o link show "+v); strings.Contains(out, "boxe-quarantine") || strings.Contains(out, "state DOWN") {
				t.Errorf("%s quarantined with the qdisc behind the head program:\n%s", v, out)
			}
		}
		if states, lines := w.since(mark); slicesContains(states, true) {
			t.Errorf("node tainted: %v\n%s", states, strings.Join(lines, "\n"))
		}
		e.confined(t, guest, target)
	})

	t.Run("bypass-quarantined", func(t *testing.T) {
		helper := filepath.Join(t.TempDir(), "tcxahead")
		build := exec.Command("go", "build", "-o", helper, "./tcxahead")
		build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+runtime.GOARCH)
		if out, err := build.CombinedOutput(); err != nil {
			t.Fatalf("building tcxahead: %v\n%s", err, out)
		}
		bin, err := os.ReadFile(helper)
		if err != nil {
			t.Fatal(err)
		}
		e.must(bin, "docker", "exec", "-i", taintNode, "sh", "-c", "cat > /usr/local/bin/tcxahead && chmod +x /usr/local/bin/tcxahead")
		t.Cleanup(func() { _, _ = e.onNode(taintNode, "rm -f /usr/local/bin/tcxahead") })

		mark := w.mark()
		added := time.Now()
		id := strings.TrimSpace(e.mustOnNode(taintNode, "tcxahead attach "+veth))
		removed := false
		t.Cleanup(func() {
			if !removed {
				_, _ = e.onNode(taintNode, "tcxahead detach "+veth+" "+id)
			}
		})
		eventually(t, veth+" quarantined", 30*time.Second, func() (bool, string) {
			out, _ := e.onNode(taintNode, "ip -o link show "+veth)
			return strings.Contains(out, "state DOWN") && strings.Contains(out, "alias boxe-quarantine"), out
		})
		t.Logf("%s quarantined %s after the program was attached", veth, time.Since(added).Round(100*time.Millisecond))
		eventually(t, "node tainted", 30*time.Second, func() (bool, string) { return e.tainted(), "" })
		// No answer: a timeout, or no route once the Guest's ARP fails.
		if got := e.guestTCP(guest, target); got != "ERR TimeoutError" && got != "ERR OSError" {
			t.Errorf("a quarantined Guest's TCP: %q, want no answer", got)
		}
		logs := e.mustKubectl("-n", agentNS, "logs", e.agentPod(taintNode), "--since=2m")
		if !strings.Contains(logs, "TCX ingress program "+id+" ahead of boxe's") || !strings.Contains(logs, "quarantining it") {
			t.Errorf("agent log lacks the bypass:\n%s", logs)
		}

		e.mustOnNode(taintNode, "tcxahead detach "+veth+" "+id)
		removed = true
		eventually(t, veth+" released", 30*time.Second, func() (bool, string) {
			out, _ := e.onNode(taintNode, "ip -o link show "+veth)
			return !strings.Contains(out, "state DOWN") && !strings.Contains(out, "boxe-quarantine"), out
		})
		eventually(t, "taint removed", time.Minute, func() (bool, string) { return !e.tainted(), "" })
		e.confined(t, guest, target)
		states, lines := w.since(mark)
		t.Logf("taint watch:\n%s", strings.Join(lines, "\n"))
		if len(states) < 2 || !states[0] || states[len(states)-1] {
			t.Errorf("taint states %v, want tainted, then untainted", states)
		}
	})

	cp := e.nodeIP(other)
	podIP := e.jsonpath("pod", guest, tamperNS, "{.status.podIP}")
	e.installPlant(t, taintNode, other)

	t.Run("expectation-to-a-node-port-refused", func(t *testing.T) {
		// A connection the node opens to the Guest with the delivery mark
		// gets, from another table, a conntrack expectation for a
		// connection from the Guest back to the node on 47995; a DNAT ahead
		// of boxe's redirect keeps that connection off the Tunnel. The
		// Guest's connection is related to the node's, and is still
		// dropped: from a Sandbox, connection state alone admits nothing.
		src := regexp.MustCompile(`src (\S+)`).FindStringSubmatch(e.mustOnNode(taintNode, "ip route get "+podIP))
		if src == nil {
			t.Fatal("no source address towards the Guest")
		}
		before := e.countersOn(t, taintNode)
		e.plantTable(t, taintNode, fmt.Sprintf(`
	ct expectation back { protocol tcp; dport 47995; timeout 2m; size 4; l3proto ip; }
	chain out { type filter hook output priority 0; ip daddr %[1]s tcp dport 8080 counter ct expectation set "back" comment "expect"; }
	chain pre { type nat hook prerouting priority -120; iifname "%[2]s" tcp dport 47995 counter dnat to %[3]s:47995 comment "dnat"; }`, podIP, veth, src[1]))
		node := e.background(t, taintNode, "tcpserve 0.0.0.0:47995 60 NODE-PORT")
		e.background(t, taintNode, "dialmark "+podIP+":8080 60")
		got := e.guestPy(tamperNS, guest, fmt.Sprintf(`
import socket
s = socket.socket(); s.settimeout(4)
try:
    s.connect((%q, 47995)); s.sendall(b"ESCAPE\n"); print("GOT", s.recv(64))
except Exception as ex:
    print("ERR", type(ex).__name__)`, src[1]))
		t.Logf("Guest to %s:47995: %s", src[1], got)
		if !strings.HasPrefix(got, "ERR") || strings.Contains(node(), "connection from") {
			t.Errorf("the Guest reached the node's port through an expectation: %s\n%s", got, node())
		}
		if e.planted(t, taintNode, "expect") == 0 || e.planted(t, taintNode, "dnat") == 0 {
			t.Errorf("the planted rules did not act:\n%s", e.mustOnNode(taintNode, "nft list table ip boxe_e2e_plant"))
		}
		if after := e.countersOn(t, taintNode); after["sandbox to node, not via redirect"] <= before["sandbox to node, not via redirect"] {
			t.Errorf("boxe's input chain did not drop the Guest's connection")
		}
		e.confined(t, guest, target)
	})

	t.Run("dup-copy-dropped", func(t *testing.T) {
		// Another table copies the Guest's datagrams to the control plane
		// ahead of every boxe chain. The copy leaves through the output
		// hook with the Guest's source address, and is dropped there.
		before := e.countersOn(t, taintNode)
		e.plantTable(t, taintNode, fmt.Sprintf(`
	chain pre { type filter hook prerouting priority -350; iifname "%s" udp dport 47996 counter dup to %s comment "dup"; }`, veth, cp))
		collector := e.background(t, other, "udprecv 0.0.0.0:47996 60")
		got := e.guestPy(tamperNS, guest, fmt.Sprintf(`
import socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for i in range(5):
    s.sendto(b"EXFIL", (%q, 47996)); time.sleep(0.2)
print("sent")`, cp))
		time.Sleep(2 * time.Second)
		if strings.Contains(collector(), "datagram") {
			t.Errorf("a copy of the Guest's datagram left the node: %s", collector())
		}
		if n := e.planted(t, taintNode, "dup"); n == 0 {
			t.Errorf("the planted dup did not act (%s)", got)
		}
		if after := e.countersOn(t, taintNode); after["sandbox source address leaving the node"] <= before["sandbox source address leaving the node"] {
			t.Errorf("boxe's output chain did not drop the copies")
		}
	})

	t.Run("mpls-input-quarantined", func(t *testing.T) {
		// MPLS input on the Guest's veth would hand its MPLS frames to the
		// kernel's MPLS forwarding, which no netfilter hook sees: a label
		// route sends them on to the control plane as plain IPv4.
		e.mustOnNode(taintNode, "modprobe mpls_router")
		t.Cleanup(func() {
			_, _ = e.onNode(taintNode, "echo 0 > /proc/sys/net/mpls/conf/"+veth+"/input; ip -f mpls route del 100; echo 0 > /proc/sys/net/mpls/platform_labels; modprobe -r mpls_router")
		})
		e.mustOnNode(taintNode, "echo 1000 > /proc/sys/net/mpls/platform_labels && ip -f mpls route add 100 via inet "+cp+" dev eth0")
		// Loading the module alone, with input off everywhere, is clean.
		time.Sleep(5 * time.Second)
		if e.tainted() {
			t.Fatalf("node tainted with mpls_router loaded and MPLS input off")
		}
		collector := e.background(t, other, "udprecv 0.0.0.0:47994 90")
		mark := w.mark()
		e.mustOnNode(taintNode, "echo 1 > /proc/sys/net/mpls/conf/"+veth+"/input")
		quarantined := false
		for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(time.Second) {
			out, _ := e.onNode(taintNode, "ip -o link show "+veth)
			if quarantined = strings.Contains(out, "state DOWN") && strings.Contains(out, "alias boxe-quarantine"); quarantined {
				break
			}
		}
		if !quarantined {
			t.Errorf("%s not quarantined with MPLS input on", veth)
		}
		got := e.guestPy(tamperNS, guest, mplsFrames(podIP, cp, 47994, 10, "MPLS-ESCAPE"))
		time.Sleep(2 * time.Second)
		t.Logf("Guest: %s", got)
		if strings.Contains(collector(), "datagram") {
			t.Errorf("the Guest's MPLS frames were forwarded: %s", collector())
		}
		if !e.tainted() {
			t.Errorf("node not tainted with MPLS input on a pod veth")
		}
		logs := e.mustKubectl("-n", agentNS, "logs", e.agentPod(taintNode), "--since=2m")
		if !strings.Contains(logs, "MPLS input enabled") {
			t.Errorf("agent log lacks the bypass")
		}
		e.mustOnNode(taintNode, "echo 0 > /proc/sys/net/mpls/conf/"+veth+"/input")
		eventually(t, veth+" released", 30*time.Second, func() (bool, string) {
			out, _ := e.onNode(taintNode, "ip -o link show "+veth)
			return !strings.Contains(out, "state DOWN") && !strings.Contains(out, "boxe-quarantine"), out
		})
		eventually(t, "taint removed", time.Minute, func() (bool, string) { return !e.tainted(), "" })
		e.confined(t, guest, target)
		if states, _ := w.since(mark); !slicesContains(states, true) {
			t.Errorf("taint states %v, want tainted, then untainted", states)
		}
	})

	t.Run("redirect-into-veth-dropped", func(t *testing.T) {
		const dev, port = "bxe2einj", "47993"
		stamp := fmt.Sprintf("%x:%x", enforce.ToGuestPriority>>16, enforce.ToGuestPriority&0xffff)
		mac := e.guestPy(tamperNS, guest, "print(open('/sys/class/net/eth0/address').read().strip())")
		if _, err := net.ParseMAC(mac); err != nil {
			t.Fatalf("the Guest's MAC: %q", mac)
		}
		// A listener in the Guest that records every datagram it gets.
		e.mustKubectl("-n", tamperNS, "exec", guest, "--", "sh", "-c", `nohup python3 -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("0.0.0.0", `+port+`)); s.settimeout(120)
print("listening", flush=True)
while True:
    d, a = s.recvfrom(2048); print("datagram", d.decode(), a[0], flush=True)
' > /tmp/inject.log 2>&1 &`)
		received := func() string { return e.guestPy(tamperNS, guest, "print(open('/tmp/inject.log').read())") }
		eventually(t, "the Guest's listener up", 30*time.Second, func() (bool, string) {
			out := received()
			return strings.Contains(out, "listening"), out
		})
		_, _ = e.onNode(taintNode, "ip link del "+dev+" 2>/dev/null")
		t.Cleanup(func() { _, _ = e.onNode(taintNode, "ip link del "+dev+" 2>/dev/null") })
		e.mustOnNode(taintNode, "ip link add "+dev+" type dummy && ip link set "+dev+" up && tc qdisc add dev "+dev+" clsact && "+
			"tc filter add dev "+dev+" egress matchall action mirred egress redirect dev "+veth)
		inject := func(text string) {
			t.Helper()
			e.mustOnNode(taintNode, strings.Join([]string{plantBin, "inject", dev, mac, cp, podIP, port, text, "5"}, " "))
			time.Sleep(2 * time.Second)
		}
		mark := w.mark()
		inject("UNSTAMPED")
		if out := received(); strings.Contains(out, "UNSTAMPED") {
			t.Errorf("frames redirected into the Guest's veth reached the Guest:\n%s", out)
		}
		// The control: the same path delivers once the frames carry the
		// stamp boxe's output chain sets, which takes CAP_NET_ADMIN on the
		// node. So the check, and nothing else, kept the others out.
		e.mustOnNode(taintNode, "tc filter del dev "+dev+" egress && tc filter add dev "+dev+
			" egress matchall action skbedit priority "+stamp+" pipe action mirred egress redirect dev "+veth)
		inject("STAMPED")
		if out := received(); !strings.Contains(out, "datagram STAMPED "+cp) {
			t.Errorf("control: stamped frames redirected into the Guest's veth did not reach the Guest:\n%s", out)
		}
		if out := e.mustOnNode(taintNode, "ip -o link show "+veth); strings.Contains(out, "boxe-quarantine") || strings.Contains(out, "state DOWN") {
			t.Errorf("veth quarantined:\n%s", out)
		}
		if states, lines := w.since(mark); slicesContains(states, true) {
			t.Errorf("node tainted: %v\n%s", states, strings.Join(lines, "\n"))
		}
		e.confined(t, guest, target)
	})

	t.Run("agent-off-tamper-rebuilt", func(t *testing.T) {
		before := e.tableSnapshot()
		restore := e.agentOff(t)
		out := e.mustOnNode(taintNode, "nft list table inet boxe")
		if !strings.Contains(out, "flags persist") || strings.Contains(out, "owner") {
			t.Fatalf("with boxe-node gone the table is not left in place, unowned:\n%s", out)
		}
		mark := w.mark()
		e.mustOnNode(taintNode, standingDropToAccept(e.nftHandle(t, "pod_interface", "unregistered pod interface")))
		// The kernel keeps persist on an orphaned table; dormant is added to it.
		e.mustOnNode(taintNode, "nft add table inet boxe '{ flags dormant,persist; }'")
		if out := e.mustOnNode(taintNode, "nft list table inet boxe"); !strings.Contains(out, "dormant") {
			t.Fatalf("table not dormant:\n%s", out)
		}
		restore()
		e.mustKubectl("-n", agentNS, "rollout", "status", "ds/"+agentDS, "--timeout=180s")
		eventually(t, "table rebuilt as before", time.Minute, func() (bool, string) {
			out, _ := e.onNode(taintNode, "nft -s list table inet boxe")
			return withoutElements(out) == before, out
		})
		eventually(t, "taint removed", time.Minute, func() (bool, string) { return !e.tainted(), "" })
		states, lines := w.since(mark)
		t.Logf("taint watch:\n%s", strings.Join(lines, "\n"))
		if !slicesContains(states, true) || states[len(states)-1] {
			t.Errorf("taint states %v, want tainted, then untainted", states)
		}
		logs := e.mustKubectl("-n", agentNS, "logs", e.agentPod(taintNode))
		if !strings.Contains(logs, "rule set not as built") {
			t.Errorf("agent log lacks the mismatch:\n%s", logs)
		}
		e.confined(t, guest, target)
	})

	t.Run("unowned-live-tamper-repaired", func(t *testing.T) {
		e.setOwnerMode(t, "never")
		t.Cleanup(func() { e.setOwnerMode(t, "auto") })
		eventually(t, "table rebuilt unowned", time.Minute, func() (bool, string) {
			out, _ := e.onNode(taintNode, "nft list table inet boxe")
			return !strings.Contains(out, "flags"), out
		})
		eventually(t, "taint removed", time.Minute, func() (bool, string) { return !e.tainted(), "" })
		before := e.tableSnapshot()
		mark := w.mark()
		tampered := time.Now()
		e.mustOnNode(taintNode, standingDropToAccept(e.nftHandle(t, "pod_interface", "unregistered pod interface")))
		eventually(t, "table repaired", 30*time.Second, func() (bool, string) {
			out, _ := e.onNode(taintNode, "nft -s list table inet boxe")
			return withoutElements(out) == before, out
		})
		t.Logf("repaired %s after the tamper", time.Since(tampered).Round(100*time.Millisecond))
		eventually(t, "taint removed", time.Minute, func() (bool, string) { return !e.tainted(), "" })
		states, lines := w.since(mark)
		t.Logf("taint watch:\n%s", strings.Join(lines, "\n"))
		if !slicesContains(states, true) || states[len(states)-1] {
			t.Errorf("taint states %v, want tainted, then untainted", states)
		}
		e.confined(t, guest, target)
	})

	if e.tainted() {
		t.Errorf("%s left tainted", taintNode)
	}
}

func slicesContains(s []bool, v bool) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}
