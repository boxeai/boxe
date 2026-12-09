//go:build e2e

// End-to-end: the startup taint boxe.dev/not-enforcing on
// boxe-worker2.
//
// kind cannot add a node to a running cluster, so a "fresh node" is
// simulated: the taint is put back, table inet boxe deleted and boxe-node's
// pod deleted at once, which leaves the node as a new one joins (taint, no
// table, no agent yet). A Sandbox created then must not be scheduled until
// the new agent has rebuilt the table and removed the taint. Then, on the
// running node: re-applying the taint alone keeps new Sandboxes off until
// the agent's next health-checked reconcile, and the agent's table cannot
// be deleted, not even by root on the node.
//
// A failed first install leaving the taint is shown by unit tests
// (internal/nodeagent TestFailedFirstInstallKeepsTheTaint): forcing a
// failure on the cluster would cut a node off its API server.
//
// Runs in namespace boxe-e2e-taint; BOXE_E2E_KEEP=1 keeps it.
package e2e

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	taintNS   = "boxe-e2e-taint"
	taintNode = "boxe-worker2"
	taintKey  = "boxe.dev/not-enforcing"
)

// taintWatch records every change of the node's taint keys as kubectl's
// watch delivers it.
type taintWatch struct {
	mu    sync.Mutex
	lines []string
	cmd   *exec.Cmd
}

func startTaintWatch(t *testing.T, e *env) *taintWatch {
	t.Helper()
	w := &taintWatch{}
	w.cmd = exec.Command("kubectl", "--context", ctx, "get", "node", taintNode, "-w", "-o",
		`jsonpath={.metadata.resourceVersion}{" "}{.spec.taints[*].key}{"\n"}`)
	w.cmd.Env = e.env
	out, err := w.cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := w.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = w.cmd.Process.Kill(); _ = w.cmd.Wait() })
	go func() {
		sc := bufio.NewScanner(out)
		for sc.Scan() {
			w.mu.Lock()
			w.lines = append(w.lines, time.Now().UTC().Format("15:04:05.000")+" "+sc.Text())
			w.mu.Unlock()
		}
	}()
	return w
}

// transitions returns the sequence of taint states (true: tainted) seen
// since mark, collapsing repeats.
func (w *taintWatch) since(mark int) ([]bool, []string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	var states []bool
	lines := append([]string(nil), w.lines[min(mark, len(w.lines)):]...)
	for _, l := range lines {
		s := strings.Contains(l, taintKey)
		if len(states) == 0 || states[len(states)-1] != s {
			states = append(states, s)
		}
	}
	return states, lines
}

func (w *taintWatch) mark() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.lines)
}

func (e *env) tainted() bool {
	out, _ := e.kubectl("get", "node", taintNode, "-o", "jsonpath={.spec.taints[*].key}")
	return strings.Contains(out, taintKey)
}

func (e *env) agentPod(nodeName string) string {
	return strings.TrimSpace(e.mustKubectl("-n", agentNS, "get", "pod", "-l", "app.kubernetes.io/name=boxe-node",
		"--field-selector", "spec.nodeName="+nodeName+",status.phase=Running", "-o", "jsonpath={.items[0].metadata.name}"))
}

// taintSandbox is a claimed Sandbox on taintNode: a template, an empty warm
// pool and a claim of its name, to apply as boxe-controller.
func taintSandbox(name string) string {
	return fmt.Sprintf(`apiVersion: extensions.agents.x-k8s.io/v1beta1
kind: SandboxTemplate
metadata: {name: %[1]s, namespace: %[2]s}
spec:
  networkPolicyManagement: Unmanaged
  podTemplate:
    spec:
      runtimeClassName: kata-qemu
      automountServiceAccountToken: false
      nodeSelector: {kubernetes.io/hostname: %[3]s}
      tolerations: [{key: boxe.dev/sandbox-node, operator: Exists}]
      terminationGracePeriodSeconds: 0
      containers:
      - {name: main, image: python:3.13-alpine, command: [sleep, "3600"], resources: {limits: {memory: 256Mi}}}
---
apiVersion: extensions.agents.x-k8s.io/v1beta1
kind: SandboxWarmPool
metadata: {name: %[1]s, namespace: %[2]s}
spec: {replicas: 0, sandboxTemplateRef: {name: %[1]s}}
---
apiVersion: extensions.agents.x-k8s.io/v1beta1
kind: SandboxClaim
metadata: {name: %[1]s, namespace: %[2]s}
spec: {warmPoolRef: {name: %[1]s}}
`, name, taintNS, taintNode)
}

// taintPending creates a Sandbox and reports whether its pod exists, is
// unbound and the node still tainted, for at least hold, with the scheduler
// citing an untolerated taint.
func (e *env) taintPending(t *testing.T, name string, hold time.Duration) {
	t.Helper()
	e.must([]byte(taintSandbox(name)), "kubectl", append([]string{"--context", ctx}, append(asBoxeController, "apply", "-f", "-")...)...)
	eventually(t, "pod "+name, 2*time.Minute, func() (bool, string) {
		_, err := e.kubectl("-n", taintNS, "get", "pod", name)
		return err == nil, ""
	})
	deadline := time.Now().Add(hold)
	for time.Now().Before(deadline) {
		nodeName := strings.TrimSpace(e.jsonpath("pod", name, taintNS, "{.spec.nodeName}"))
		if nodeName != "" {
			t.Fatalf("pod %s bound to %s on a node that is tainted and not enforcing", name, nodeName)
		}
		if !e.tainted() {
			t.Fatalf("taint gone while no agent runs on %s", taintNode)
		}
		time.Sleep(time.Second)
	}
	ev, _ := e.kubectl("-n", taintNS, "get", "events", "--field-selector", "involvedObject.name="+name+",reason=FailedScheduling",
		"-o", "jsonpath={range .items[*]}{.message}{\"\\n\"}{end}")
	t.Logf("%s unbound for %s; FailedScheduling events:\n%s", name, hold, ev)
	if !strings.Contains(ev, "untolerated taint") {
		t.Errorf("no FailedScheduling event for the taint")
	}
}

// waitScheduledAfterTaint polls until the pod is bound, failing if a bound
// pod is ever seen while the node is still tainted (the pod is read before
// the node, so that would mean it was bound while the taint was present).
func (e *env) waitScheduledAfterTaint(t *testing.T, name string) {
	t.Helper()
	eventually(t, name+" scheduled", 3*time.Minute, func() (bool, string) {
		nodeName := strings.TrimSpace(e.jsonpath("pod", name, taintNS, "{.spec.nodeName}"))
		tainted := e.tainted()
		if nodeName != "" && tainted {
			t.Fatalf("pod %s bound to %s while the node is tainted %s", name, nodeName, taintKey)
		}
		return nodeName == taintNode, fmt.Sprintf("nodeName=%q tainted=%v", nodeName, tainted)
	})
}

// Disruptive, runs alone: taints nodes and changes the boxe-node DaemonSet.
func TestNodeStartupTaint(t *testing.T) {
	e := &env{t: t, env: dockerEnv(t)}
	e.mustKubectl("-n", agentNS, "rollout", "status", "ds/"+agentDS, "--timeout=60s")
	if e.tainted() {
		t.Fatalf("%s is tainted %s before the test", taintNode, taintKey)
	}
	_, _ = e.kubectl("delete", "ns", taintNS, "--wait=true", "--timeout=120s")
	e2eCreateTeamNS(t, taintNS)
	t.Cleanup(func() {
		if t.Failed() && e.tainted() {
			t.Logf("leaving %s tainted: the agent did not remove it", taintNode)
		}
	})
	if os.Getenv("BOXE_E2E_KEEP") == "" {
		t.Cleanup(func() { _, _ = e.kubectl("delete", "ns", taintNS, "--wait=false") })
	}
	w := startTaintWatch(t, e)
	time.Sleep(time.Second)

	t.Run("fresh-node-schedules-nothing-until-enforcing", func(t *testing.T) {
		mark := w.mark()
		old := e.agentPod(taintNode)
		// Keep boxe-node off the node for a while: a node affinity on the
		// DaemonSet (this rolls boxe-node on both nodes).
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
		// The node as it joins: tainted, no table, no agent.
		e.mustKubectl("taint", "node", taintNode, taintKey+":NoSchedule")
		e.mustOnNode(taintNode, "nft delete table inet boxe")
		e.taintPending(t, "taint-fresh", 20*time.Second)

		// The agent comes up: the Sandbox is scheduled only after the taint
		// is gone, and the agent removed it only after applying the table.
		restore()
		e.waitScheduledAfterTaint(t, "taint-fresh")
		e.mustKubectl("-n", agentNS, "rollout", "status", "ds/"+agentDS, "--timeout=120s")
		e.waitPodReady(taintNS, "taint-fresh", 4*time.Minute)
		newPod := e.agentPod(taintNode)
		if newPod == old {
			t.Fatalf("agent pod not replaced")
		}
		logs := e.mustKubectl("-n", agentNS, "logs", newPod)
		applied := strings.Index(logs, `"rule set applied"`)
		removed := strings.Index(logs, "not-enforcing taint removed")
		if applied < 0 || removed < applied {
			t.Errorf("new agent did not apply the rule set before removing the taint:\n%s", logs)
		}
		if out := e.mustOnNode(taintNode, "nft list table inet boxe"); !strings.Contains(out, "boxe-ruleset/v5") {
			t.Errorf("table not rebuilt:\n%s", out)
		}
		states, lines := w.since(mark)
		t.Logf("taint watch:\n%s", strings.Join(lines, "\n"))
		if len(states) < 2 || !states[len(states)-2] || states[len(states)-1] {
			t.Errorf("taint states %v, want tainted, then untainted", states)
		}
	})

	t.Run("reapplied-taint-removed-after-a-health-checked-reconcile", func(t *testing.T) {
		mark := w.mark()
		e.mustKubectl("taint", "node", taintNode, taintKey+":NoSchedule")
		e.must([]byte(taintSandbox("taint-reapplied")), "kubectl", append([]string{"--context", ctx}, append(asBoxeController, "apply", "-f", "-")...)...)
		e.waitScheduledAfterTaint(t, "taint-reapplied")
		states, lines := w.since(mark)
		t.Logf("taint watch:\n%s", strings.Join(lines, "\n"))
		if len(states) < 2 || states[len(states)-1] {
			t.Errorf("taint states %v, want it removed", states)
		}
	})

	t.Run("deleting-the-table-is-refused", func(t *testing.T) {
		// Both Sandboxes registered before the snapshot: the previous subtest
		// waits only for taint-reapplied to be scheduled, and its later
		// registration would otherwise show up as a difference.
		for _, name := range []string{"taint-fresh", "taint-reapplied"} {
			uid := e.jsonpath("pod", name, taintNS, "{.metadata.uid}")
			eventually(t, name+" registered", 2*time.Minute, func() (bool, string) {
				out, _ := e.onNode(taintNode, "nft list table inet boxe")
				return uid != "" && strings.Contains(out, uid), ""
			})
		}
		before := e.mustOnNode(taintNode, "nft -s list table inet boxe")
		mark := w.mark()
		// boxe-node owns the table: not even root on the node can delete it.
		// A table found missing is rebuilt with the node tainted meanwhile
		// (fresh-node-schedules-nothing-until-enforcing); one changed while
		// boxe-node was away is rebuilt as built (TestNodeTamper).
		out, err := e.onNode(taintNode, "nft delete table inet boxe")
		if err == nil || !strings.Contains(out, "Operation not permitted") {
			t.Fatalf("nft delete table: err=%v, want Operation not permitted:\n%s", err, out)
		}
		time.Sleep(5 * time.Second)
		if after := e.mustOnNode(taintNode, "nft -s list table inet boxe"); after != before {
			t.Errorf("table changed:\n%s\n---\n%s", before, after)
		}
		if states, lines := w.since(mark); len(states) > 0 {
			t.Errorf("taint changed after a refused delete: %v\n%s", states, strings.Join(lines, "\n"))
		}
	})

	if e.tainted() {
		t.Errorf("%s left tainted", taintNode)
	}
}
