//go:build e2e

// End-to-end: Cilium is not supported on sandbox nodes. A link named
// cilium_host (a dummy, made from the node) on boxe-worker2 keeps that node
// tainted boxe.dev/not-enforcing and gets a CiliumNotSupported Event on it,
// while boxe-worker, without one, stays untainted and gets none. Removing
// the link clears the taint. The rule set stays in place throughout.
//
// Disruptive: it taints boxe-worker2, so it runs alone.
package e2e

import (
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

const ciliumReason = "CiliumNotSupported"

// ciliumEvents counts the CiliumNotSupported Events boxe-node reported on n.
func (e *env) ciliumEvents(n string) int {
	out, _ := e.kubectl("-n", "default", "get", "events", "--field-selector", "reason="+ciliumReason,
		"-o", `jsonpath={range .items[*]}{.involvedObject.kind} {.involvedObject.name} {.reportingComponent}{"\n"}{end}`)
	c := 0
	for _, l := range strings.Split(out, "\n") {
		if l == "Node "+n+" boxe.dev/boxe-node" {
			c++
		}
	}
	return c
}

func (e *env) nodeTainted(n string) bool {
	out, _ := e.kubectl("get", "node", n, "-o", "jsonpath={.spec.taints[*].key}")
	return strings.Contains(out, taintKey)
}

func TestNodeCiliumDevices(t *testing.T) {
	e := &env{t: t, env: dockerEnv(t)}
	e.mustKubectl("-n", agentNS, "rollout", "status", "ds/"+agentDS, "--timeout=60s")
	for _, n := range []string{node, taintNode} {
		if e.nodeTainted(n) {
			t.Fatalf("%s is tainted %s before the test", n, taintKey)
		}
	}
	const link = "cilium_host"
	_, _ = e.onNode(taintNode, "ip link del "+link+" 2>/dev/null")
	t.Cleanup(func() { _, _ = e.onNode(taintNode, "ip link del "+link+" 2>/dev/null") })
	before := map[string]int{node: e.ciliumEvents(node), taintNode: e.ciliumEvents(taintNode)}

	e.mustOnNode(taintNode, "ip link add "+link+" type dummy")
	t.Run("tainted-with-an-event", func(t *testing.T) {
		eventually(t, taintNode+" tainted and an Event recorded", 60*time.Second, func() (bool, string) {
			tainted, n := e.nodeTainted(taintNode), e.ciliumEvents(taintNode)
			return tainted && n > before[taintNode], "tainted=" + strconv.FormatBool(tainted)
		})
		// Enforcement is unchanged: the rule set is still there.
		if out, err := e.onNode(taintNode, "nft list table inet boxe | head -1"); err != nil || !strings.Contains(out, "table inet boxe") {
			t.Errorf("table inet boxe on %s: %v %s", taintNode, err, out)
		}
	})
	t.Run("clean-node-untouched", func(t *testing.T) {
		// Several reconciles of the clean node have run by now.
		time.Sleep(5 * time.Second)
		if e.nodeTainted(node) {
			t.Errorf("%s, with no Cilium device, is tainted", node)
		}
		if n := e.ciliumEvents(node); n != before[node] {
			t.Errorf("%s got %d CiliumNotSupported Events", node, n-before[node])
		}
	})

	e.mustOnNode(taintNode, "ip link del "+link)
	t.Run("taint-cleared-when-gone", func(t *testing.T) {
		eventually(t, taintNode+" untainted", 2*time.Minute, func() (bool, string) {
			return !e.nodeTainted(taintNode), ""
		})
	})
}

// ciliumCNI: the cluster's CNI is Cilium with legacy host routing
// (BOXE_CNI=cilium, the e2e-cilium workflow), not kind's.
func ciliumCNI() bool { return os.Getenv("BOXE_CNI") == "cilium" }

// inboundDropCounters are the drop counters of table inet boxe that rise
// when other pods, other nodes and the node itself try a Sandbox's port.
// What the kernel routes to the Sandbox's veth is dropped in the forward
// chain. Cilium delivers a pod's or another node's packet with a BPF
// redirect into the veth instead, past that chain: the to-Guest check on
// the veth drops it, and counts nothing.
func inboundDropCounters() []string {
	if ciliumCNI() {
		return []string{"node to sandbox"}
	}
	return []string{"forward to sandbox", "node to sandbox"}
}

// cniApps selects the pods of the node's CNI and service proxy.
func cniApps() []string {
	if ciliumCNI() {
		return []string{"k8s-app=cilium"}
	}
	return []string{"k8s-app=kube-proxy", "app=kindnet"}
}
