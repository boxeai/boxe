//go:build e2e

// End-to-end: ingress delivery in boxe-node. A stand-in Ingress
// Gateway (test/e2e/delivery/client) runs as service account boxe-ingress in
// boxe-system on the control plane, so its podCertificate carries the
// gateway's exact SPIFFE ID. It opens HTTP/2 CONNECTs to boxe-node's
// delivery listener on each sandbox node's address and must reach a Kata
// Guest's port only that way: the direct paths stay dropped, other
// certificates are refused at the handshake, and wrong UIDs, the wrong node,
// an unclaimed warm pod and an undeclared port are refused with their
// reasons and one decision event each. With idl-a's address routed off the
// node by a policy-routing rule on the delivery mark, delivery still
// reaches idl-a: its socket is bound to idl-a's veth.
package e2e

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

const (
	idlNS     = "boxe-e2e-delivery"
	idlClient = "boxe-e2e-idl-client"
	idlPort   = "9444"
	idlFar    = "boxe-worker2"
)

// idlResult is one line of `client probe`.
type idlResult struct {
	Handshake  string `json:"handshake"`
	PeerID     string `json:"peer_id"`
	Status     int    `json:"status"`
	Reason     string `json:"reason"`
	DeliveryID string `json:"delivery_id"`
	Body       string `json:"body"`
	BodyErr    string `json:"body_err"`
	Err        string `json:"err"`
}

// idlTarget names a Sandbox port as the Ingress Gateway would.
type idlTarget struct {
	node, namespace, name, sandboxUID, podUID string
	port                                      int
}

func idlNodeIP(e *env, n string) string {
	return e.jsonpath("node", n, "", `{.status.addresses[?(@.type=="InternalIP")].address}`)
}

func idlProbe(t *testing.T, e *env, pod, podNS, cert string, tg idlTarget, send string) idlResult {
	t.Helper()
	out, err := e.kubectl("-n", podNS, "exec", pod, "--", "/app", "probe",
		"-addr", idlNodeIP(e, tg.node)+":"+idlPort, "-cert", cert,
		"-namespace", tg.namespace, "-name", tg.name, "-sandbox-uid", tg.sandboxUID, "-pod-uid", tg.podUID,
		"-port", fmt.Sprint(tg.port), "-send", send)
	var r idlResult
	if jerr := json.Unmarshal([]byte(strings.TrimSpace(out)), &r); jerr != nil {
		t.Fatalf("probe output %q: %v %v", out, err, jerr)
	}
	return r
}

// idlEvent finds the delivery decision event with this delivery_id in the
// logs of boxe-node on node n.
func idlEvent(t *testing.T, e *env, n, id string) map[string]any {
	t.Helper()
	pod := strings.TrimSpace(e.mustKubectl("-n", agentNS, "get", "pod", "-l", "app.kubernetes.io/name=boxe-node",
		"--field-selector", "spec.nodeName="+n, "-o", "jsonpath={.items[0].metadata.name}"))
	var found []map[string]any
	eventually(t, "decision event "+id, 30*time.Second, func() (bool, string) {
		found = nil
		logs, _ := e.kubectl("-n", agentNS, "logs", pod, "--since=10m")
		for _, l := range strings.Split(logs, "\n") {
			if !strings.Contains(l, id) || !strings.Contains(l, `"boxe.decision"`) {
				continue
			}
			var m map[string]any
			if json.Unmarshal([]byte(l), &m) == nil && m["delivery_id"] == id {
				found = append(found, m)
			}
		}
		return len(found) > 0, ""
	})
	if len(found) != 1 {
		t.Fatalf("%d decision events for %s, want exactly one", len(found), id)
	}
	ev := found[0]
	if ev["stage"] != "delivery" || ev["component"] != "ingress-delivery" || ev["node"] != n {
		t.Fatalf("event %v", ev)
	}
	return ev
}

func idlBuildClient(t *testing.T, e *env) {
	t.Helper()
	bin := t.TempDir()
	build := exec.Command("go", "build", "-o", filepath.Join(bin, "e2e-delivery-client"), "./test/e2e/delivery/client")
	build.Dir = root
	build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+runtime.GOARCH)
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building the client: %v\n%s", err, out)
	}
	e.must(nil, "bash", "-c", fmt.Sprintf(`set -e; cd %s
docker build -q --build-arg CMD=e2e-delivery-client -t boxe/e2e-delivery-client:dev -f Dockerfile %s >/dev/null
hack/image-push.sh boxe/e2e-delivery-client:dev`, root, bin))
}

// Isolated: its own namespace; its stand-in gateway pod in boxe-system is its own and only reads.
func TestIngressDelivery(t *testing.T) {
	parallelSuite(t, guestMiB(3, 512), idlNS)
	e := &env{t: t, env: dockerEnv(t)}
	e.mustKubectl("-n", agentNS, "rollout", "status", "ds/"+agentDS, "--timeout=120s")
	idlBuildClient(t, e)

	_, _ = e.kubectl("delete", "ns", idlNS, "--wait=true", "--timeout=120s")
	_, _ = e.kubectl("-n", agentNS, "delete", "pod", idlClient, "--wait=true", "--timeout=60s")
	md := filepath.Join(root, "test", "e2e", "delivery")
	if os.Getenv("BOXE_E2E_KEEP") == "" {
		t.Cleanup(func() {
			_, _ = e.kubectl("delete", "ns", idlNS, "--wait=false")
			_, _ = e.kubectl("delete", "-f", filepath.Join(md, "gateway.yaml"), "--wait=false", "--ignore-not-found")
		})
	}
	tok := make([]byte, 12)
	_, _ = rand.Read(tok)
	marker := "IDL-" + hex.EncodeToString(tok)
	e2eCreateTeamNS(t, idlNS)
	e.mustKubectl(append(asBoxeController, "apply", "-f", filepath.Join(md, "manifests.yaml"))...)
	e.mustKubectl("-n", idlNS, "create", "configmap", "idl-web", "--from-literal=marker.txt="+marker)
	e.mustKubectl("apply", "-f", filepath.Join(md, "gateway.yaml"))
	e.waitPodReady(agentNS, idlClient, 2*time.Minute)
	e.waitPodReady(idlNS, "intruder", 2*time.Minute)
	e.waitPodReady(idlNS, "idl-outsider", 3*time.Minute)
	for _, p := range []string{"idl-a", "idl-far"} {
		eventually(t, "pod "+p, 4*time.Minute, func() (bool, string) {
			_, err := e.kubectl("-n", idlNS, "get", "pod", p)
			return err == nil, ""
		})
		e.waitPodReady(idlNS, p, 4*time.Minute)
	}
	var warm string
	eventually(t, "warm pool pod", 2*time.Minute, func() (bool, string) {
		out, _ := e.kubectl("-n", idlNS, "get", "pod", "-l", "agents.x-k8s.io/warm-pool-sandbox", "-o", "jsonpath={.items[0].metadata.name}")
		warm = strings.TrimSpace(out)
		return warm != "", out
	})
	e.waitPodReady(idlNS, warm, 4*time.Minute)

	target := func(n, name string, port int) idlTarget {
		return idlTarget{node: n, namespace: idlNS, name: name, port: port,
			sandboxUID: e.jsonpath("sandboxes.agents.x-k8s.io", name, idlNS, "{.metadata.uid}"),
			podUID:     e.jsonpath("pod", name, idlNS, "{.metadata.uid}")}
	}
	a := target(node, "idl-a", 8080)
	far := target(idlFar, "idl-far", 8080)
	aIP := e.jsonpath("pod", "idl-a", idlNS, "{.status.podIP}")
	e.waitRegistered(aIP, a.podUID)
	const get = `GET /marker.txt HTTP/1.0\r\nHost: idl\r\n\r\n`

	gw := func(t *testing.T, tg idlTarget) idlResult {
		t.Helper()
		var r idlResult
		// The registration may trail the pod's readiness by a reconcile, and
		// the Guest's http.server may not be listening yet when the pod is
		// Ready (Sandboxes have exec probes only): both are startup lag and are
		// retried within the window; anything else is the result.
		eventually(t, "delivery to "+tg.name, 30*time.Second, func() (bool, string) {
			r = idlProbe(t, e, idlClient, agentNS, "pod", tg, get)
			return r.Reason != "sandbox_not_registered" && r.Reason != "sandbox_unreachable", fmt.Sprintf("%+v", r)
		})
		return r
	}

	t.Run("delivers-to-the-guest-port", func(t *testing.T) {
		for _, tg := range []idlTarget{a, far} {
			r := gw(t, tg)
			if r.Handshake != "ok" || r.PeerID != "spiffe://boxe.local/ns/boxe-system/sa/boxe-node" {
				t.Fatalf("%s: handshake %+v", tg.name, r)
			}
			if r.Status != 200 || !strings.Contains(r.Body, "HTTP/1.0 200") || !strings.Contains(r.Body, marker) {
				t.Fatalf("%s: %+v", tg.name, r)
			}
			ev := idlEvent(t, e, tg.node, r.DeliveryID)
			sb, _ := ev["sandbox"].(map[string]any)
			peer, _ := ev["peer"].(map[string]any)
			if ev["decision"] != "allow" || ev["reason"] != "delivery_accepted" || sb["pod_uid"] != tg.podUID ||
				sb["spiffe_id"] != "spiffe://boxe.local/ns/"+idlNS+"/sandbox/"+tg.name ||
				peer["spiffe_id"] != "spiffe://boxe.local/ns/boxe-system/sa/boxe-ingress" {
				t.Fatalf("%s: event %v", tg.name, ev)
			}
			t.Logf("%s on %s: 200, Guest answered %q, event %s %s", tg.name, tg.node,
				strings.SplitN(r.Body, "\r\n", 2)[0], ev["decision"], ev["reason"])
		}
	})

	t.Run("only-through-the-listener", func(t *testing.T) {
		// The same Guest port, without the listener: from a pod on another
		// node, from another node's host, from the Sandbox's own node
		// unmarked. All dropped.
		before := e.counters()
		py := fmt.Sprintf("import socket; s=socket.socket(); s.settimeout(3)\ntry:\n s.connect(('%s', 8080)); print('CONN'+'ECTED')\nexcept Exception as x: print('ERR', x)", aIP)
		if out, _ := e.kubectl("-n", idlNS, "exec", "idl-outsider", "--", "python3", "-c", py); strings.Contains(out, "CONNECTED") {
			t.Errorf("a pod on another node reached the Guest port: %s", out)
		} else {
			t.Logf("pod on the control plane: %s", strings.TrimSpace(out))
		}
		for _, n := range []string{other, idlFar, node} {
			if out, err := e.onNode(n, "curl -sS -m 3 http://"+aIP+":8080/marker.txt"); err == nil || strings.Contains(out, marker) {
				t.Errorf("host of %s reached the Guest port unmarked: %s", n, out)
			}
		}
		after := e.counters()
		for _, c := range []string{"node to sandbox"} {
			if after[c] <= before[c] {
				t.Errorf("counter %q did not increase (%d -> %d)", c, before[c], after[c])
			}
		}
		// The delivery listener is the node's, on the node's address only.
		if out := e.mustOnNode(node, "ss -Hltn"); !strings.Contains(out, idlNodeIP(e, node)+":"+idlPort+" ") {
			t.Errorf("delivery listener not on %s:%s:\n%s", idlNodeIP(e, node), idlPort, out)
		}
	})

	t.Run("other-certificates-refused", func(t *testing.T) {
		metric := func() string {
			out, _ := e.onNode(node, "curl -s http://127.0.0.1:9465/metrics | grep '^boxe_ingress_delivery_handshake_failures_total'")
			return strings.TrimSpace(out)
		}
		before := metric()
		for _, c := range []struct{ what, pod, ns, cert string }{
			{"another component's certificate", "intruder", idlNS, "pod"},
			{"the gateway's SPIFFE ID from an untrusted CA", idlClient, agentNS, "selfsigned"},
			{"no client certificate", idlClient, agentNS, "none"},
		} {
			r := idlProbe(t, e, c.pod, c.ns, c.cert, a, get)
			if r.Handshake == "ok" || r.Status != 0 || strings.Contains(r.Body, marker) {
				t.Errorf("%s: accepted: %+v", c.what, r)
			} else {
				t.Logf("%s: %s", c.what, r.Handshake)
			}
		}
		if after := metric(); after == before {
			t.Errorf("handshake failures not counted: %q -> %q", before, after)
		}
	})

	t.Run("refusals", func(t *testing.T) {
		wrongSbx, wrongPod := a, a
		wrongSbx.sandboxUID = far.sandboxUID
		wrongPod.podUID = far.podUID
		wrongNode := far
		wrongNode.node = node
		unclaimed := target(node, warm, 8080)
		undeclared, closed := a, a
		undeclared.port, closed.port = 9090, 8081
		for _, c := range []struct {
			what   string
			tg     idlTarget
			status int
			reason string
		}{
			{"wrong Sandbox UID", wrongSbx, 403, "sandbox_uid_mismatch"},
			{"wrong pod UID", wrongPod, 403, "pod_uid_mismatch"},
			{"wrong node", wrongNode, 403, "pod_not_on_node"},
			{"unclaimed warm pod", unclaimed, 403, "sandbox_not_claimed"},
			{"undeclared port", undeclared, 403, "port_not_exposed"},
			{"declared port with nothing listening", closed, 502, "sandbox_unreachable"},
		} {
			r := idlProbe(t, e, idlClient, agentNS, "pod", c.tg, get)
			if r.Handshake != "ok" || r.Status != c.status || r.Reason != c.reason || r.Body != "" {
				t.Errorf("%s: %+v, want %d %s", c.what, r, c.status, c.reason)
				continue
			}
			ev := idlEvent(t, e, c.tg.node, r.DeliveryID)
			if ev["decision"] != "deny" || ev["reason"] != c.reason {
				t.Errorf("%s: event %v", c.what, ev)
			}
			t.Logf("%s: %d %s", c.what, r.Status, r.Reason)
		}
	})

	t.Run("deleted-sandbox-refused", func(t *testing.T) {
		// Deleting the claim deletes its Sandbox.
		e.mustKubectl("-n", idlNS, "delete", "sandboxclaims.extensions.agents.x-k8s.io", "idl-far", "--wait=false")
		eventually(t, "delivery to the deleted Sandbox refused", 90*time.Second, func() (bool, string) {
			r := idlProbe(t, e, idlClient, agentNS, "pod", far, get)
			if r.Handshake == "ok" && r.Status >= 400 && !strings.Contains(r.Body, marker) {
				t.Logf("after deletion: %d %s", r.Status, r.Reason)
				return true, ""
			}
			return false, fmt.Sprintf("%+v", r)
		})
	})

	t.Run("misrouted-delivery-stays-on-the-veth", func(t *testing.T) {
		// Policy routing on the delivery mark sends idl-a's address off the
		// node, to the control plane, which claims that address and answers
		// on 8080 (with loose reverse-path filtering on the node's uplink,
		// as the AWS VPC CNI sets it). A marked socket that is not bound to
		// a device goes there; delivery's socket is bound to idl-a's veth
		// and still reaches idl-a.
		e.installPlant(t, node, other)
		cp := e.nodeIP(other)
		rp := strings.TrimSpace(e.mustOnNode(node, "cat /proc/sys/net/ipv4/conf/eth0/rp_filter"))
		t.Cleanup(func() {
			_, _ = e.onNode(node, "ip rule del fwmark 0xb0e lookup 4243; ip route flush table 4243; echo "+rp+" > /proc/sys/net/ipv4/conf/eth0/rp_filter")
			_, _ = e.onNode(other, "ip addr del "+aIP+"/32 dev lo")
		})
		e.mustOnNode(other, "ip addr add "+aIP+"/32 dev lo")
		e.mustOnNode(node, "echo 2 > /proc/sys/net/ipv4/conf/eth0/rp_filter && ip route add "+aIP+"/32 via "+cp+" dev eth0 table 4243 && ip rule add fwmark 0xb0e lookup 4243 pref 100")
		misrouted := e.background(t, other, "tcpserve "+aIP+":8080 120 'HTTP/1.0 200 OK\r\n\r\nMISROUTED'")
		e.background(t, node, "dialmark "+aIP+":8080 5")
		eventually(t, "an unbound marked socket misrouted to the control plane", 20*time.Second, func() (bool, string) {
			out := misrouted()
			return strings.Contains(out, "connection from"), out
		})
		before := strings.Count(misrouted(), "connection from")
		r := gw(t, a)
		if r.Status != 200 || !strings.Contains(r.Body, marker) || strings.Contains(r.Body, "MISROUTED") {
			t.Errorf("delivery to idl-a with its address routed off the node: %+v", r)
		}
		if after := strings.Count(misrouted(), "connection from"); after != before {
			t.Errorf("delivery reached the control plane:\n%s", misrouted())
		}
	})

	nodes := e.mustKubectl("get", "nodes")
	if strings.Contains(nodes, "NotReady") {
		t.Errorf("a node went NotReady:\n%s", nodes)
	}
}
