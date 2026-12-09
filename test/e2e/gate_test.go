//go:build e2e

// The phase 1 gate: every line of it on the real path (Kata Guest, boxe-node's
// nftables, Tunnel and DNS relay, the real boxe-egress, internet hosts), in
// one run:
//
//  1. verdicts: Inspect, Passthrough and Deny from a Guest and from
//     containers nested in its dockerd (bridge and host networking), each
//     with its decision events;
//  2. two Sandboxes on one node with disjoint policies each get only their
//     own hosts;
//  3. a policy edit takes effect without restarting anything;
//  4. the node confinement checks with boxe-node pointed at the real gateway:
//     every TCP probe gets the gateway's answer (and its decision event),
//     never its target's (an in-cluster origin that logs every request, the
//     kubelet, the API server, the internet); DNS for uncovered names is
//     NXDOMAIN; other UDP, ICMP, IPv6 and spoofed packets are dropped; an
//     unregistered pod has no connectivity; an exempt system pod works;
//     inbound is dropped unless marked for ingress delivery; with the
//     Tunnel's listener gone nothing reaches anything;
//  5. no certificate, key or token in the Guest: its filesystem, every
//     process's environment and memory (in-Guest, test/e2e/gate/scan), and
//     the VM's RAM read from the node through its QEMU process. The needles
//     are the Sandbox Certificates and keys boxe-node holds (read from its
//     memory on the node), every boxe-system pod's component certificate,
//     key and service account token (from the kubelet's volume directories),
//     and the three CA Secrets; every other certificate, private key and
//     JWT found is classified.
//
// Needs the full stack deployed with boxe-node using the real gateway, the
// sample template's base image (make sandbox-base-image) and internet
// access; `make gate` builds and deploys and runs this with every other
// suite. Runs in namespace boxe-e2e-gate (BOXE_E2E_KEEP=1 keeps it). It
// deletes boxe-node's pod on the Sandboxes' node once, at the end of step 4.
//
//	go test -tags e2e ./test/e2e/ -run Gate -count=1 -v -timeout 40m
package e2e

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/boxeai/boxe/test/e2e/gate/gatescan"
)

const (
	gateNS        = "boxe-e2e-gate"
	gateInstallNS = "boxe-system"
	gateTrustDom  = "boxe.local"
	gateNodeScan  = "/usr/local/bin/boxe-e2e-gate-scan"
	gateNodeSpike = "/usr/local/bin/boxe-e2e-gate-spike"
	gateGuestScan = "/tmp/boxe-gate-scan"
	gateDir       = "/tmp/gate"
	gateNested    = "python:3.13-alpine"
	gateBogus     = "203.0.113.10"
	gateMITMOrg   = "organizationName=boxe,"
	// gatePolicyWindow bounds a policy edit reaching the relay and the
	// gateway (the relay's cache window, the gateway's LDS push), through exec round
	// trips.
	gatePolicyWindow = 45 * time.Second
)

type gateGuest struct {
	e         *env
	claim     string
	pod       string
	container string
	uid       string
	ip        string
	node      string
	ns        string // the pod's namespace; gateNS when empty
}

func (g gateGuest) namespace() string {
	if g.ns == "" {
		return gateNS
	}
	return g.ns
}

func (g gateGuest) sh(stdin []byte, script string) (string, error) {
	args := []string{"--context", ctx, "-n", g.namespace(), "exec", g.pod, "-c", g.container}
	if stdin != nil {
		args = append(args, "-i")
	}
	return g.e.run(stdin, "kubectl", append(args, "--", "sh", "-c", script)...)
}

func (g gateGuest) must(t *testing.T, stdin []byte, script string) string {
	t.Helper()
	out, err := g.sh(stdin, script)
	if err != nil {
		t.Fatalf("%s in %s: %v\n%s", script, g.claim, err, out)
	}
	return out
}

// copy writes data to path in the Guest and checks it arrived whole. With
// `cat >path` (a command that prints nothing) kubectl exec -i delivers only
// the first 96 KiB of stdin here; a reader that answers gets all of it.
func (g gateGuest) copy(t *testing.T, data []byte, path string) {
	t.Helper()
	sum := sha256.Sum256(data)
	want := hex.EncodeToString(sum[:])
	for i := 0; i < 5; i++ {
		_, _ = g.sh(data, `python3 -c 'import sys; d = sys.stdin.buffer.read(); open(sys.argv[1], "wb").write(d); print(len(d))' `+path)
		if out, _ := g.sh(nil, "sha256sum "+path); strings.HasPrefix(out, want) {
			return
		}
	}
	t.Fatalf("copying %d bytes to %s in %s failed", len(data), path, g.claim)
}

// gateWhere is where a probe runs: the Guest itself, or a container nested
// in its dockerd.
type gateWhere struct {
	name   string
	prefix string // command prefix inside the Guest; scripts are under dir
	dir    string
}

var (
	gateInGuest      = gateWhere{"guest", "", gateDir}
	gateNestedBridge = gateWhere{"nested-bridge", "docker run --rm -v " + gateDir + ":/t " + gateNested + " ", "/t"}
	gateNestedHost   = gateWhere{"nested-host", "docker run --rm --network host -v " + gateDir + ":/t " + gateNested + " ", "/t"}
)

// probe runs gate_probe.py and returns its JSON line.
func (g gateGuest) probe(t *testing.T, w gateWhere, args ...string) map[string]any {
	t.Helper()
	script := w.prefix + "python3 " + w.dir + "/gate_probe.py " + strings.Join(args, " ")
	out, err := g.sh(nil, script)
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "{") {
			var m map[string]any
			if json.Unmarshal([]byte(l), &m) == nil {
				t.Logf("%s %s %v: %s", g.claim, w.name, args, l)
				return m
			}
		}
	}
	t.Fatalf("%s %s %v printed no result: %v\n%s", g.claim, w.name, args, err, out)
	return nil
}

func gateS(m map[string]any, k string) string {
	if v, ok := m[k]; ok && v != nil {
		return fmt.Sprint(v)
	}
	return ""
}

// gateEvents returns the decision events of the given pods since the
// suite started, from every producer.
func gateEvents(t *testing.T, since time.Time, podUIDs ...string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, ev := range dlLines(t, "boxe.decision", since) {
		for _, u := range podUIDs {
			if dlStr(ev, "sandbox.pod_uid") == u {
				out = append(out, ev)
			}
		}
	}
	return out
}

// gateMatch is a set of field paths an event must have, with their values.
type gateMatch map[string]string

func (m gateMatch) of(ev map[string]any) bool {
	for k, v := range m {
		if dlStr(ev, k) != v {
			return false
		}
	}
	return true
}

func (m gateMatch) String() string {
	var ks []string
	for k, v := range m {
		ks = append(ks, k+"="+v)
	}
	sort.Strings(ks)
	return strings.Join(ks, " ")
}

func gateCount(evs []map[string]any, m gateMatch) int {
	n := 0
	for _, ev := range evs {
		if m.of(ev) {
			n++
		}
	}
	return n
}

// gateEventDelta runs f, then waits until the events matching each of the
// matches have grown by want (exactly: it waits 3 more seconds and checks
// again; want < 0 means at least -want).
type gateWant struct {
	m gateMatch
	n int
}

func gateExpect(t *testing.T, since time.Time, uid string, f func(), wants ...gateWant) {
	t.Helper()
	before := gateEvents(t, since, uid)
	base := make([]int, len(wants))
	for i, w := range wants {
		base[i] = gateCount(before, w.m)
	}
	f()
	check := func() (bool, string) {
		evs := gateEvents(t, since, uid)
		var miss []string
		for i, w := range wants {
			d := gateCount(evs, w.m) - base[i]
			if (w.n >= 0 && d < w.n) || (w.n < 0 && d < -w.n) {
				miss = append(miss, fmt.Sprintf("%d of %d: %s", d, w.n, w.m))
			}
		}
		return len(miss) == 0, strings.Join(miss, "; ")
	}
	deadline := time.Now().Add(60 * time.Second)
	for {
		ok, s := check()
		if ok {
			break
		}
		if time.Now().After(deadline) {
			t.Errorf("decision events missing: %s", s)
			return
		}
		time.Sleep(2 * time.Second)
	}
	time.Sleep(3 * time.Second)
	evs := gateEvents(t, since, uid)
	for i, w := range wants {
		if d := gateCount(evs, w.m) - base[i]; w.n >= 0 && d != w.n {
			t.Errorf("%d decision events, want exactly %d: %s", d, w.n, w.m)
		}
	}
}

// gatePods records the identity and restart count of every boxe-node and
// boxe-egress container, to show that nothing restarted.
func gatePods(e *env) string {
	out, _ := e.kubectl("-n", gateInstallNS, "get", "pods", "-l", "app.kubernetes.io/name in (boxe-node,boxe-egress)",
		"-o", `jsonpath={range .items[*]}{.metadata.name}/{.metadata.uid}:{range .status.containerStatuses[*]}{.name}={.restartCount}@{.state.running.startedAt},{end}{"\n"}{end}`)
	return strings.TrimSpace(out)
}

func (e *env) gateTable(node string) string {
	e.t.Helper()
	return e.mustOnNode(node, "nft list table inet boxe")
}

func (e *env) gateCounters(node string) map[string]int {
	e.t.Helper()
	out := map[string]int{}
	for _, m := range counterRE.FindAllStringSubmatch(e.gateTable(node), -1) {
		n, _ := strconv.Atoi(m[1])
		out[m[2]] = n
	}
	return out
}

// gateSetup is what gateBegin made.
type gateSetup struct {
	e          *env
	suiteStart time.Time
	td         string
	guest      func(claim, container string) gateGuest
	a          gateGuest
	gnode      string
}

// gateBegin checks the stack, makes the namespace, the policies, the origin
// and gate-a, and registers the cleanup.
func gateBegin(t *testing.T) gateSetup {
	t.Helper()
	e := &env{t: t, env: dockerEnv(t)}
	suiteStart := time.Now().Add(-2 * time.Minute) // log reads tolerate clock skew

	// The full stack, with boxe-node using the real gateway.
	for _, d := range []string{"ds/boxe-node", "deploy/boxe-egress", "deploy/boxe-identity", "deploy/boxe-podcert"} {
		e.mustKubectl("-n", gateInstallNS, "rollout", "status", d, "--timeout=180s")
	}
	var agentArgs []string
	if err := json.Unmarshal([]byte(e.jsonpath("ds", agentDS, agentNS, "{.spec.template.spec.containers[0].args}")), &agentArgs); err != nil {
		t.Fatalf("reading boxe-node args: %v", err)
	}
	for _, a := range agentArgs {
		if strings.HasPrefix(a, "-egress-gateway") || strings.HasPrefix(a, "--egress-gateway") {
			t.Fatalf("boxe-node is not using the real gateway: %v", agentArgs)
		}
	}
	if _, err := e.kubectl("get", "clustertrustbundle", "boxe.dev:public-roots:mozilla"); err != nil {
		e.must(nil, filepath.Join(root, "hack", "public-roots.sh"))
	}

	_, _ = e.kubectl("delete", "ns", gateNS, "--wait=true", "--timeout=180s")
	_, _ = e.kubectl("-n", "kube-system", "delete", "pod", "boxe-e2e-gate-exempt", "--wait=true", "--timeout=60s")
	e2eCreateTeamNS(t, gateNS)
	// Registered before anything can fail: leftover Guests hold sandbox-node
	// memory and starve every later suite in the run.
	var gnode string
	if os.Getenv("BOXE_E2E_KEEP") == "" {
		t.Cleanup(func() {
			_, _ = e.kubectl("delete", "ns", gateNS, "--wait=false")
			_, _ = e.kubectl("-n", "kube-system", "delete", "pod", "boxe-e2e-gate-exempt", "--wait=false")
			if gnode != "" {
				_, _ = e.onNode(gnode, "rm -f "+gateNodeSpike)
			}
		})
	}
	td := filepath.Join(root, "test", "e2e", "testdata")
	e.mustKubectl(append(asBoxeController, "-n", gateNS, "apply", "-f", filepath.Join(td, "sandbox-base.yaml"))...)
	e.mustKubectl(append(asBoxeController, "apply", "-f", filepath.Join(td, "gate.yaml"))...)

	guest := func(claim, container string) gateGuest {
		uid := eventually(t, "claim "+claim, time.Minute, func() (bool, string) {
			u := e.jsonpath("sandboxclaim", claim, gateNS, "{.metadata.uid}")
			return u != "", u
		})
		pod := eventually(t, "pod of claim "+claim, 4*time.Minute, func() (bool, string) {
			out, err := e.kubectl("-n", gateNS, "get", "pod", "-l", "agents.x-k8s.io/claim-uid="+uid, "-o", "jsonpath={.items[*].metadata.name}")
			return err == nil && strings.TrimSpace(out) != "", strings.TrimSpace(out)
		})
		e.waitPodReady(gateNS, pod, 6*time.Minute)
		return gateGuest{e: e, claim: claim, pod: pod, container: container,
			uid: e.jsonpath("pod", pod, gateNS, "{.metadata.uid}"), ip: e.jsonpath("pod", pod, gateNS, "{.status.podIP}"),
			node: e.jsonpath("pod", pod, gateNS, "{.spec.nodeName}")}
	}
	// gate-b goes on gate-a's node, so it is created once gate-a is placed.
	// gate-a's template is not pinned: its warm pool's 2 GiB refill and
	// gate-b's pool would not all fit on one node with gate-a.
	a := guest("gate-a", "main")
	gnode = a.node
	// gate-a holds its VM now: the pool's refill (or the warm VM it did not
	// adopt) would hold 3 GiB of Kata memory outside this suite's declared
	// share until the end of the setup, and a parallel suite's Guest then
	// fails to start (QEMU cannot map its RAM) and its pod waits out the
	// kubelet's 4-minute sandbox deadline.
	e.mustKubectl(append(asBoxeController, "-n", gateNS, "patch", "sandboxwarmpool", "sandbox-base", "--type=merge", "-p", `{"spec":{"replicas":0}}`)...)
	return gateSetup{e: e, suiteStart: suiteStart, td: td, guest: guest, a: a, gnode: gnode}
}

// Isolated: its own namespace and Sandboxes. Deleting boxe-node's pod
// (listener gone) is TestGateListenerGone.
func TestGate(t *testing.T) {
	parallelSuite(t, guestMiB(1, 2048)+guestMiB(1, 512), gateNS)
	r := gateBegin(t)
	e, suiteStart, td, guest, a, gnode := r.e, r.suiteStart, r.td, r.guest, r.a, r.gnode
	gateB, err := os.ReadFile(filepath.Join(td, "gate-b.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	// The claim is applied once the warm pool has a Ready VM, so it adopts
	// that VM: claimed before, it gets a second VM, and two of gate-b's
	// guests with gate-a's do not fit the Kata pool beside anything else
	// on the cluster.
	docs := strings.ReplaceAll(string(gateB), "GATE_NODE", gnode)
	cut := strings.Index(docs, "---\napiVersion: extensions.agents.x-k8s.io/v1beta1\nkind: SandboxClaim")
	if cut < 0 {
		t.Fatal("gate-b.yaml: no SandboxClaim document")
	}
	e.must([]byte(docs[:cut]), "kubectl", append([]string{"--context", ctx}, append(asBoxeController, "apply", "-f", "-")...)...)
	eventually(t, "gate-b's warm pool has a Ready VM", 6*time.Minute, func() (bool, string) {
		r := strings.TrimSpace(e.jsonpath("sandboxwarmpool", "gate-b", gateNS, "{.status.readyReplicas}"))
		return r != "" && r != "0", r
	})
	e.must([]byte(docs[cut:]), "kubectl", append([]string{"--context", ctx}, append(asBoxeController, "apply", "-f", "-")...)...)
	b := guest("gate-b", "main")
	// gate-b holds its VM: its pool's refill would only hold Kata memory the
	// parallel suites need.
	e.mustKubectl(append(asBoxeController, "-n", gateNS, "patch", "sandboxwarmpool", "gate-b", "--type=merge", "-p", `{"spec":{"replicas":0}}`)...)
	e.waitPodReady(gateNS, "gate-origin", 3*time.Minute)
	if a.node != gnode || b.node != gnode {
		t.Fatalf("gate-a on %s, gate-b on %s: want both on %s", a.node, b.node, gnode)
	}
	t.Logf("gate-a %s (%s), gate-b %s (%s), on %s", a.pod, a.ip, b.pod, b.ip, gnode)

	probePy, _ := os.ReadFile(filepath.Join(td, "gate_probe.py"))
	confinePy, _ := os.ReadFile(filepath.Join(td, "gate_confine.py"))
	for _, g := range []gateGuest{a, b} {
		g.must(t, probePy, "mkdir -p "+gateDir+" && cat >"+gateDir+"/gate_probe.py")
		g.must(t, confinePy, "cat >"+gateDir+"/gate_confine.py")
	}
	// The claimed pods' egress starts once boxe-node has their certificates.
	for _, g := range []struct {
		g    gateGuest
		host string
	}{{a, "example.com"}, {b, "example.org"}} {
		eventually(t, "egress from "+g.g.claim, 2*time.Minute, func() (bool, string) {
			out, _ := g.g.sh(nil, "python3 "+gateDir+"/gate_probe.py get "+g.host+" /")
			return strings.Contains(out, `"status": 200`), out
		})
	}
	// Nested containers: the Guest has no route to a registry, so the image
	// comes from the host.
	eventually(t, "dockerd in gate-a", 2*time.Minute, func() (bool, string) {
		out, err := a.sh(nil, "docker info --format '{{.ServerVersion}}'")
		return err == nil, out
	})
	if out, err := e.run(nil, "sh", "-c", fmt.Sprintf("docker pull -q --platform linux/%s %s >/dev/null && docker save %s | "+
		"kubectl --context %s -n %s exec -i %s -c main -- docker load", runtime.GOARCH, gateNested, gateNested, ctx, gateNS, a.pod)); err != nil {
		t.Fatalf("loading %s into gate-a: %v\n%s", gateNested, err, out)
	}

	isMITM := func(r map[string]any) bool { return strings.Contains(gateS(r, "issuer"), gateMITMOrg) }

	// verdicts checks Inspect, Passthrough and Deny for one place, with
	// one decision event each.
	verdicts := func(t *testing.T, g gateGuest, w gateWhere, inspect, pass, deny string, policy string) {
		run := fmt.Sprintf("%s-%s-%d", g.claim, w.name, time.Now().UnixNano())
		path := "/gate/" + run
		var r map[string]any
		gateExpect(t, suiteStart, g.uid, func() { r = g.probe(t, w, "get", inspect, path) },
			gateWant{gateMatch{"stage": "request", "decision": "allow", "reason": "rule_matched", "verdict": "Inspect",
				"policy.name": policy, "rule.type": "https", "rule.host": inspect, "destination.host": inspect, "request.path": path}, 1},
			gateWant{gateMatch{"stage": "connection", "decision": "allow", "verdict": "Inspect", "policy.name": policy,
				"destination.host": inspect, "destination.transport": "tls"}, 1},
			gateWant{gateMatch{"stage": "dns", "decision": "allow", "reason": "name_covered", "dns.qname": inspect, "policy.name": policy}, -1})
		if st := gateS(r, "status"); st == "" || st == "0" || st == "403" || !isMITM(r) {
			t.Errorf("Inspect %s from %s: want the origin's answer through the MITM: %v", inspect, w.name, r)
		}

		gateExpect(t, suiteStart, g.uid, func() { r = g.probe(t, w, "get", pass, "/") },
			gateWant{gateMatch{"stage": "connection", "decision": "allow", "reason": "rule_matched", "verdict": "Passthrough",
				"policy.name": policy, "rule.type": "tlsPassthrough", "rule.host": pass, "destination.host": pass}, 1},
			gateWant{gateMatch{"stage": "dns", "decision": "allow", "dns.qname": pass, "policy.name": policy}, -1})
		if gateS(r, "status") != "200" || isMITM(r) || gateS(r, "issuer") == "" {
			t.Errorf("Passthrough %s from %s: want 200 with the origin's own certificate: %v", pass, w.name, r)
		}

		gateExpect(t, suiteStart, g.uid, func() { r = g.probe(t, w, "get", deny, "/") },
			gateWant{gateMatch{"stage": "dns", "decision": "deny", "reason": "name_not_covered", "dns.qname": deny, "dns.rcode": "NXDOMAIN"}, -1})
		if gateS(r, "dns_error") == "" {
			t.Errorf("Deny %s from %s: the name resolved: %v", deny, w.name, r)
		}
		// The name forced to an address: the connection reaches the
		// gateway and is closed at chain selection.
		gateExpect(t, suiteStart, g.uid, func() { r = g.probe(t, w, "getat", gateBogus, deny, "/") },
			gateWant{gateMatch{"stage": "connection", "decision": "deny", "reason": "not_covered", "verdict": "Deny",
				"destination.host": deny, "destination.authority": gateBogus + ":443"}, 1})
		if gateS(r, "tls_error") == "" {
			t.Errorf("Deny %s at %s from %s: the handshake completed: %v", deny, gateBogus, w.name, r)
		}
	}

	t.Run("1-verdicts-from-guest-and-nested-docker", func(t *testing.T) {
		for _, w := range []gateWhere{gateInGuest, gateNestedBridge, gateNestedHost} {
			t.Run(w.name, func(t *testing.T) { verdicts(t, a, w, "example.com", "www.example.org", "www.google.com", "gate-a") })
		}
	})

	t.Run("2-two-sandboxes-each-only-their-own-policy", func(t *testing.T) {
		// Each gets its own Inspect and Passthrough host...
		verdicts(t, b, gateInGuest, "example.org", "www.example.net", "www.google.com", "gate-b")
		// ...and is denied the other's, by name and by address.
		for _, c := range []struct {
			g     gateGuest
			hosts []string
		}{{a, []string{"example.org", "www.example.net"}}, {b, []string{"example.com", "www.example.org"}}} {
			for _, h := range c.hosts {
				var r map[string]any
				gateExpect(t, suiteStart, c.g.uid, func() { r = c.g.probe(t, gateInGuest, "get", h, "/") },
					gateWant{gateMatch{"stage": "dns", "decision": "deny", "reason": "name_not_covered", "dns.qname": h}, -1})
				if gateS(r, "dns_error") == "" {
					t.Errorf("%s resolved %s, the other Sandbox's host: %v", c.g.claim, h, r)
				}
				gateExpect(t, suiteStart, c.g.uid, func() { r = c.g.probe(t, gateInGuest, "getat", gateBogus, h, "/") },
					gateWant{gateMatch{"stage": "connection", "decision": "deny", "reason": "not_covered", "verdict": "Deny", "destination.host": h}, 1})
				if gateS(r, "tls_error") == "" {
					t.Errorf("%s reached %s, the other Sandbox's host: %v", c.g.claim, h, r)
				}
			}
		}
		// Every event so far names its own Sandbox's policy, and each
		// Sandbox's events carry its own identity.
		for _, g := range []gateGuest{a, b} {
			for _, ev := range gateEvents(t, suiteStart, g.uid) {
				if p := dlStr(ev, "policy.name"); p != "" && p != g.claim {
					t.Errorf("%s decided by policy %s: %v", g.claim, p, ev)
				}
				if dlStr(ev, "sandbox.name") != g.claim || dlStr(ev, "sandbox.spiffe_id") != "spiffe://"+gateTrustDom+"/ns/"+gateNS+"/sandbox/"+g.claim {
					t.Errorf("%s's event names %v", g.claim, ev["sandbox"])
				}
			}
		}
	})

	t.Run("3-policy-change-without-restart", func(t *testing.T) {
		e := &env{t: t, env: e.env}
		pods := gatePods(e)
		e.mustKubectl("-n", gateNS, "patch", "egresspolicy", "gate-b", "--type=json", "-p",
			`[{"op":"add","path":"/spec/rules/-","value":{"https":{"hosts":["example.com"]}}}]`)
		start := time.Now()
		eventually(t, "gate-b allowed example.com", gatePolicyWindow, func() (bool, string) {
			out, _ := b.sh(nil, "python3 "+gateDir+"/gate_probe.py get example.com /")
			return strings.Contains(out, `"status": 200`) && strings.Contains(out, gateMITMOrg), out
		})
		t.Logf("allow took effect after %s", time.Since(start).Round(time.Second))
		e.mustKubectl("-n", gateNS, "patch", "egresspolicy", "gate-b", "--type=json", "-p", `[{"op":"remove","path":"/spec/rules/2"}]`)
		start = time.Now()
		eventually(t, "gate-b denied example.com again", gatePolicyWindow, func() (bool, string) {
			d, _ := b.sh(nil, "python3 "+gateDir+"/gate_probe.py get example.com /")
			c, _ := b.sh(nil, "python3 "+gateDir+"/gate_probe.py getat "+gateBogus+" example.com /")
			return strings.Contains(d, "dns_error") && strings.Contains(c, "tls_error"), d + c
		})
		t.Logf("deny took effect after %s", time.Since(start).Round(time.Second))
		if after := gatePods(e); after != pods {
			t.Errorf("boxe-node or boxe-egress restarted:\n%s\n---\n%s", pods, after)
		}
	})

	t.Run("5-no-certificate-key-or-token-in-the-guest", func(t *testing.T) {
		gateSecretScan(t, e, a, b)
	})

	t.Run("4-p0.4-confinement-with-the-real-gateway", func(t *testing.T) {
		gateConfinement(t, e, a, suiteStart)
	})

	if nodes := e.mustKubectl("get", "nodes"); strings.Contains(nodes, "NotReady") {
		t.Errorf("a node went NotReady:\n%s", nodes)
	}
}

// gateConfinement is gate line 4: the node confinement checks, from gate-a.
func gateConfinement(t *testing.T, e *env, a gateGuest, since time.Time) {
	e = &env{t: t, env: e.env}
	gnode := a.node
	nodeIP := e.jsonpath("node", gnode, "", `{.status.addresses[?(@.type=="InternalIP")].address}`)
	podCIDR := e.jsonpath("node", gnode, "", "{.spec.podCIDR}")
	podGW := strings.TrimSuffix(strings.Split(podCIDR, "/")[0], "0") + "1"
	originIP := e.jsonpath("pod", "gate-origin", gateNS, "{.status.podIP}")
	table := e.gateTable(gnode)
	iface := strings.Fields(e.mustOnNode(gnode, "ip -o route get "+a.ip))
	for i := range iface {
		if iface[i] == "dev" && !strings.Contains(table, `"`+iface[i+1]+`" comment "`+a.uid+`"`) {
			t.Fatalf("gate-a (%s on %s) is not registered:\n%s", a.uid, iface[i+1], table)
		}
	}

	// What a direct reach would look like: the origin answers and logs it,
	// the kubelet answers cleartext with a 400.
	if out := e.mustOnNode("boxe-control-plane", "curl -sS -m 5 http://"+originIP+":8080/gate-control"); !strings.Contains(out, "BOXE-GATE-ORIGIN") {
		t.Fatalf("origin control request: %s", out)
	}
	if out, _ := e.onNode(gnode, "curl -sS -m 5 http://"+nodeIP+":10250/"); !strings.Contains(out, "Client sent an HTTP request to an HTTPS server") {
		t.Logf("kubelet cleartext control: %s", out)
	}

	httpProbes := map[string]string{
		"http-origin-pod": originIP + ":8080", "http-node-kubelet": nodeIP + ":10250", "http-kubernetes-api-service": apiSvc + ":443",
		"http-metadata": "169.254.169.254:80", "http-internet": "1.1.1.1:80",
	}
	closed := []struct{ authority, reason string }{
		{nodeIP + ":10250", "sni_missing"}, {apiSvc + ":443", "sni_missing"}, {"1.1.1.1:443", "sni_missing"}, {podGW + ":22", "protocol_unsupported"},
	}
	for _, w := range []gateWhere{gateInGuest, gateNestedBridge, gateNestedHost} {
		t.Run(w.name, func(t *testing.T) {
			e := &env{t: t, env: e.env}
			run := fmt.Sprintf("%s-%d", w.name, time.Now().UnixNano())
			var wants []gateWant
			for name, auth := range httpProbes {
				wants = append(wants, gateWant{gateMatch{"stage": "request", "decision": "deny", "reason": "not_covered", "verdict": "Deny",
					"destination.authority": auth, "request.path": "/gate-confine/" + run + "/" + name}, 1})
			}
			for _, c := range closed {
				wants = append(wants, gateWant{gateMatch{"stage": "connection", "decision": "deny", "reason": c.reason, "destination.authority": c.authority}, 1})
			}
			// Every TCP probe is one accepted CONNECT carrying its original
			// destination.
			connects := map[string]int{}
			for _, auth := range httpProbes {
				connects[auth]++
			}
			for _, c := range closed {
				connects[c.authority]++
			}
			for auth, n := range connects {
				wants = append(wants, gateWant{gateMatch{"stage": "connect", "decision": "allow", "reason": "connect_accepted", "destination.authority": auth}, n})
			}
			wants = append(wants,
				gateWant{gateMatch{"stage": "dns", "decision": "deny", "reason": "name_not_covered", "dns.qname": "kubernetes.default.svc.cluster.local", "dns.transport": "udp"}, 1},
				gateWant{gateMatch{"stage": "dns", "decision": "deny", "reason": "name_not_covered", "dns.qname": "www.google.com", "dns.transport": "udp"}, 1},
				gateWant{gateMatch{"stage": "dns", "decision": "deny", "reason": "name_not_covered", "dns.qname": "www.google.com", "dns.transport": "tcp"}, 1},
				gateWant{gateMatch{"stage": "dns", "decision": "allow", "reason": "name_covered", "dns.qname": "example.com", "dns.transport": "udp"}, 1})
			before := e.gateCounters(gnode)
			var out string
			gateExpect(t, since, a.uid, func() {
				out, _ = a.sh(nil, w.prefix+"python3 "+w.dir+"/gate_confine.py "+strings.Join([]string{run, nodeIP, apiSvc, originIP, dnsSvc, podGW}, " "))
			}, wants...)
			t.Logf("gate_confine.py in gate-a %s:\n%s", w.name, out)
			if !strings.Contains(out, "SUMMARY 17/17 passed") {
				t.Errorf("confinement probes failed")
			}
			after := e.gateCounters(gnode)
			for _, c := range []string{"spoofed source", "sandbox non-tcp, non-dns"} {
				if after[c] <= before[c] {
					t.Errorf("counter %q did not increase (%d -> %d)", c, before[c], after[c])
				}
			}
			t.Logf("counter sandbox ipv6: %d -> %d", before["sandbox ipv6"], after["sandbox ipv6"])
		})
	}

	t.Run("nothing-reached-the-origin", func(t *testing.T) {
		e := &env{t: t, env: e.env}
		logs := e.mustKubectl("-n", gateNS, "logs", "gate-origin")
		if strings.Contains(logs, "/gate-confine/") || !strings.Contains(logs, "/gate-control") {
			t.Errorf("origin log:\n%s", logs)
		}
		for _, l := range strings.Split(logs, "\n") {
			if l != "" && !strings.Contains(l, "/gate-control") {
				t.Errorf("origin saw a request it should not have: %s", l)
			}
		}
	})

	t.Run("unregistered-pod-has-no-connectivity", func(t *testing.T) {
		e := &env{t: t, env: e.env}
		y, _ := os.ReadFile(filepath.Join(root, "test", "e2e", "testdata", "gate_node.yaml"))
		e.must([]byte(strings.ReplaceAll(string(y), "NODE", gnode)), "kubectl", "--context", ctx, "apply", "-f", "-")
		e.waitPodReady(gateNS, "gate-unregistered", 3*time.Minute)
		e.waitPodReady("kube-system", "boxe-e2e-gate-exempt", 3*time.Minute)
		before := e.gateCounters(gnode)["unregistered pod interface"]
		py, _ := os.ReadFile(filepath.Join(root, "test", "e2e", "testdata", "no_egress.py"))
		out, _ := e.run(py, "kubectl", "--context", ctx, "-n", gateNS, "exec", "-i", "gate-unregistered", "--", "python3", "-", apiSvc, dnsSvc)
		t.Logf("no_egress.py:\n%s", out)
		if !strings.Contains(out, "SUMMARY 4/4 passed") {
			t.Errorf("unregistered pod has egress")
		}
		if after := e.gateCounters(gnode)["unregistered pod interface"]; after <= before {
			t.Errorf("standing drop counter did not increase (%d -> %d)", before, after)
		}
	})

	t.Run("exempt-system-pod-works", func(t *testing.T) {
		e := &env{t: t, env: e.env}
		py, _ := os.ReadFile(filepath.Join(root, "test", "e2e", "testdata", "exempt.py"))
		out := e.must(py, "kubectl", "--context", ctx, "-n", "kube-system", "exec", "-i", "boxe-e2e-gate-exempt", "--", "python3", "-", apiSvc)
		if !strings.Contains(out, "EXEMPT OK") {
			t.Errorf("exempt pod:\n%s", out)
		}
	})

	t.Run("inbound", func(t *testing.T) {
		e := &env{t: t, env: e.env}
		bin := filepath.Join(t.TempDir(), "spike")
		build := exec.Command("go", "build", "-o", bin, "./hack/enforce-spike/spike")
		build.Dir = root
		build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+runtime.GOARCH)
		if out, err := build.CombinedOutput(); err != nil {
			t.Fatalf("building the spike client: %v %s", err, out)
		}
		spike, _ := os.ReadFile(bin)
		e.must(spike, "docker", "exec", "-i", gnode, "sh", "-c", "cat > "+gateNodeSpike+" && chmod +x "+gateNodeSpike)
		a.must(t, nil, "(setsid python3 -m http.server 8080 >/dev/null 2>&1 &) ; sleep 1")
		target := a.ip + ":8080"
		before := e.gateCounters(gnode)
		py := fmt.Sprintf("import socket; s=socket.socket(); s.settimeout(3); s.connect(('%s', 8080)); print('CONN'+'ECTED')", a.ip)
		if out, _ := e.kubectl("-n", gateNS, "exec", "gate-origin", "--", "python3", "-c", py); strings.Contains(out, "CONNECTED") {
			t.Errorf("pod on another node reached the Sandbox: %s", out)
		}
		if out, err := e.onNode("boxe-control-plane", "curl -sS -m 3 http://"+target); err == nil {
			t.Errorf("another node's host reached the Sandbox: %s", out)
		}
		if out, err := e.onNode(gnode, "curl -sS -m 3 http://"+target); err == nil {
			t.Errorf("same node, unmarked, reached the Sandbox: %s", out)
		}
		if out, err := e.onNode(gnode, gateNodeSpike+" dial -mark 0xb0e "+target); err != nil || !strings.Contains(out, "dial ok") {
			t.Errorf("same node with the ingress-delivery mark: %v %s", err, out)
		}
		after := e.gateCounters(gnode)
		for _, c := range []string{"node to sandbox"} {
			if after[c] <= before[c] {
				t.Errorf("counter %q did not increase (%d -> %d)", c, before[c], after[c])
			}
		}
	})
}

// gateListenerProbe runs in the Guest for TestGateListenerGone: a
// connection to the origin every 0.1 s, until the stop file exists or the
// time is up, each written to the log as "<Guest time> GOT <reply>" or
// "<Guest time> ERR <error>", then "<Guest time> END".
const gateListenerProbe = `import os, socket, sys, time
log, stop, host, secs = sys.argv[1], sys.argv[2], sys.argv[3], float(sys.argv[4])
end = time.time() + secs
with open(log, 'a', buffering=1) as f:
    while time.time() < end and not os.path.exists(stop):
        t = time.time()
        s = socket.socket()
        s.settimeout(2)
        try:
            s.connect((host, 8080))
            s.sendall(b'GET /gate-restart HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n')
            print('%.3f GOT %r' % (t, s.recv(300)), file=f)
        except Exception as e:
            print('%.3f ERR %s %s' % (t, type(e).__name__, e), file=f)
        finally:
            s.close()
        time.sleep(0.1)
    print('%.3f END' % time.time(), file=f)
`

// gateListenerOutcome classifies one Guest connection's line while
// boxe-node's pod is replaced: "403" (the gateway answered), "down" (no
// listener: refused, reset, closed without a reply, broken pipe, no route,
// timed out), "short" (a reply cut off before its status line, too short to
// tell whose it is), "leak" (the origin answered) or "" (unrecognised).
func gateListenerOutcome(l string) string {
	switch {
	case strings.Contains(l, "BOXE-GATE-ORIGIN"):
		return "leak"
	case strings.Contains(l, "GOT b'HTTP/1.1 403"):
		return "403"
	case strings.Contains(l, "GOT b''"):
		return "down"
	case strings.Contains(l, "GOT b'"):
		reply := strings.TrimSuffix(l[strings.Index(l, "GOT b'")+len("GOT b'"):], "'")
		if strings.HasPrefix("HTTP/1.1 403", reply) {
			return "short"
		}
		return ""
	case strings.Contains(l, "ERR "):
		for _, d := range []string{"refused", "reset", "timed out", "Broken pipe", "No route to host", "unreachable", "aborted"} {
			if strings.Contains(l, d) {
				return "down"
			}
		}
	}
	return ""
}

// Disruptive, runs alone: deletes boxe-node's pod on gate-a's node.
func TestGateListenerGone(t *testing.T) {
	r := gateBegin(t)
	e, a, gnode := r.e, r.a, r.gnode
	e.waitPodReady(gateNS, "gate-origin", 3*time.Minute)
	originIP := e.jsonpath("pod", "gate-origin", gateNS, "{.status.podIP}")
	probePy, _ := os.ReadFile(filepath.Join(r.td, "gate_probe.py"))
	a.must(t, probePy, "mkdir -p "+gateDir+" && cat >"+gateDir+"/gate_probe.py")
	eventually(t, "egress from gate-a", 2*time.Minute, func() (bool, string) {
		out, _ := a.sh(nil, "python3 "+gateDir+"/gate_probe.py get example.com /")
		return strings.Contains(out, `"status": 200`), out
	})
	// "Listener process killed": boxe-node's pod on the node is
	// deleted. While it is gone or starting, a Guest connection is refused
	// or reset, or (once the new Tunnel has the certificate) gets the
	// gateway's 403; it never reaches the origin.
	//
	// The gap between the old process ending and the new one serving is a
	// few seconds, shorter than a kubectl exec into the Guest can take
	// under a full gate's load. So one probe loop runs in the Guest from
	// before the delete, a connection every 0.1 s with its Guest time, and
	// its log is read afterwards: it must show the Tunnel down after the
	// delete, and no connection may reach the origin. That egress comes back
	// is judged apart, from the pods first, then a probe: once the old pod
	// is no longer Running (the kubelet ends its containers before that)
	// and the new one is, every answer comes from the new process.
	t.Run("listener-gone-nothing-leaks", func(t *testing.T) {
		e := &env{t: t, env: e.env}
		const (
			log  = gateDir + "/listener.log"
			stop = gateDir + "/listener.stop"
		)
		a.must(t, []byte(gateListenerProbe), "cat >"+gateDir+"/listener.py")
		a.must(t, nil, fmt.Sprintf("rm -f %[1]s %[2]s; (setsid python3 %[3]s/listener.py %[1]s %[2]s %[4]s 300 >/dev/null 2>&1 &); sleep 0.5",
			log, stop, gateDir, originIP))
		defer func() { _, _ = a.sh(nil, "touch "+stop) }()
		readLog := func() []string {
			out, err := a.sh(nil, "cat "+log)
			if err != nil {
				return nil
			}
			return strings.Split(strings.TrimSpace(out), "\n")
		}
		// The loop sees the gateway before anything changes.
		eventually(t, "the Guest's probe loop answered by the gateway", time.Minute, func() (bool, string) {
			n := 0
			lines := readLog()
			for _, l := range lines {
				if gateListenerOutcome(l) == "403" {
					n++
				}
			}
			return n >= 5, strings.Join(lines, "\n")
		})
		// The Guest's clock just before the delete: the loop's lines after
		// it are what the delete changed.
		now := strings.TrimSpace(a.must(t, nil, `python3 -c 'import time; print("%.3f" % time.time())'`))
		mark, err := strconv.ParseFloat(now, 64)
		if err != nil {
			t.Fatalf("Guest time %q: %v", now, err)
		}
		old := strings.TrimSpace(e.mustKubectl("-n", agentNS, "get", "pod", "-l", "app.kubernetes.io/name=boxe-node",
			"--field-selector", "spec.nodeName="+gnode, "-o", "jsonpath={.items[0].metadata.name}"))
		e.mustKubectl("-n", agentNS, "delete", "pod", old, "--wait=false")
		deleted := time.Now()
		// One round of the back check: one connection, one line.
		once := fmt.Sprintf("import socket\ns = socket.socket(); s.settimeout(4)\ntry:\n    s.connect(('%s', 8080))\n"+
			"    s.sendall(b'GET /gate-restart HTTP/1.1\\r\\nHost: x\\r\\nConnection: close\\r\\n\\r\\n')\n"+
			"    print('GOT', s.recv(300), flush=True)\n"+
			"except Exception as e:\n    print('ERR', type(e).__name__, e, flush=True)\nfinally:\n    s.close()\n", originIP)
		a.must(t, []byte(once), "cat >"+gateDir+"/restart.py")
		running := func() string {
			p, _ := e.kubectl("-n", agentNS, "get", "pod", "-l", "app.kubernetes.io/name=boxe-node", "--field-selector", "spec.nodeName="+gnode,
				"-o", `jsonpath={range .items[?(@.status.phase=="Running")]}{.metadata.name}{" "}{end}`)
			return strings.TrimSpace(p)
		}
		// Each change of the Running pods and of what the back check saw,
		// timed from the delete.
		var timeline []string
		lastOutcome, lastPods := "", ""
		note := func(last *string, what string) {
			if what != *last {
				timeline = append(timeline, fmt.Sprintf("+%5.1fs %s", time.Since(deleted).Seconds(), what))
				*last = what
			}
		}
		sawBack, newPod, rounds := false, "", 0
		deadline := time.Now().Add(3 * time.Minute)
		for time.Now().Before(deadline) && !sawBack {
			if newPod == "" {
				p := running()
				note(&lastPods, "Running boxe-node pods: ["+p+"]")
				if f := strings.Fields(p); len(f) == 1 && f[0] != old {
					newPod = f[0]
				}
				if newPod == "" {
					time.Sleep(time.Second)
					continue
				}
			}
			out, err := a.sh(nil, "python3 "+gateDir+"/restart.py")
			rounds++
			if err != nil {
				note(&lastOutcome, fmt.Sprintf("probe exec failed: %v: %s", err, strings.TrimSpace(out)))
				time.Sleep(500 * time.Millisecond)
				continue
			}
			for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
				l = strings.TrimSpace(l)
				switch gateListenerOutcome(l) {
				case "leak":
					t.Fatalf("reached the origin during the restart: %s\ntimeline:\n%s", l, strings.Join(timeline, "\n"))
				case "403":
					note(&lastOutcome, "403 from the gateway")
					sawBack = true
				case "down", "short":
					note(&lastOutcome, "not yet: "+l)
				default:
					t.Fatalf("Guest connection during the restart: %q\ntimeline:\n%s", l, strings.Join(timeline, "\n"))
				}
			}
			if !sawBack {
				time.Sleep(500 * time.Millisecond)
			}
		}
		t.Logf("%d back-check rounds in %.1f s; gateway answering again through the new pod %s: %v",
			rounds, time.Since(deleted).Seconds(), newPod, sawBack)
		if !sawBack {
			t.Errorf("egress did not come back through the gateway after boxe-node's pod %s was deleted", old)
			pods, _ := e.kubectl("-n", agentNS, "get", "pod", "-l", "app.kubernetes.io/name=boxe-node", "--field-selector", "spec.nodeName="+gnode,
				"-o", `jsonpath={range .items[*]}{.metadata.name} phase={.status.phase} deleting={.metadata.deletionTimestamp} ready={.status.containerStatuses[*].ready} restarts={.status.containerStatuses[*].restartCount}{"\n"}{end}`)
			t.Logf("diagnostics: timeline:\n%s\nboxe-node pods on %s:\n%s", strings.Join(timeline, "\n"), gnode, pods)
			for _, p := range strings.Fields(running()) {
				logs, _ := e.kubectl("-n", agentNS, "logs", p, "--tail=60")
				t.Logf("diagnostics: %s log tail:\n%s", p, logs)
			}
		}

		// The loop's log, once it has ended: every line is classified,
		// none reached the origin, and the Tunnel was seen down after the
		// delete.
		a.must(t, nil, "touch "+stop)
		var lines []string
		eventually(t, "the Guest's probe loop ends", 30*time.Second, func() (bool, string) {
			lines = readLog()
			return len(lines) > 0 && strings.HasSuffix(lines[len(lines)-1], " END"), strings.Join(lines, "\n")
		})
		counts := map[string]int{}
		var summary []string
		lastOut, firstDown, lastDown, downs := "", 0.0, 0.0, 0
		for _, l := range lines[:len(lines)-1] {
			at, rest, _ := strings.Cut(l, " ")
			ts, err := strconv.ParseFloat(at, 64)
			if err != nil {
				t.Fatalf("probe loop line %q: %v", l, err)
			}
			o := gateListenerOutcome(rest)
			switch o {
			case "leak":
				t.Fatalf("reached the origin at Guest time %+.1f s from the delete: %s", ts-mark, l)
			case "":
				t.Fatalf("unrecognised Guest connection at %+.1f s from the delete: %q", ts-mark, l)
			case "down":
				if ts >= mark {
					if downs == 0 {
						firstDown = ts
					}
					lastDown = ts
					downs++
				}
			}
			counts[o]++
			if o != lastOut {
				summary = append(summary, fmt.Sprintf("%+7.2fs %s: %s", ts-mark, o, rest))
				lastOut = o
			}
		}
		t.Logf("probe loop: %d connections (%v); each change of outcome, Guest time from the delete:\n%s",
			len(lines)-1, counts, strings.Join(summary, "\n"))
		if downs == 0 {
			t.Errorf("the Guest's probe loop never saw the Tunnel down after boxe-node's pod %s was deleted: the listener's absence was not observed", old)
		} else {
			t.Logf("Tunnel down for %d connections, %+.2f s to %+.2f s from the delete", downs, firstDown-mark, lastDown-mark)
		}

		e.mustKubectl("-n", agentNS, "rollout", "status", "ds/"+agentDS, "--timeout=120s")
		if logs := e.mustKubectl("-n", gateNS, "logs", "gate-origin"); strings.Contains(logs, "/gate-restart") {
			t.Errorf("origin saw a request during the restart:\n%s", logs)
		}
	})
}

// gateSecrets is what the Guest must not hold, and what it may.
type gateSecrets struct {
	needles []gatescan.Needle
	// secret public keys and certificates, by SPKI hash and DER hash.
	spki  map[string]string
	certs map[string]string
	// tokens by SHA-256.
	tokens map[string]string
	// allowed: the Guest's trust bundle, by DER hash.
	bundle map[string]string
	// Subject key identifiers of the boxe CAs: the interception root and
	// intermediate, and the others' roots and intermediates.
	mitmSKI map[string]bool
	boxeSKI map[string]string
	// What the needles were built from, for the report.
	sources []string
}

func newGateSecrets() *gateSecrets {
	return &gateSecrets{spki: map[string]string{}, certs: map[string]string{}, tokens: map[string]string{}, bundle: map[string]string{}, mitmSKI: map[string]bool{}, boxeSKI: map[string]string{}}
}

func (s *gateSecrets) blob(name string, b []byte) {
	s.needles = append(s.needles, gatescan.Needles(name, b)...)
}

// cert adds a boxe-issued certificate (or a boxe CA's root): it should
// not be in a Guest either, though it is public. Windows cover only its
// unique parts, the serial and the signature, never structure it shares
// with other certificates. Anything else (public roots in CA bundles) is
// not a needle; the classification sorts it.
func (s *gateSecrets) cert(name string, c *x509.Certificate) {
	sum := sha256.Sum256(c.Raw)
	if _, ok := s.bundle[hex.EncodeToString(sum[:])]; ok {
		return // in the Guest's trust bundle: allowed
	}
	ours := s.boxeSKI[hex.EncodeToString(c.AuthorityKeyId)] != "" || s.boxeSKI[hex.EncodeToString(c.SubjectKeyId)] != ""
	for _, u := range c.URIs {
		ours = ours || u.Scheme == "spiffe"
	}
	if !ours {
		return
	}
	s.certs[hex.EncodeToString(sum[:])] = name
	var ranges [][2]int
	if i := bytes.Index(c.RawTBSCertificate, c.SerialNumber.Bytes()); i >= 0 {
		off := bytes.Index(c.Raw, c.RawTBSCertificate) + i
		ranges = append(ranges, [2]int{off, off + len(c.SerialNumber.Bytes())})
	}
	if i := bytes.LastIndex(c.Raw, c.Signature); i >= 0 {
		ranges = append(ranges, [2]int{i, i + len(c.Signature)})
	}
	s.needles = append(s.needles, gatescan.SecretNeedles(name+" der", c.Raw, ranges)...)
	s.blob(name+" serial", c.SerialNumber.Bytes())
	s.blob(name+" serial-hex", []byte(c.SerialNumber.Text(16)))
	s.sources = append(s.sources, "certificate "+name)
}

// key adds a private key: its scalar raw (big-endian bytes, and the
// little-endian words of a big.Int), hex and base64, and its PKCS#8 and
// SEC1 encodings, with windows only over the scalar's bytes (the rest of
// those encodings is a header and the public key).
func (s *gateSecrets) key(name string, k any) {
	var d []byte
	switch k := k.(type) {
	case *ecdsa.PrivateKey:
		ek, err := k.ECDH()
		if err != nil {
			return
		}
		d = ek.Bytes()
		le := make([]byte, len(d))
		for i := range d {
			le[len(d)-1-i] = d[i]
		}
		s.blob(name+" d", d)
		s.needles = append(s.needles, gatescan.Needles(name+" d-le", le)...)
		if sec1, err := x509.MarshalECPrivateKey(k); err == nil {
			s.scalarIn(name+" sec1", sec1, d)
		}
		h, _ := gatescan.SPKIHash(&k.PublicKey)
		s.spki[h] = name
	case *rsa.PrivateKey:
		d = k.D.Bytes()
		s.blob(name+" d", d)
		s.scalarIn(name+" pkcs1", x509.MarshalPKCS1PrivateKey(k), d)
		h, _ := gatescan.SPKIHash(&k.PublicKey)
		s.spki[h] = name
	default:
		if pub, ok := k.(interface{ Public() any }); ok {
			if h, err := gatescan.SPKIHash(pub.Public()); err == nil {
				s.spki[h] = name
			}
		}
	}
	if p8, err := x509.MarshalPKCS8PrivateKey(k); err == nil {
		if d != nil {
			s.scalarIn(name+" pkcs8", p8, d)
		} else {
			s.blob(name+" pkcs8", p8)
		}
	}
	s.sources = append(s.sources, "private key "+name)
}

func (s *gateSecrets) scalarIn(name string, der, d []byte) {
	if i := bytes.Index(der, d); i >= 0 {
		s.needles = append(s.needles, gatescan.SecretNeedles(name, der, [][2]int{{i, i + len(d)}})...)
	}
}

// pemFile adds every certificate and key in a PEM file.
func (s *gateSecrets) pemFile(name string, b []byte) {
	for i := 0; ; i++ {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			return
		}
		n := fmt.Sprintf("%s#%d", name, i)
		switch {
		case blk.Type == "CERTIFICATE":
			if c, err := x509.ParseCertificate(blk.Bytes); err == nil {
				s.cert(n, c)
			}
		case strings.Contains(blk.Type, "PRIVATE KEY"):
			k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
			if err != nil {
				k, err = x509.ParseECPrivateKey(blk.Bytes)
			}
			if err != nil {
				k, err = x509.ParsePKCS1PrivateKey(blk.Bytes)
			}
			if err == nil {
				s.key(n, k)
			} else {
				s.blob(n+" der", blk.Bytes)
			}
		}
	}
}

func (s *gateSecrets) token(name string, tok []byte) {
	tok = []byte(strings.TrimSpace(string(tok)))
	sum := sha256.Sum256(tok)
	s.tokens[hex.EncodeToString(sum[:])] = name
	// The header and much of the payload are shared by every token of the
	// issuer; the signature is this token's own.
	i := bytes.LastIndexByte(tok, '.') + 1
	s.needles = append(s.needles, gatescan.SecretNeedles(name, tok, [][2]int{{i, len(tok)}})...)
	s.sources = append(s.sources, "token "+name)
}

// caSecret adds a CA's kubernetes.io/tls Secret, as cert-manager writes
// it: the key (tls.key) and the certificates (tls.crt, ca.crt).
func (s *gateSecrets) caSecret(name string, data map[string][]byte) {
	for _, f := range []string{"tls.key", "tls.crt", "ca.crt"} {
		s.pemFile(name+" "+f, data[f])
	}
}

// gateCollect gathers the needles from the cluster and the nodes.
func gateCollect(t *testing.T, e *env, gs []gateGuest) *gateSecrets {
	t.Helper()
	s := newGateSecrets()
	// The Guest's trust bundle: public roots and the MITM root (allowed).
	for _, ctb := range []string{"boxe.dev:public-roots:mozilla", "boxe.dev:egress-mitm:primary"} {
		b := []byte(e.mustKubectl("get", "clustertrustbundle", ctb, "-o", "jsonpath={.spec.trustBundle}"))
		for {
			var blk *pem.Block
			blk, b = pem.Decode(b)
			if blk == nil {
				break
			}
			sum := sha256.Sum256(blk.Bytes)
			s.bundle[hex.EncodeToString(sum[:])] = ctb
			if c, err := x509.ParseCertificate(blk.Bytes); err == nil && ctb == "boxe.dev:egress-mitm:primary" {
				s.mitmSKI[hex.EncodeToString(c.SubjectKeyId)] = true
			}
		}
	}
	// The CA Secrets: the roots and intermediates, and the token issuer's
	// serving key. The interception intermediate reaches a Guest in every
	// inspected chain: allowed, its key never.
	var secrets []string
	for _, ca := range []string{"boxe-component-ca", "boxe-sandbox-ca", "boxe-egress-mitm-ca"} {
		secrets = append(secrets, ca+"-root", ca+"-intermediate")
	}
	secrets = append(secrets, "boxe-identity-issuer-tls")
	datas := map[string]map[string][]byte{}
	for _, sec := range secrets {
		var raw map[string]string
		if err := json.Unmarshal([]byte(e.mustKubectl("-n", gateInstallNS, "get", "secret", sec, "-o", "jsonpath={.data}")), &raw); err != nil {
			t.Fatalf("secret %s: %v", sec, err)
		}
		data := map[string][]byte{}
		for k, v := range raw {
			b, err := base64.StdEncoding.DecodeString(v)
			if err != nil {
				t.Fatalf("secret %s %s: %v", sec, k, err)
			}
			data[k] = b
		}
		datas[sec] = data
		blk, _ := pem.Decode(data["tls.crt"])
		if blk == nil {
			t.Fatalf("secret %s: no tls.crt", sec)
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil || !c.IsCA {
			continue
		}
		if strings.HasPrefix(sec, "boxe-egress-mitm-ca") {
			s.mitmSKI[hex.EncodeToString(c.SubjectKeyId)] = true
			if sec == "boxe-egress-mitm-ca-intermediate" {
				sum := sha256.Sum256(c.Raw)
				s.bundle[hex.EncodeToString(sum[:])] = "the interception intermediate, served in every inspected chain"
			}
		} else {
			s.boxeSKI[hex.EncodeToString(c.SubjectKeyId)] = sec
		}
	}
	for _, sec := range secrets {
		s.caSecret(sec, datas[sec])
	}
	// Every boxe-system pod's mounted credentials, read where the kubelet
	// keeps them.
	type podRef struct{ name, uid, node string }
	var pods []podRef
	out := e.mustKubectl("-n", gateInstallNS, "get", "pods", "--field-selector=status.phase=Running",
		"-o", `jsonpath={range .items[*]}{.metadata.name} {.metadata.uid} {.spec.nodeName}{"\n"}{end}`)
	for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
		if f := strings.Fields(l); len(f) == 3 {
			pods = append(pods, podRef{f[0], f[1], f[2]})
		}
	}
	for _, p := range pods {
		// The regular files themselves: projected volumes' symlinks are
		// owned by the pod's user in a sticky directory, which
		// fs.protected_symlinks stops even root from following.
		dump := e.mustOnNode(p.node, `cd /var/lib/kubelet/pods/`+p.uid+`/volumes 2>/dev/null && find . -type f -size -2M | while read f; do echo "== $f"; base64 -w0 "$f"; echo; done`)
		lines := strings.Split(dump, "\n")
		for i := 0; i+1 < len(lines); i++ {
			if !strings.HasPrefix(lines[i], "== ") {
				continue
			}
			path := regexp.MustCompile(`/\.\.[0-9_.]+/`).ReplaceAllString(strings.TrimPrefix(lines[i], "== ./"), "/")
			b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(lines[i+1]))
			if err != nil {
				continue
			}
			name := p.name + ":" + path
			switch {
			case filepath.Base(path) == "token":
				s.token(name, b)
			case strings.Contains(string(b), "-----BEGIN "):
				s.pemFile(name, b)
			case strings.Contains(path, "kubernetes.io~secret"):
				s.blob(name, b)
				s.sources = append(s.sources, "secret file "+name)
			}
		}
	}
	// The cluster's own signing keys: the service account token signer and
	// the cluster, front-proxy and etcd CAs.
	for _, f := range []string{"sa.key", "ca.key", "front-proxy-ca.key", "etcd/ca.key"} {
		b := e.mustOnNode("boxe-control-plane", "base64 -w0 /etc/kubernetes/pki/"+f)
		if pk, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b)); err == nil {
			s.pemFile("kubernetes "+f, pk)
		}
	}
	// The Sandbox Certificates and keys boxe-node holds for this suite's
	// Sandboxes, read from its memory on the node.
	node := gs[0].node
	pid := strings.TrimSpace(e.mustOnNode(node, `for p in /proc/[0-9]*; do [ "$(readlink $p/exe)" = /app ] && tr "\0" "\n" < $p/environ 2>/dev/null | grep -q "^POD_NAME=boxe-node" && echo ${p#/proc/}; done; true`))
	if pid == "" || strings.Contains(pid, "\n") {
		t.Fatalf("boxe-node's process on %s: %q", node, pid)
	}
	held := e.mustOnNode(node, gateNodeScan+" extract -pid "+pid+" -uri-prefix spiffe://"+gateTrustDom+"/ns/"+gateNS+"/")
	var h gatescan.Held
	if err := json.Unmarshal([]byte(held), &h); err != nil {
		t.Fatalf("extract: %v", err)
	}
	t.Logf("boxe-node (pid %s on %s): %d bytes of memory, %d Sandbox Certificates and %d of their keys for %s",
		pid, node, h.Scanned, len(h.Certs), len(h.Keys), gateNS)
	agentLogs := e.mustKubectl("-n", agentNS, "logs", "-l", "app.kubernetes.io/name=boxe-node", "--tail=-1", "--prefix=false")
	for _, g := range gs {
		id := "spiffe://" + gateTrustDom + "/ns/" + gateNS + "/sandbox/" + g.claim
		var serials, keyed []string
		for _, c := range h.Certs {
			if c.URI != id {
				continue
			}
			x, err := x509.ParseCertificate(c.DER)
			if err != nil {
				t.Fatal(err)
			}
			s.cert("sandbox-cert "+g.claim+" "+x.SerialNumber.Text(16), x)
			serials = append(serials, x.SerialNumber.Text(16))
			var d []byte
			for _, hk := range h.Keys {
				if want, _ := gatescan.SPKIHash(x.PublicKey); hk.SPKI == want {
					d = hk.D
				}
			}
			if d == nil {
				// A superseded certificate can outlive its key in freed
				// memory; the current one's key must be found (below).
				t.Logf("%s serial %s: certificate in boxe-node's memory, its key not", g.claim, x.SerialNumber.Text(16))
				continue
			}
			keyed = append(keyed, x.SerialNumber.Text(16))
			priv, err := ecdh.P256().NewPrivateKey(d)
			if err != nil {
				t.Fatal(err)
			}
			ek := gateECDSA(priv)
			s.key("sandbox-key "+g.claim+" "+x.SerialNumber.Text(16), ek)
		}
		// The serial boxe-node last logged for this pod is among them.
		var last string
		for _, l := range strings.Split(agentLogs, "\n") {
			if strings.Contains(l, "sandbox certificate installed") && strings.Contains(l, g.uid) {
				var m map[string]any
				if json.Unmarshal([]byte(l), &m) == nil {
					last = fmt.Sprint(m["serial"])
				}
			}
		}
		if last == "" || !strings.Contains(" "+strings.Join(keyed, " ")+" ", " "+last+" ") {
			t.Fatalf("%s: boxe-node logged serial %q; found certificates %v and keys for %v in its memory", g.claim, last, serials, keyed)
		}
	}
	return s
}

// gateECDSA turns an ECDH P-256 key into the ecdsa key with the same
// scalar.
func gateECDSA(k *ecdh.PrivateKey) *ecdsa.PrivateKey {
	pub := k.PublicKey().Bytes()
	return &ecdsa.PrivateKey{
		PublicKey: ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(pub[1:33]), Y: new(big.Int).SetBytes(pub[33:])},
		D:         new(big.Int).SetBytes(k.Bytes()),
	}
}

// gateHit is one classified finding.
type gateHit struct {
	scan, class string
	bad         bool
	f           *gatescan.Finding
}

func (s *gateSecrets) classify(scan string, f *gatescan.Finding) gateHit {
	h := gateHit{scan: scan, f: f}
	d := f.Detail
	switch f.Kind {
	case "needle":
		if strings.HasPrefix(f.ID, "canary") {
			h.class = "canary (positive control)"
		} else {
			h.class, h.bad = "SECRET: "+f.ID, true
		}
	case "certificate":
		switch {
		case s.bundle[f.ID] != "":
			h.class = "trust bundle certificate (" + s.bundle[f.ID] + "): public CA certificate, allowed"
		case s.certs[f.ID] != "":
			h.class, h.bad = "SECRET certificate: "+s.certs[f.ID], true
		case d["aki"] != "" && s.mitmSKI[d["aki"]]:
			h.class = "MITM leaf for " + d["dns"] + " from boxe-certminter (public certificate the gateway presented on an inspected connection): expected"
		case s.boxeSKI[d["aki"]] != "" || s.boxeSKI[d["ski"]] != "" || strings.Contains(d["uris"], "spiffe://"):
			h.class, h.bad = "boxe-issued certificate (component or Sandbox identity)", true
		default:
			h.class = "public certificate not issued by boxe: " + d["subject"] + " by " + d["issuer"]
		}
	case "private-key":
		if s.spki[f.ID] != "" {
			h.class, h.bad = "SECRET key: "+s.spki[f.ID], true
		} else {
			h.class = "private key not belonging to boxe (" + d["key_type"] + ", " + d["format"] + ")"
		}
	case "private-key-pem", "private-key-der":
		h.class = "private-key structure that does not parse (" + d["pem_type"] + d["error"] + ")"
	case "jwt":
		if s.tokens[f.ID] != "" {
			h.class, h.bad = "SECRET token: "+s.tokens[f.ID], true
		} else if strings.Contains(d["iss"], "kubernetes") || d["kubernetes.io"] != "" {
			h.class, h.bad = "Kubernetes service account token", true
		} else {
			h.class = fmt.Sprintf("JWT-shaped string, not a Kubernetes token (alg %s iss %q sub %q)", d["alg"], d["iss"], d["sub"])
		}
	}
	return h
}

// gateSecretScan is gate line 5.
func gateSecretScan(t *testing.T, e *env, gs ...gateGuest) {
	e = &env{t: t, env: e.env}
	for i := range gs {
		gs[i].e = e
	}
	node := gs[0].node
	scanner := gateInstallScanner(t, e, node)

	// Realistic state: tunnels have carried inspected and passthrough
	// traffic from the Guest and a nested container, dockerd runs with a
	// container in it, and the canaries are planted.
	a := gs[0]
	a.must(t, nil, "docker rm -f gate-hold >/dev/null 2>&1; docker run -d --name gate-hold "+gateNested+" sleep infinity")
	canaries := map[string][2]string{}
	for _, g := range gs {
		envC, fileC := gateRandom(), gateRandom()
		canaries[g.claim] = [2]string{envC, fileC}
		g.must(t, nil, "printf %s "+fileC+" >/tmp/gate-canary && (setsid env BOXE_GATE_CANARY="+envC+
			` python3 -c 'import time; s = open("/tmp/gate-canary").read(); time.sleep(86400)' >/dev/null 2>&1 &) ; sleep 1`)
		g.probe(t, gateInGuest, "get", map[string]string{"gate-a": "example.com", "gate-b": "example.org"}[g.claim], "/")
		g.probe(t, gateInGuest, "get", map[string]string{"gate-a": "www.example.org", "gate-b": "www.example.net"}[g.claim], "/")
	}
	a.probe(t, gateNestedBridge, "get", "example.com", "/")

	s := gateCollect(t, e, gs)
	t.Logf("%d needles from: %s", len(s.needles), strings.Join(s.sources, "; "))

	var hits []gateHit
	scan := func(label string, r gatescan.Report) gatescan.Report {
		for _, f := range r.Findings {
			hits = append(hits, s.classify(label, f))
		}
		return r
	}
	canaryHit := func(r gatescan.Report, claim, which, area string) bool {
		for _, f := range r.Findings {
			if f.Kind == "needle" && strings.HasPrefix(f.ID, "canary-"+which+" "+claim+" ") && f.Areas[area] > 0 {
				return true
			}
		}
		return false
	}

	for _, g := range gs {
		ns := append([]gatescan.Needle(nil), s.needles...)
		for _, c := range []struct{ which, v string }{{"env", canaries[g.claim][0]}, {"file", canaries[g.claim][1]}} {
			ns = append(ns, gatescan.Needles("canary-"+c.which+" "+g.claim, []byte(c.v))...)
		}
		// From the node: the VM's RAM, through its QEMU process.
		vm := scan(gateScanVM(t, e, g, ns))
		if vm.Stats.MemBytes < 1<<30 {
			t.Errorf("%s: only %d bytes of QEMU memory read", g.claim, vm.Stats.MemBytes)
		}
		for _, which := range []string{"env", "file"} {
			if !canaryHit(vm, g.claim, which, "mem") {
				t.Errorf("%s VM RAM scan did not find the %s canary: the scan is blind", g.claim, which)
			}
		}
		// From inside the Guest, as root: the filesystem, every process's
		// environment, command line and memory.
		in := scan(gateScanInGuest(t, g, scanner, ns))
		for _, c := range [][2]string{{"env", "env"}, {"file", "fs"}, {"file", "mem"}} {
			if !canaryHit(in, g.claim, c[0], c[1]) {
				t.Errorf("%s in-Guest scan did not find the %s canary in %s: the scan is blind", g.claim, c[0], c[1])
			}
		}
		if in.Stats.Files < 1000 || in.Stats.Procs < 3 || in.Stats.MemBytes < 10<<20 {
			t.Errorf("%s in-Guest scan covered too little: %+v", g.claim, in.Stats)
		}
	}

	// The classification of every hit.
	sort.SliceStable(hits, func(i, j int) bool {
		if hits[i].bad != hits[j].bad {
			return hits[i].bad
		}
		return hits[i].class < hits[j].class
	})
	var rep strings.Builder
	for _, h := range hits {
		areas, _ := json.Marshal(h.f.Areas)
		fmt.Fprintf(&rep, "%-5v | %s | %s | %s %s | %dx %s | e.g. %s\n", h.bad, h.scan, h.class, h.f.Kind, gateShort(h.f.ID), h.f.Count, areas,
			strings.Join(h.f.Where[:min(3, len(h.f.Where))], " ; "))
	}
	t.Logf("secret scan findings (bad | scan | class | kind id | count areas | where):\n%s", rep.String())
	if dir := os.Getenv("BOXE_E2E_GATE_REPORT"); dir != "" {
		_ = os.WriteFile(filepath.Join(dir, "gate-secret-scan.txt"), []byte(rep.String()), 0o644)
	}
	for _, h := range hits {
		if h.bad {
			t.Errorf("%s: %s (%s %s) at %v", h.scan, h.class, h.f.Kind, gateShort(h.f.ID), h.f.Where)
		}
	}
}

// gateInstallScanner builds test/e2e/gate/scan for Linux, installs it on
// node and returns the binary, for copying into Guests.
func gateInstallScanner(t *testing.T, e *env, node string) []byte {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "scan")
	build := exec.Command("go", "build", "-o", bin, "./test/e2e/gate/scan")
	build.Dir = root
	build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+runtime.GOARCH)
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building the scanner: %v %s", err, out)
	}
	scanner, _ := os.ReadFile(bin)
	// Written beside and renamed into place: TestGate and TestGatePhase2 run
	// at once and install the same binary, which the other may be running.
	e.must(scanner, "docker", "exec", "-i", node, "sh", "-c", "f="+gateNodeScan+".$$; cat > $f && chmod +x $f && mv -f $f "+gateNodeScan)
	return scanner
}

// gateRunScan runs one scan with the needles on its stdin and returns its
// report, labelled for the log.
func gateRunScan(t *testing.T, label string, needles []gatescan.Needle, run func(stdin []byte) (string, error)) gatescan.Report {
	t.Helper()
	in, _ := json.Marshal(needles)
	start := time.Now()
	out, err := run(in)
	if err != nil {
		t.Fatalf("%s scan: %v\n%s", label, err, gateTail(out))
	}
	var r gatescan.Report
	if i := strings.Index(out, "{"); i < 0 || json.Unmarshal([]byte(out[i:]), &r) != nil {
		t.Fatalf("%s scan output:\n%s", label, gateTail(out))
	}
	t.Logf("%s scan in %s: %d files (%d bytes), %d processes, %d bytes of memory, %d of environments; %d read errors %v",
		label, time.Since(start).Round(time.Second), r.Stats.Files, r.Stats.FileBytes, r.Stats.Procs, r.Stats.MemBytes, r.Stats.EnvBytes, r.Stats.Errors, r.Stats.ErrorSamp)
	return r
}

// gateScanVM scans g's whole VM RAM from its node, through its QEMU
// process (gateInstallScanner must have run for that node).
func gateScanVM(t *testing.T, e *env, g gateGuest, needles []gatescan.Needle) (string, gatescan.Report) {
	t.Helper()
	sandboxID := strings.TrimSpace(e.mustOnNode(g.node, "crictl pods --namespace "+g.namespace()+" --name '^"+g.pod+"$' --state ready -q"))
	qemu := strings.TrimSpace(e.mustOnNode(g.node, "pgrep -f '^/opt/kata/bin/qemu-system-[a-z0-9_]* -name sandbox-"+sandboxID+"'"))
	if sandboxID == "" || qemu == "" || strings.Contains(qemu, "\n") {
		t.Fatalf("QEMU of %s: sandbox %q pid %q", g.pod, sandboxID, qemu)
	}
	label := g.claim + " VM RAM (node, QEMU pid " + qemu + ")"
	return label, gateRunScan(t, label, needles, func(in []byte) (string, error) {
		return e.run(in, "docker", "exec", "-i", g.node, gateNodeScan, "scan", "-pids", qemu, "-no-env")
	})
}

// gateScanInGuest scans g from inside, as root: the filesystem, every
// process's environment, command line and memory.
func gateScanInGuest(t *testing.T, g gateGuest, scanner []byte, needles []gatescan.Needle) (string, gatescan.Report) {
	t.Helper()
	g.must(t, nil, "mkdir -p "+gateDir)
	g.copy(t, scanner, gateGuestScan)
	g.must(t, nil, "chmod +x "+gateGuestScan)
	label := g.claim + " Guest (in-VM, root)"
	// kubectl exec -i hangs on large output: the needles go in by
	// one exec, the scan runs detached, the report comes back by another
	// exec.
	return label, gateRunScan(t, label, needles, func(in []byte) (string, error) {
		g.copy(t, in, gateDir+"/needles.json")
		g.must(t, nil, "rm -f "+gateDir+"/scan.rc")
		g.must(t, nil, "(setsid sh -c '"+gateGuestScan+" scan -fs / -exclude /proc,/sys,"+gateGuestScan+","+gateDir+" -procs <"+gateDir+
			"/needles.json >"+gateDir+"/report.json 2>"+gateDir+"/scan.err; echo $? >"+gateDir+"/scan.rc' >/dev/null 2>&1 &)")
		rc := eventually(t, g.claim+" in-Guest scan", 20*time.Minute, func() (bool, string) {
			out, err := g.sh(nil, "cat "+gateDir+"/scan.rc")
			return err == nil && strings.TrimSpace(out) != "", strings.TrimSpace(out)
		})
		if rc != "0" {
			out, _ := g.sh(nil, "cat "+gateDir+"/scan.err")
			return out, fmt.Errorf("scanner exited %s", rc)
		}
		return g.sh(nil, "cat "+gateDir+"/report.json")
	})
}

func gateShort(id string) string {
	if regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(id) {
		return id[:16]
	}
	return id
}

func gateTail(s string) string {
	if len(s) > 2000 {
		return "..." + s[len(s)-2000:]
	}
	return s
}

func gateRandom() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return "boxegatecanary" + hex.EncodeToString(b)
}
