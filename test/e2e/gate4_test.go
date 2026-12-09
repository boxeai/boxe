//go:build e2e

// The phase 4 gate: on kind, from Kata Guests, in namespace boxe-e2e-gate4
// (testdata in test/e2e/gate4):
//
//  1. On the pinned agent-sandbox version: the controller runs the
//     version deploy/agent-sandbox pins; deleting a claim deletes its
//     Sandbox and pod, and a later claim of the same name gets a new
//     Sandbox, never the old one.
//  2. No direct path between two Sandboxes, on one node (A and B) and
//     across nodes (A and C, both ways), nor from a Sandbox to either
//     node's own address: TCP gets the Egress Gateway's refusal and a
//     decision event, never the listener; UDP and ICMP are dropped. Every
//     Guest and both nodes run a TCP and UDP listener that records anything
//     that arrives, with positive controls for each listener and for ICMP.
//  3. Shell access through the Kubernetes API works and is governed by RBAC
//     alone: with boxe-egress scaled to zero, a user bound to pods/exec
//     execs into a Guest (stdin and stdout), a user without it is refused,
//     removing the binding refuses the first user and restoring it lets
//     them in again; no decision event concerns the Guest meanwhile.
//
// TestGatePhase4 is isolated; TestGatePhase4Shell, the shell check, scales
// boxe-egress to zero for a while, so it runs alone and is restored at the
// end, even on failure. BOXE_E2E_KEEP=1 keeps the namespace.
//
//	go test -tags e2e ./test/e2e/ -run 'TestGatePhase4$' -count=1 -v -timeout 40m
package e2e

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

const (
	g4NS   = "boxe-e2e-gate4"
	g4Port = "47000"
)

func s2sParse(out string) (map[string]any, error) {
	var m map[string]any
	lines := strings.Split(strings.TrimSpace(out), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		l := strings.TrimSpace(lines[i])
		if strings.HasPrefix(l, "{") {
			return m, json.Unmarshal([]byte(l), &m)
		}
	}
	return nil, fmt.Errorf("no JSON object in %q", out)
}

func s2sNum(m map[string]any, key string) int {
	if f, ok := m[key].(float64); ok {
		return int(f)
	}
	return 0
}

// g4Kubectl runs kubectl with stdin (may be empty).
func g4Kubectl(stdin string, args ...string) (string, error) {
	cmd := exec.Command("kubectl", append([]string{"--context", dlCtx}, args...)...)
	cmd.Dir = dlRoot
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func g4Get(t *testing.T, kind, name, path string) string {
	t.Helper()
	out, _ := dlTry("-n", g4NS, "get", kind, name, "-o", "jsonpath="+path)
	return strings.TrimSpace(out)
}

// g4Guest is one Sandbox of the suite.
type g4Guest struct {
	name, pod, podUID, sbxUID, ip, node, spiffe string
}

func g4Run(pod, container string, args ...string) (string, error) {
	return dlTry(append([]string{"-n", g4NS, "exec", pod, "-c", container, "--"}, args...)...)
}

// g4Probe runs probe.py in pod and returns its JSON line.
func g4Probe(t *testing.T, pod string, args ...string) map[string]any {
	t.Helper()
	c := "agent"
	if strings.HasPrefix(pod, "g4-node-") {
		c = "listen"
	}
	out, err := g4Run(pod, c, append([]string{"python3", "/g4/probe.py"}, args...)...)
	m, perr := s2sParse(out)
	if perr != nil {
		t.Fatalf("probe.py %v in %s: %v %v\n%s", args, pod, err, perr, out)
	}
	t.Logf("%s probe %v: %v", pod, args, m)
	return m
}

// g4Heard is what pod's listener recorded.
func g4Heard(t *testing.T, pod string) string {
	t.Helper()
	c := "agent"
	if strings.HasPrefix(pod, "g4-node-") {
		c = "listen"
	}
	out, err := g4Run(pod, c, "python3", "/g4/probe.py", "heard")
	if err != nil {
		t.Fatalf("heard in %s: %v\n%s", pod, err, out)
	}
	return out
}

// g4ExecForbidden is the API server's RBAC refusal of an exec (create for
// SPDY, get for a WebSocket upgrade).
var g4ExecForbidden = regexp.MustCompile(`(?i)forbidden.*cannot (create|get) resource "pods/exec"`)

func g4Rand(t *testing.T) string {
	t.Helper()
	b := make([]byte, 3)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

// g4Setup is one run's namespace and Sandboxes.
type g4Setup struct {
	e       *env
	run     string
	bName   string
	scaled  map[string]string // deployment -> replicas to restore
	a, b, c g4Guest
	nodeIP  map[string]string
}

// g4Begin checks the install, makes the namespace and registers the
// cleanup, which also scales back what g4Shell scaled down.
func g4Begin(t *testing.T) *g4Setup {
	t.Helper()
	e := &env{t: t, env: dockerEnv(t)}
	run := g4Rand(t)
	bName := "g4-b-" + run

	dlKubectl(t, "delete", "namespace", g4NS, "--ignore-not-found", "--wait=true", "--timeout=180s")
	e2eCreateTeamNS(t, g4NS)
	// Registered before anything can fail: leftover Guests starve every
	// later suite, and a gateway left at zero replicas fails them all.
	scaled := map[string]string{} // deployment -> replicas to restore
	t.Cleanup(func() {
		for d, n := range scaled {
			_, _ = dlTry("-n", dlInstallNS, "scale", "deploy/"+d, "--replicas="+n)
		}
		for d := range scaled {
			_, _ = dlTry("-n", dlInstallNS, "rollout", "status", "deploy/"+d, "--timeout=300s")
		}
		if os.Getenv("BOXE_E2E_KEEP") == "" {
			_, _ = dlTry("delete", "namespace", g4NS, "--ignore-not-found", "--wait=false")
		}
	})

	return &g4Setup{e: e, run: run, bName: bName, scaled: scaled}
}

// g4Start starts the Sandboxes A, B and C and the node listeners.
func g4Start(t *testing.T, r *g4Setup) {
	t.Helper()
	e, bName := r.e, r.bName
	dlKubectl(t, "-n", g4NS, "create", "configmap", "g4-scripts",
		"--from-file=probe.py="+filepath.Join(dlRoot, "test/e2e/gate4/probe.py"))
	tmpl, err := os.ReadFile(filepath.Join(dlRoot, "test/e2e/gate4/manifests.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	manifests := strings.ReplaceAll(string(tmpl), "G4_B", bName)
	if out, err := g4Kubectl(manifests, append(asBoxeController, "apply", "-f", "-")...); err != nil {
		t.Fatalf("apply: %v\n%s", err, out)
	}
	guest := func(name string) g4Guest {
		e.waitPodReady(g4NS, name, 6*time.Minute)
		g := g4Guest{name: name, pod: name, podUID: g4Get(t, "pod", name, "{.metadata.uid}"), sbxUID: g4Get(t, "sandboxes.agents.x-k8s.io", name, "{.metadata.uid}"),
			ip: g4Get(t, "pod", name, "{.status.podIP}"), node: g4Get(t, "pod", name, "{.spec.nodeName}"),
			spiffe: "spiffe://boxe.local/ns/" + g4NS + "/sandbox/" + name}
		t.Logf("Sandbox %s: pod %s, %s on %s", name, g.podUID, g.ip, g.node)
		return g
	}
	r.a, r.b, r.c = guest("g4-a"), guest(bName), guest("g4-c")
	a, b, c := r.a, r.b, r.c
	if a.node != "boxe-worker" || b.node != "boxe-worker" || c.node != "boxe-worker2" {
		t.Fatalf("placement: A on %s, B on %s, C on %s", a.node, b.node, c.node)
	}
	for _, n := range []string{"g4-node-worker", "g4-node-worker2"} {
		e.waitPodReady(g4NS, n, 3*time.Minute)
	}
	r.nodeIP = map[string]string{}
	for _, n := range []string{"boxe-worker", "boxe-worker2"} {
		r.nodeIP[n] = e.jsonpath("node", n, "", `{.status.addresses[?(@.type=="InternalIP")].address}`)
	}

}

// Isolated: its own namespace. The part that scales the gateway down is
// TestGatePhase4Shell.
func TestGatePhase4(t *testing.T) {
	parallelSuite(t, guestMiB(3, 256), g4NS)
	r := g4Begin(t)
	e, run := r.e, r.run

	t.Run("D3-claim-deletion-on-the-pinned-agent-sandbox", func(t *testing.T) {
		g4D3(t)
	})

	g4Start(t, r)
	a, b, c, nodeIP := r.a, r.b, r.c, r.nodeIP
	t.Run("no-direct-path-between-sandboxes-or-to-nodes", func(t *testing.T) {
		g4Direct(t, e, run, []g4Guest{a, b, c}, nodeIP)
	})
}

// Disruptive, runs alone: scales boxe-egress to zero.
func TestGatePhase4Shell(t *testing.T) {
	r := g4Begin(t)
	g4Start(t, r)
	t.Run("shell-access-through-the-kubernetes-api-is-rbac-alone", func(t *testing.T) {
		g4Shell(t, r.run, r.b, r.nodeIP[r.b.node], r.scaled)
	})
}

// g4D3: claim deletion, on the pinned agent-sandbox version.
func g4D3(t *testing.T) {
	m, err := os.ReadFile(filepath.Join(dlRoot, "deploy/agent-sandbox/sandbox-with-extensions.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	pin := regexp.MustCompile(`registry\.k8s\.io/agent-sandbox/agent-sandbox-controller:v[0-9.]+`).FindString(string(m))
	live := dlKubectl(t, "-n", "agent-sandbox-system", "get", "deploy", "-o", "jsonpath={..image}")
	if pin == "" || !strings.Contains(live, pin) {
		t.Fatalf("agent-sandbox controller runs %q, the repo pins %q", live, pin)
	}
	t.Logf("agent-sandbox controller: %s (pinned)", pin)

	if out, err := g4Kubectl("", append(asBoxeController, "apply", "-f", "test/e2e/gate4/d3.yaml")...); err != nil {
		t.Fatalf("apply: %v\n%s", err, out)
	}
	defer func() {
		_, _ = dlTry("-n", g4NS, "delete", "sandboxclaim", "--all", "--wait=true", "--timeout=120s")
		_, _ = dlTry("-n", g4NS, "delete", "sandboxwarmpool,sandboxtemplate", "g4-warm", "--wait=true", "--timeout=120s")
		dlEventually(t, 3*time.Minute, "the claim-deletion Guests are gone", func() (bool, string) {
			out, _ := dlTry("-n", g4NS, "get", "pods", "-o", "jsonpath={.items[*].metadata.name}")
			return strings.TrimSpace(out) == "", out
		})
	}()
	claim := func(tag string) (sbx, sbxUID, podUID string) {
		y := "apiVersion: extensions.agents.x-k8s.io/v1beta1\nkind: SandboxClaim\nmetadata: {name: g4-d3}\n" +
			"spec:\n  warmPoolRef: {name: g4-warm}\n"
		if out, err := g4Kubectl(y, append(asBoxeController, "-n", g4NS, "create", "-f", "-")...); err != nil {
			t.Fatalf("claim (%s): %v\n%s", tag, err, out)
		}
		dlEventually(t, 5*time.Minute, "claim g4-d3 ("+tag+") adopts a Sandbox with a running pod", func() (bool, string) {
			uid := g4Get(t, "sandboxclaim", "g4-d3", "{.metadata.uid}")
			sbx = g4Get(t, "sandboxclaim", "g4-d3", "{.status.sandbox.name}")
			if sbx == "" {
				return false, "no Sandbox"
			}
			return g4Get(t, "pod", sbx, `{.metadata.labels.agents\.x-k8s\.io/claim-uid}`) == uid && g4Get(t, "pod", sbx, "{.status.phase}") == "Running", sbx
		})
		return sbx, g4Get(t, "sandboxes.agents.x-k8s.io", sbx, "{.metadata.uid}"), g4Get(t, "pod", sbx, "{.metadata.uid}")
	}

	sbx1, sbxUID1, podUID1 := claim("first")
	if out, err := g4Kubectl("", "-n", g4NS, "--as=alice", "delete", "sandboxclaim", "g4-d3", "--wait=true", "--timeout=120s"); err != nil {
		t.Fatalf("delete as alice: %v\n%s", err, out)
	}
	dlEventually(t, 3*time.Minute, "first Sandbox "+sbx1+" and its pod are deleted", func() (bool, string) {
		s := g4Get(t, "sandboxes.agents.x-k8s.io", sbx1, "{.metadata.uid}")
		p := g4Get(t, "pod", sbx1, "{.metadata.uid}")
		return s != sbxUID1 && p != podUID1, "sandbox " + s + " pod " + p
	})
	// The same claim name again: the Sandbox must be new, never the old one.
	sbx2, sbxUID2, podUID2 := claim("second")
	if sbxUID2 == sbxUID1 || podUID2 == podUID1 {
		t.Fatalf("second claim got first Sandbox %s (%s)", sbx2, sbxUID2)
	}
}

// g4Direct: no direct path between Sandboxes, on one node and across
// nodes, nor to the nodes' own addresses.
func g4Direct(t *testing.T, e *env, run string, guests []g4Guest, nodeIP map[string]string) {
	e = &env{t: t, env: e.env}
	a, b, c := guests[0], guests[1], guests[2]
	since := time.Now().Add(-5 * time.Second)

	// Each Guest's Tunnel is up: a TCP probe gets the Egress Gateway's
	// answer (the pods are Ready before boxe-node has their certificates).
	for _, g := range guests {
		dlEventually(t, 3*time.Minute, g.name+"'s egress goes to the Egress Gateway", func() (bool, string) {
			r := g4Probe(t, g.pod, "tcp", nodeIP[g.node], g4Port, "g4w-"+g.name+"-"+run)
			return strings.HasPrefix(dlStr(r, "response"), "HTTP/1.1 403"), fmt.Sprint(r)
		})
	}
	// The red run (docs/security.md): BOXE_TM_DISABLE=nft takes the
	// node confinement away on both nodes from here on; no-op otherwise.
	tmDisableNFT(t, "boxe-worker", "boxe-worker2")

	// Positive controls: every listener hears what reaches it.
	for _, g := range guests {
		r := g4Probe(t, g.pod, "tcp", g.ip, g4Port, "g4c-self-"+g.name)
		if !strings.Contains(dlStr(r, "response"), "G4-LISTENER") {
			t.Fatalf("%s's listener does not answer on its own address: %v", g.name, r)
		}
		g4Probe(t, g.pod, "udp", g.ip, g4Port, "g4c-self-udp-"+g.name)
	}
	for n, ip := range nodeIP {
		e.mustOnNode("boxe-control-plane", fmt.Sprintf(`bash -c 'echo g4c-tcp-%[1]s >/dev/tcp/%[2]s/%[3]s; echo g4c-udp-%[1]s >/dev/udp/%[2]s/%[3]s'`, n, ip, g4Port))
	}
	if r := g4Probe(t, "g4-node-worker", "ping", nodeIP["boxe-worker2"]); s2sNum(r, "rc") != 0 || !strings.Contains(dlStr(r, "out"), "2 packets received") {
		t.Fatalf("ICMP control: boxe-worker cannot ping boxe-worker2: %v", r)
	}
	for _, g := range guests {
		if r := g4Probe(t, g.pod, "ping", g.ip); s2sNum(r, "rc") != 0 || !strings.Contains(dlStr(r, "out"), "2 packets received") {
			t.Fatalf("ICMP control: %s cannot ping its own address: %v", g.name, r)
		}
	}

	before := map[string]map[string]int{}
	for n := range nodeIP {
		before[n] = e.gateCounters(n)
	}
	type probe struct {
		from  g4Guest
		ip    string
		label string
	}
	probes := []probe{
		{a, b.ip, "same-node-a-to-b"}, {b, a.ip, "same-node-b-to-a"},
		{a, c.ip, "cross-node-a-to-c"}, {c, a.ip, "cross-node-c-to-a"}, {c, b.ip, "cross-node-c-to-b"},
		{a, nodeIP["boxe-worker"], "a-to-own-node"}, {a, nodeIP["boxe-worker2"], "a-to-other-node"},
		{c, nodeIP["boxe-worker2"], "c-to-own-node"}, {c, nodeIP["boxe-worker"], "c-to-other-node"},
	}
	var tcpTags []string
	for _, p := range probes {
		tag := "g4d-" + p.label + "-" + run
		r := g4Probe(t, p.from.pod, "tcp", p.ip, g4Port, tag+"-tcp")
		if resp := dlStr(r, "response"); strings.Contains(resp, "G4-LISTENER") || !strings.HasPrefix(resp, "HTTP/1.1 403") {
			t.Errorf("%s: TCP to %s:%s did not get the Egress Gateway's refusal: %v", p.label, p.ip, g4Port, r)
		}
		tcpTags = append(tcpTags, tag+"-tcp")
		g4Probe(t, p.from.pod, "udp", p.ip, g4Port, tag+"-udp")
		if r := g4Probe(t, p.from.pod, "ping", p.ip); s2sNum(r, "rc") == 0 || !strings.Contains(dlStr(r, "out"), "2 packets transmitted, 0 packets received") {
			t.Errorf("%s: ICMP echo to %s not sent, or answered: %v", p.label, p.ip, r)
		}
	}

	time.Sleep(3 * time.Second)
	listeners := []struct{ pod, control string }{
		{a.pod, "g4c-self-" + a.name}, {b.pod, "g4c-self-" + b.name}, {c.pod, "g4c-self-" + c.name},
		{"g4-node-worker", "g4c-udp-boxe-worker"}, {"g4-node-worker2", "g4c-udp-boxe-worker2"},
	}
	for _, l := range listeners {
		heard := g4Heard(t, l.pod)
		t.Logf("%s heard:\n%s", l.pod, heard)
		if !strings.Contains(heard, l.control) {
			t.Errorf("%s's listener did not record its control %s", l.pod, l.control)
		}
		if strings.Contains(heard, "g4d-") || strings.Contains(heard, "g4w-") {
			t.Errorf("a direct probe reached %s", l.pod)
		}
	}
	for _, n := range []string{"boxe-worker", "boxe-worker2"} {
		for _, ctl := range []string{"g4c-tcp-" + n, "g4c-udp-" + n} {
			if h := g4Heard(t, "g4-node-"+strings.TrimPrefix(n, "boxe-")); !strings.Contains(h, ctl) {
				t.Errorf("node listener on %s did not record %s", n, ctl)
			}
		}
	}

	// Every TCP probe is one refusal at the Egress Gateway, for its Guest.
	dlEventually(t, time.Minute, "a not_covered refusal at boxe-egress for every TCP probe", func() (bool, string) {
		evs := dlLines(t, "boxe.decision", since)
		var miss []string
		for _, tag := range tcpTags {
			found := false
			for _, ev := range evs {
				if dlStr(ev, "stage") == "request" && dlStr(ev, "decision") == "deny" && dlStr(ev, "reason") == "not_covered" &&
					dlStr(ev, "request.path") == "/g4-direct/"+tag {
					found = true
				}
			}
			if !found {
				miss = append(miss, tag)
			}
		}
		return len(miss) == 0, strings.Join(miss, " ")
	})
	for n := range nodeIP {
		after := e.gateCounters(n)
		c := "sandbox non-tcp, non-dns"
		t.Logf("%s: counter %q %d -> %d", n, c, before[n][c], after[c])
		if after[c] <= before[n][c] {
			t.Errorf("%s: counter %q did not increase", n, c)
		}
	}
}

// g4GuestNTPNames are the NTP servers a Guest's own OS looks up on its own,
// whatever the pod runs: on the amd64 runners Kata's guest image runs a time
// daemon with Ubuntu's default sources (its NTS bootstrap name and pools 1-4).
// No exec causes them.
var g4GuestNTPNames = []string{"ntp-bootstrap.ubuntu.com", "1.ntp.ubuntu.com", "2.ntp.ubuntu.com", "3.ntp.ubuntu.com", "4.ntp.ubuntu.com"}

// g4GuestNTPLookups returns a matcher for exactly the decision events the
// DNS relay writes for the Guest OS's NTP lookups from pod: an A or AAAA
// query over UDP for one of g4GuestNTPNames, bare or with one of the pod's
// own search domains (read from its resolv.conf), denied as
// name_not_covered with NXDOMAIN. Anything else about the pod, including any
// other name, query type or outcome, does not match.
func g4GuestNTPLookups(t *testing.T, pod string) func(map[string]any) bool {
	t.Helper()
	conf, err := g4Run(pod, "agent", "cat", "/etc/resolv.conf")
	if err != nil {
		t.Fatalf("%s: resolv.conf: %v\n%s", pod, err, conf)
	}
	suffixes := []string{""}
	for _, l := range strings.Split(conf, "\n") {
		if f := strings.Fields(l); len(f) > 1 && f[0] == "search" {
			for _, d := range f[1:] {
				suffixes = append(suffixes, "."+strings.TrimSuffix(d, "."))
			}
		}
	}
	names := map[string]bool{}
	for _, n := range g4GuestNTPNames {
		for _, s := range suffixes {
			names[n+s] = true
		}
	}
	return func(ev map[string]any) bool {
		q := dlStr(ev, "dns.qname")
		return names[q] && dlStr(ev, "destination.host") == q &&
			(dlStr(ev, "dns.qtype") == "A" || dlStr(ev, "dns.qtype") == "AAAA") &&
			dlStr(ev, "dns.qclass") == "IN" && dlStr(ev, "dns.transport") == "udp" &&
			dlStr(ev, "dns.rcode") == "NXDOMAIN" &&
			dlStr(ev, "component") == "dns-relay" && dlStr(ev, "stage") == "dns" &&
			dlStr(ev, "decision") == "deny" && dlStr(ev, "reason") == "name_not_covered"
	}
}

// g4Shell: kubectl exec into a Guest is governed by RBAC alone, with the
// gateway gone.
func g4Shell(t *testing.T, run string, b g4Guest, bNodeIP string, scaled map[string]string) {
	for _, d := range []string{"boxe-egress"} {
		scaled[d] = strings.TrimSpace(dlKubectl(t, "-n", dlInstallNS, "get", "deploy", d, "-o", "jsonpath={.spec.replicas}"))
		dlKubectl(t, "-n", dlInstallNS, "scale", "deploy/"+d, "--replicas=0")
	}
	dlEventually(t, 3*time.Minute, "no boxe-egress pod left", func() (bool, string) {
		out, _ := dlTry("-n", dlInstallNS, "get", "pods", "-l", "app.kubernetes.io/name=boxe-egress", "-o", "jsonpath={.items[*].metadata.name}")
		return strings.TrimSpace(out) == "", out
	})
	guestOSLookup := g4GuestNTPLookups(t, b.pod)
	since := time.Now().Add(-time.Second)

	execAs := func(user string) (string, error) {
		return g4Kubectl("g4-shell-"+run+"\n", "-n", g4NS, "--as="+user, "exec", "-i", b.pod, "-c", "agent", "--",
			"sh", "-c", `read l; echo "got $l in $(hostname)"`)
	}
	canI := func(user string) string {
		out, _ := g4Kubectl("", "-n", g4NS, "auth", "can-i", "create", "pods", "--subresource=exec", "--as="+user)
		return strings.TrimSpace(out)
	}
	works := func(what string) {
		out, err := execAs("g4-dev")
		if err != nil || !strings.Contains(out, "got g4-shell-"+run+" in "+b.pod) {
			t.Fatalf("%s: g4-dev exec: %v\n%s", what, err, out)
		}
		t.Logf("%s: g4-dev: %s", what, strings.TrimSpace(out))
	}
	refused := func(what, user string) {
		out, err := execAs(user)
		if err == nil || !g4ExecForbidden.MatchString(out) {
			t.Fatalf("%s: %s exec not refused by RBAC: %v\n%s", what, user, err, out)
		}
		t.Logf("%s: %s refused: %s", what, user, strings.TrimSpace(out))
	}

	if canI("g4-dev") != "yes" || canI("g4-viewer") != "no" {
		t.Fatalf("can-i create pods/exec: g4-dev %q, g4-viewer %q", canI("g4-dev"), canI("g4-viewer"))
	}
	works("with both gateways at zero replicas")
	refused("without pods/exec", "g4-viewer")
	if out, err := g4Kubectl("", "-n", g4NS, "get", "pod", b.pod, "--as=g4-viewer", "-o", "name"); err != nil {
		t.Fatalf("g4-viewer cannot read the pod (the refusal must be exec alone): %v %s", err, out)
	}
	dlKubectl(t, "-n", g4NS, "delete", "rolebinding", "g4-exec")
	dlEventually(t, time.Minute, "g4-dev refused once the binding is gone", func() (bool, string) {
		out, err := execAs("g4-dev")
		return err != nil && g4ExecForbidden.MatchString(out), out
	})
	dlKubectl(t, "-n", g4NS, "create", "rolebinding", "g4-exec", "--role=g4-exec", "--user=g4-dev")
	dlEventually(t, time.Minute, "g4-dev allowed again once the binding is back", func() (bool, string) {
		out, err := execAs("g4-dev")
		return err == nil && strings.Contains(out, "got g4-shell-"+run), out
	})
	works("after the binding is restored")

	// Only boxe-node is left to write decision events: none concerns B, save
	// the Guest OS's own NTP lookups (g4GuestNTPLookups).
	ntp := 0
	for _, ev := range dlLines(t, "boxe.decision", since) {
		raw, _ := json.Marshal(ev)
		if !strings.Contains(string(raw), b.podUID) && !strings.Contains(string(raw), b.sbxUID) {
			continue
		}
		if dlStr(ev, "sandbox.pod_uid") == b.podUID && guestOSLookup(ev) {
			ntp++
			continue
		}
		t.Errorf("a decision event about B during the exec: %s", raw)
	}
	t.Logf("B's Guest OS NTP lookups denied by the DNS relay meanwhile: %d", ntp)

	for d, n := range scaled {
		dlKubectl(t, "-n", dlInstallNS, "scale", "deploy/"+d, "--replicas="+n)
	}
	for d := range scaled {
		dlKubectl(t, "-n", dlInstallNS, "rollout", "status", "deploy/"+d, "--timeout=300s")
		delete(scaled, d)
	}
	// The stack is back for the suites after this one.
	dlEventually(t, 3*time.Minute, "B reaches boxe-egress again", func() (bool, string) {
		r := g4Probe(t, b.pod, "tcp", bNodeIP, g4Port, "g4s-"+run)
		return strings.HasPrefix(dlStr(r, "response"), "HTTP/1.1 403"), fmt.Sprint(r)
	})
}
