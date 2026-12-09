//go:build e2e

// The phase 4 gate: the lines of it
// that no other suite proves, on kind, from Kata Guests. The other lines are
// proved by suites that run in the same `make gate` run:
//
//   - Sandbox A calls Sandbox B and B sees A; B's rule removed: denied; A's
//     egress rule removed: no resolution; the two-agent A2A exchange with
//     streaming: TestSandboxToSandbox (s2s_test.go).
//   - The claimed-pod stamp, suspend and resume, unclaimed warm pod:
//     TestCreatorStamp (creator_test.go).
//
// This suite adds, in namespace boxe-e2e-gate4 (testdata in test/e2e/gate4):
//
//  1. The ingress serving CA published to the cluster is
//     name-constrained to the ingress domain, the running minter has its
//     cap and rate, and its refusal counters are exported.
//  2. On the pinned agent-sandbox version: the controller runs the
//     version deploy/agent-sandbox pins; deleting a claim deletes its
//     Sandbox and pod, and a later claim of the same name for someone else
//     (written as boxe-controller writes a boxe Sandbox's claim, with the
//     creator's stamp) gets a new Sandbox stamped with its own creator,
//     never the old one; the warm pool's refills are unstamped.
//  3. No direct path between two Sandboxes, on one node (A and B) and
//     across nodes (A and C, both ways), nor from a Sandbox to either
//     node's own address: TCP gets the Egress Gateway's refusal and a
//     decision event, never the listener; UDP and ICMP are dropped. Every
//     Guest and both nodes run a TCP and UDP listener that records anything
//     that arrives, with positive controls for each listener and for ICMP.
//  4. Guest A, with a wildcard ingress-domain sandboxToken rule,
//     cycles 240 new hostnames and is refused at boxe-egress with decision
//     events naming it, while boxe_ingress_certs_refusals_total
//     {reason="rate_limited"} stays flat on every boxe-ingress replica, and
//     meanwhile Guest C reaches B under a hostname made for this run, so no
//     replica certified it before.
//  5. Shell access through the Kubernetes API works and is governed by RBAC
//     alone: with boxe-egress and boxe-ingress scaled to zero, a user bound
//     to pods/exec execs into a Guest (stdin and stdout), a user without it
//     is refused, removing the binding refuses the first user and restoring
//     it lets them in again; no decision event concerns the Guest meanwhile.
//
// It relies on the run's zone for the ingress domain (e2eSeedDNS).
// TestGatePhase4 is isolated; TestGatePhase4Shell, the shell check, scales
// boxe-egress and boxe-ingress to zero for a while, so it runs alone; both
// are restored at the end, even on failure. BOXE_E2E_KEEP=1 keeps the namespace.
//
//	go test -tags e2e ./test/e2e/ -run 'TestGatePhase4$' -count=1 -v -timeout 40m
package e2e

import (
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	g4NS     = "boxe-e2e-gate4"
	g4Domain = "sandboxes.internal"
	g4Port   = "47000"
	g4CTB    = "boxe.dev:ingress-serving:primary"
	g4Key    = `boxe\.dev/creator`
)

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

// g4Agent runs agent.py (test/e2e/s2s) in a Guest.
func g4Agent(pod string, args ...string) map[string]any {
	out, _ := g4Run(pod, "agent", append([]string{"python3", "/g4/agent.py"}, args...)...)
	m, _ := s2sParse(out)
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

// g4CertsMetric sums a series of every boxe-ingress certs container
// (port 9092), keyed by pod.
func g4CertsMetric(t *testing.T, series string) map[string]float64 {
	t.Helper()
	got := map[string]float64{}
	for _, p := range dlPods(t, "app.kubernetes.io/name=boxe-ingress") {
		body := dlKubectl(t, "get", "--raw", fmt.Sprintf("/api/v1/namespaces/%s/pods/%s:9092/proxy/metrics", dlInstallNS, p))
		found := false
		for _, l := range strings.Split(body, "\n") {
			if strings.HasPrefix(l, series+" ") {
				v, err := strconv.ParseFloat(strings.TrimSpace(l[len(series):]), 64)
				if err == nil {
					got[p] = v
					found = true
				}
			}
		}
		if !found {
			t.Fatalf("%s: no series %s on :9092", p, series)
		}
	}
	return got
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
	bHost   string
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

	return &g4Setup{e: e, run: run, bName: bName, bHost: "8080-" + bName + "." + g4NS + "." + g4Domain, scaled: scaled}
}

// g4Start starts the Sandboxes A, B and C and the node listeners.
func g4Start(t *testing.T, r *g4Setup) {
	t.Helper()
	e, bName := r.e, r.bName
	dlKubectl(t, "-n", g4NS, "create", "configmap", "g4-scripts",
		"--from-file=probe.py="+filepath.Join(dlRoot, "test/e2e/gate4/probe.py"),
		"--from-file=agent.py="+filepath.Join(dlRoot, "test/e2e/s2s/agent.py"))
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

// Isolated: its own namespace; the ingress domain's zone is the run's
// (e2eSeedDNS). The part that scales the gateways down is
// TestGatePhase4Shell.
func TestGatePhase4(t *testing.T) {
	parallelSuite(t, guestMiB(3, 256), g4NS)
	r := g4Begin(t)
	e, run := r.e, r.run
	t.Run("D60-serving-CA-name-constrained-and-minting-bounded", func(t *testing.T) {
		bundle := dlKubectl(t, "get", "clustertrustbundle", g4CTB, "-o", "jsonpath={.spec.trustBundle}")
		n := 0
		for rest := []byte(bundle); ; {
			var b *pem.Block
			b, rest = pem.Decode(rest)
			if b == nil {
				break
			}
			c, err := x509.ParseCertificate(b.Bytes)
			if err != nil {
				t.Fatalf("%s: %v", g4CTB, err)
			}
			n++
			var excluded []string
			for _, r := range c.ExcludedIPRanges {
				excluded = append(excluded, r.String())
			}
			t.Logf("%s: CA %q, permitted DNS %v (critical %v), excluded IP %v", g4CTB, c.Subject.CommonName, c.PermittedDNSDomains, c.PermittedDNSDomainsCritical, excluded)
			if !c.IsCA || !c.PermittedDNSDomainsCritical || len(c.PermittedDNSDomains) != 1 || c.PermittedDNSDomains[0] != g4Domain ||
				!strings.Contains(" "+strings.Join(excluded, " ")+" ", " 0.0.0.0/0 ") || !strings.Contains(" "+strings.Join(excluded, " ")+" ", " ::/0 ") {
				t.Errorf("serving CA %q is not name-constrained to %s alone with all IPs excluded", c.Subject.CommonName, g4Domain)
			}
		}
		if n == 0 {
			t.Fatalf("%s holds no certificate", g4CTB)
		}
		args := dlKubectl(t, "-n", dlInstallNS, "get", "deploy", "boxe-ingress", "-o", `jsonpath={.spec.template.spec.containers[?(@.name=="certs")].args}`)
		for _, want := range []string{"--max-leaves=1024", "--new-name-rate=1", "--new-name-burst=64"} {
			if !strings.Contains(args, `"`+want+`"`) {
				t.Errorf("certs container args %s lack %s", args, want)
			}
		}
		// The ingress domain comes from the install settings: the
		// flag expands BOXE_INGRESS_DOMAIN, which is boxe-install's
		// ingressDomain.
		if !strings.Contains(args, `"--ingress-domain=`+g4Domain+`"`) {
			envRef := dlKubectl(t, "-n", dlInstallNS, "get", "deploy", "boxe-ingress", "-o",
				`jsonpath={.spec.template.spec.containers[?(@.name=="certs")].env[?(@.name=="BOXE_INGRESS_DOMAIN")].valueFrom.configMapKeyRef}`)
			domain := strings.TrimSpace(dlKubectl(t, "-n", dlInstallNS, "get", "configmap", "boxe-install", "-o", "jsonpath={.data.ingressDomain}"))
			if !strings.Contains(args, `"--ingress-domain=$(BOXE_INGRESS_DOMAIN)"`) || !strings.Contains(envRef, `"name":"boxe-install"`) ||
				!strings.Contains(envRef, `"key":"ingressDomain"`) || domain != g4Domain {
				t.Errorf("certs container args %s, BOXE_INGRESS_DOMAIN from %s, boxe-install ingressDomain %q: want the ingress domain %s",
					args, envRef, domain, g4Domain)
			}
		}
		if strings.Contains(args, "allow-unconstrained-ca") {
			t.Errorf("certs container runs with --allow-unconstrained-ca: %s", args)
		}
		for p, v := range g4CertsMetric(t, `boxe_ingress_certs_refusals_total{reason="ca_unconstrained"}`) {
			if v != 0 {
				t.Errorf("%s refused %v mints for an unconstrained CA", p, v)
			}
		}
		t.Logf("live leaves %v, rate_limited %v", g4CertsMetric(t, "boxe_ingress_certs_live_leaves"),
			g4CertsMetric(t, `boxe_ingress_certs_refusals_total{reason="rate_limited"}`))
	})

	t.Run("D3-claim-deletion-on-the-pinned-agent-sandbox", func(t *testing.T) {
		g4D3(t)
	})

	// The Sandboxes of lines 3 to 5.
	g4Start(t, r)
	a, b, c, nodeIP := r.a, r.b, r.c, r.nodeIP
	t.Run("no-direct-path-between-sandboxes-or-to-nodes", func(t *testing.T) {
		g4Direct(t, e, run, []g4Guest{a, b, c}, nodeIP)
	})

	bHost := r.bHost
	t.Run("D67-flood-refused-at-egress-certs-not-rate-limited-new-hostname-reached", func(t *testing.T) {
		g4D67(t, run, a, b, c, bHost)
	})

}

// Disruptive, runs alone: scales boxe-egress and boxe-ingress to zero.
func TestGatePhase4Shell(t *testing.T) {
	r := g4Begin(t)
	g4Start(t, r)
	t.Run("shell-access-through-the-kubernetes-api-is-rbac-alone", func(t *testing.T) {
		g4Shell(t, r.run, r.b, r.c, r.bHost, r.scaled)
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
	stamps := func(sbx string) (meta, tmpl, pod string) {
		return g4Get(t, "sandboxes.agents.x-k8s.io", sbx, "{.metadata.annotations."+g4Key+"}"),
			g4Get(t, "sandboxes.agents.x-k8s.io", sbx, "{.spec.podTemplate.metadata.annotations."+g4Key+"}"),
			g4Get(t, "pod", sbx, "{.metadata.annotations."+g4Key+"}")
	}
	warmUnstamped := func(what string) {
		var warm []string
		dlEventually(t, 5*time.Minute, what+": a warm pod exists", func() (bool, string) {
			out, _ := dlTry("-n", g4NS, "get", "pods", "-l", "agents.x-k8s.io/warm-pool-sandbox", "-o", "jsonpath={.items[*].metadata.name}")
			warm = strings.Fields(out)
			return len(warm) > 0, out
		})
		for _, w := range warm {
			if m, tm, p := stamps(w); m != "" || tm != "" || p != "" {
				t.Errorf("%s: unclaimed warm Sandbox %s stamped %q %q %q", what, w, m, tm, p)
			}
		}
		t.Logf("%s: warm %v unstamped", what, warm)
	}
	// claim writes claim g4-d3 for user as boxe-controller does for a boxe
	// Sandbox of user's: the creator stamp copied into both places.
	claim := func(user string) (sbx, sbxUID, podUID string) {
		y := "apiVersion: extensions.agents.x-k8s.io/v1beta1\nkind: SandboxClaim\nmetadata: {name: g4-d3, annotations: {boxe.dev/creator: " + user + "}}\n" +
			"spec:\n  warmPoolRef: {name: g4-warm}\n  additionalPodMetadata: {annotations: {boxe.dev/creator: " + user + "}}\n"
		if out, err := g4Kubectl(y, append(asBoxeController, "-n", g4NS, "create", "-f", "-")...); err != nil {
			t.Fatalf("claim as %s: %v\n%s", user, err, out)
		}
		dlEventually(t, 5*time.Minute, "claim g4-d3 by "+user+" adopts a Sandbox with a running pod", func() (bool, string) {
			uid := g4Get(t, "sandboxclaim", "g4-d3", "{.metadata.uid}")
			sbx = g4Get(t, "sandboxclaim", "g4-d3", "{.status.sandbox.name}")
			if sbx == "" {
				return false, "no Sandbox"
			}
			return g4Get(t, "pod", sbx, `{.metadata.labels.agents\.x-k8s\.io/claim-uid}`) == uid && g4Get(t, "pod", sbx, "{.status.phase}") == "Running", sbx
		})
		claimMeta := g4Get(t, "sandboxclaim", "g4-d3", "{.metadata.annotations."+g4Key+"}")
		claimPod := g4Get(t, "sandboxclaim", "g4-d3", "{.spec.additionalPodMetadata.annotations."+g4Key+"}")
		_, tm, p := stamps(sbx)
		t.Logf("claim g4-d3 by %s: stamps claim %q/%q, Sandbox %s template %q, pod %q", user, claimMeta, claimPod, sbx, tm, p)
		if claimMeta != user || claimPod != user || tm != user || p != claimMeta {
			t.Fatalf("claim by %s: pod stamp %q, claim's %q", user, p, claimMeta)
		}
		return sbx, g4Get(t, "sandboxes.agents.x-k8s.io", sbx, "{.metadata.uid}"), g4Get(t, "pod", sbx, "{.metadata.uid}")
	}

	warmUnstamped("before any claim")
	sbx1, sbxUID1, podUID1 := claim("alice")
	if out, err := g4Kubectl("", "-n", g4NS, "--as=alice", "delete", "sandboxclaim", "g4-d3", "--wait=true", "--timeout=120s"); err != nil {
		t.Fatalf("delete as alice: %v\n%s", err, out)
	}
	dlEventually(t, 3*time.Minute, "alice's Sandbox "+sbx1+" and its pod are deleted", func() (bool, string) {
		s := g4Get(t, "sandboxes.agents.x-k8s.io", sbx1, "{.metadata.uid}")
		p := g4Get(t, "pod", sbx1, "{.metadata.uid}")
		return s != sbxUID1 && p != podUID1, "sandbox " + s + " pod " + p
	})
	// The same claim name again, by bob: the identity name (and hostname)
	// are the same, the Sandbox and its stamp must not be.
	sbx2, sbxUID2, podUID2 := claim("bob")
	if sbxUID2 == sbxUID1 || podUID2 == podUID1 {
		t.Fatalf("bob's claim got alice's Sandbox %s (%s)", sbx2, sbxUID2)
	}
	list := dlKubectl(t, "-n", g4NS, "get", "pods,sandboxes.agents.x-k8s.io", "-o",
		`jsonpath={range .items[*]}{.kind}/{.metadata.name}={.metadata.annotations.boxe\.dev/creator}{.spec.podTemplate.metadata.annotations.boxe\.dev/creator}{"\n"}{end}`)
	t.Logf("stamps after bob's claim:\n%s", list)
	if strings.Contains(list, "alice") {
		t.Fatalf("a Sandbox or pod still records alice:\n%s", list)
	}
	warmUnstamped("after the refills")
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

// g4D67: the wildcard flood is held at boxe-egress, boxe-ingress's minter
// never rate limits, and another Sandbox meanwhile reaches a new hostname.
func g4D67(t *testing.T, run string, a, b, c g4Guest, bHost string) {
	for _, p := range []string{"g4-flood", "g4-caller"} {
		dlEventually(t, 2*time.Minute, "EgressPolicy "+p+" accepted", func() (bool, string) {
			out, _ := dlTry("-n", g4NS, "get", "egresspolicy", p, "-o", `jsonpath={.status.conditions[?(@.type=="Accepted")].status}`)
			return strings.TrimSpace(out) == "True", out
		})
	}
	// Resolution only: neither touches boxe-ingress, so B's hostname stays
	// uncertified until C's first request.
	dlEventually(t, 2*time.Minute, "the wildcard name resolves in A", func() (bool, string) {
		m := g4Agent(a.pod, "resolve", "8080-g4-warmup."+g4NS+"."+g4Domain)
		return m != nil && m["ok"] == true, fmt.Sprint(m)
	})
	dlEventually(t, 2*time.Minute, "B's hostname resolves in C", func() (bool, string) {
		m := g4Agent(c.pod, "resolve", bHost)
		return m != nil && m["ok"] == true, fmt.Sprint(m)
	})

	ingressPods := strings.Join(dlPods(t, "app.kubernetes.io/name=boxe-ingress"), " ")
	limited0 := g4CertsMetric(t, `boxe_ingress_certs_refusals_total{reason="rate_limited"}`)
	mints0 := g4CertsMetric(t, "boxe_ingress_certs_mints_total")
	egress0 := dlMetrics(t)[`boxe_egress_ingress_hosts_total{result="rate_limited"}`]
	since := time.Now().Add(-time.Second)

	const n = 240
	type result struct {
		out string
		err error
	}
	done := make(chan result, 1)
	start := time.Now()
	go func() {
		out, err := g4Run(a.pod, "agent", "python3", "/g4/agent.py", "cycle", "https://8080-g4-nx-"+run+"-%d."+g4NS+"."+g4Domain+"/", strconv.Itoa(n))
		done <- result{out, err}
	}()

	// Meanwhile C calls B under a hostname made for this run.
	wantCaller := fmt.Sprintf(`kind=sandbox, spiffe-id="%s", sandbox-uid="%s"`, c.spiffe, c.sbxUID)
	var echo map[string]any
	floodRunning := false
	dlEventually(t, 2*time.Minute, "C reaches B at "+bHost, func() (bool, string) {
		r := g4Agent(c.pod, "get", "https://"+bHost+"/echo")
		if s2sNum(r, "status") != 200 {
			return false, fmt.Sprint(r)
		}
		select {
		case res := <-done:
			done <- res
		default:
			floodRunning = true
		}
		echo = nil
		_ = json.Unmarshal([]byte(dlStr(r, "body")), &echo)
		return true, ""
	})
	reachedAt := time.Since(start)
	if got := s2sHeaders(echo["headers"], "boxe-caller"); len(got) != 1 || got[0] != wantCaller {
		t.Errorf("B saw boxe-caller %q, want exactly %q", got, wantCaller)
	}

	var res result
	select {
	case res = <-done:
	case <-time.After(10 * time.Minute):
		t.Fatal("the flood did not finish")
	}
	elapsed := time.Since(start)
	var rs []map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(res.out)), &rs); err != nil {
		t.Fatalf("cycle: %v %v\n%s", res.err, err, res.out)
	}
	limited, through := 0, 0
	for _, r := range rs {
		switch {
		case s2sNum(r, "status") == 429 && dlStr(r, "reason") == "ingress_rate_limited":
			limited++
		case s2sNum(r, "status") != 0:
			through++
		}
	}
	t.Logf("flood: %d new hostnames in %.0f s, %d refused at boxe-egress, %d went through; C reached B after %.1f s (flood still running: %v)",
		len(rs), elapsed.Seconds(), limited, through, reachedAt.Seconds(), floodRunning)
	// Per egress replica: a burst of 16 plus one per 10 s; two replicas.
	if limited == 0 || through > 2*(16+int(elapsed.Seconds()/10)+1) {
		t.Errorf("%d refused, %d through", limited, through)
	}
	if !floodRunning {
		t.Errorf("C reached B only after the flood had finished")
	}
	s2sWait(t, "refusals are decision events naming A", func() []map[string]any { return dlLines(t, "boxe.decision", since) },
		func(evs []map[string]any) bool {
			return s2sAny(evs, map[string]string{"stage": "request", "decision": "deny", "reason": "ingress_rate_limited",
				"sandbox.spiffe_id": a.spiffe, "sandbox.sandbox_uid": a.sbxUID})
		})
	s2sWait(t, "boxe-ingress admitted C to B", func() []map[string]any { return s2sIngressEvents(t, since) },
		func(evs []map[string]any) bool {
			return s2sAny(evs, map[string]string{"decision": "allow", "caller.spiffe_id": c.spiffe, "destination.host": bHost})
		})

	if now := strings.Join(dlPods(t, "app.kubernetes.io/name=boxe-ingress"), " "); now != ingressPods {
		t.Fatalf("boxe-ingress pods changed during the flood (%s -> %s): counters reset", ingressPods, now)
	}
	limited1 := g4CertsMetric(t, `boxe_ingress_certs_refusals_total{reason="rate_limited"}`)
	mints1 := g4CertsMetric(t, "boxe_ingress_certs_mints_total")
	for p, v := range limited1 {
		t.Logf("%s: rate_limited %v -> %v, mints %v -> %v", p, limited0[p], v, mints0[p], mints1[p])
		if v != limited0[p] {
			t.Errorf("%s: boxe_ingress_certs_refusals_total{reason=\"rate_limited\"} moved %v -> %v", p, limited0[p], v)
		}
	}
	t.Logf("boxe_egress_ingress_hosts_total{result=\"rate_limited\"}: %v -> %v", egress0, dlMetrics(t)[`boxe_egress_ingress_hosts_total{result="rate_limited"}`])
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

// g4Shell: kubectl exec into a Guest is governed by RBAC alone, with both
// gateways gone.
func g4Shell(t *testing.T, run string, b, c g4Guest, bHost string, scaled map[string]string) {
	for _, d := range []string{"boxe-egress", "boxe-ingress"} {
		scaled[d] = strings.TrimSpace(dlKubectl(t, "-n", dlInstallNS, "get", "deploy", d, "-o", "jsonpath={.spec.replicas}"))
		dlKubectl(t, "-n", dlInstallNS, "scale", "deploy/"+d, "--replicas=0")
	}
	dlEventually(t, 3*time.Minute, "no boxe-egress or boxe-ingress pod left", func() (bool, string) {
		out, _ := dlTry("-n", dlInstallNS, "get", "pods", "-l", "app.kubernetes.io/name in (boxe-egress,boxe-ingress)", "-o", "jsonpath={.items[*].metadata.name}")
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
	dlEventually(t, 3*time.Minute, "C reaches B again through both gateways", func() (bool, string) {
		r := g4Agent(c.pod, "get", "https://"+bHost+"/echo")
		return s2sNum(r, "status") == 200, fmt.Sprint(r)
	})
}
