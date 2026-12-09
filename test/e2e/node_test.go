//go:build e2e

// End-to-end: the confinement checks (hack/enforce-spike) against boxe-node on the kind
// cluster, from a Kata Guest and from containers nested in a Guest's dockerd,
// plus the agent's own lifecycle (restart, deletion, recycled interface
// names, warm pools, kube-proxy and kindnet restarts).
//
// Run with `make e2e` (needs the boxe kind cluster, Kata and agent-sandbox,
// boxe-podcert, boxe-identity and boxe-node deployed).
// Every TCP probe goes through the real Tunnel: the test deploys the
// test egress gateway (test/e2e/tunnel/gateway) and points boxe-node at it for
// its duration. The gateway accepts a CONNECT only with a valid Sandbox
// Certificate and answers "SPIKE origdst=<authority>", so a probe passes only
// if its connection was redirected to the Sandbox's own Tunnel, carried with
// the original destination, and authenticated, and never reached its target.
package e2e

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	ctx      = "kind-boxe"
	ns       = "boxe-e2e-node"
	node     = "boxe-worker"
	other    = "boxe-control-plane"
	apiSvc   = "10.96.0.1"
	dnsSvc   = "10.96.0.10"
	agentDS  = "boxe-node"
	agentNS  = "boxe-system"
	spikeBin = "/usr/local/bin/boxe-e2e-spike"
)

var root = func() string {
	_, f, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(f), "..", "..")
}()

func dockerEnv(t *testing.T) []string {
	t.Helper()
	e, err := vmEnv()
	if err != nil {
		t.Fatal(err)
	}
	return e
}

type env struct {
	t   *testing.T
	env []string
}

func (e *env) run(stdin []byte, name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	cmd.Env = e.env
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (e *env) must(stdin []byte, name string, args ...string) string {
	e.t.Helper()
	out, err := e.run(stdin, name, args...)
	if err != nil {
		e.t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
	}
	return out
}

func (e *env) kubectl(args ...string) (string, error) {
	return e.run(nil, "kubectl", append([]string{"--context", ctx}, args...)...)
}

func (e *env) mustKubectl(args ...string) string {
	e.t.Helper()
	return e.must(nil, "kubectl", append([]string{"--context", ctx}, args...)...)
}

func (e *env) onNode(n string, script string) (string, error) {
	return e.run(nil, "docker", "exec", n, "sh", "-c", script)
}

func (e *env) mustOnNode(n string, script string) string {
	e.t.Helper()
	return e.must(nil, "docker", "exec", n, "sh", "-c", script)
}

func (e *env) jsonpath(kind, name, namespace, path string) string {
	args := []string{"get", kind, name, "-o", "jsonpath=" + path}
	if namespace != "" {
		args = append([]string{"-n", namespace}, args...)
	}
	out, _ := e.kubectl(args...)
	return strings.TrimSpace(out)
}

func eventually(t *testing.T, what string, timeout time.Duration, f func() (bool, string)) string {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var last string
	for time.Now().Before(deadline) {
		ok, s := f()
		if ok {
			return s
		}
		last = s
		time.Sleep(time.Second)
	}
	t.Fatalf("timed out waiting for %s; last: %s", what, last)
	return ""
}

// waitPodReady waits for a pod to be Ready and logs how long it took. On a
// timeout it logs what tells a slow Guest boot from a slow container start
// before failing: the pod's conditions and container states, its events,
// its containers' logs, and, on its node, the huge-page pool, the Kata pods
// holding it and containerd's log for the pod. A Guest that finds the pool
// short fails in QEMU ("unable to map backing store for guest RAM") and its
// pod then waits out the kubelet's 4-minute sandbox deadline.
func (e *env) waitPodReady(namespace, name string, timeout time.Duration) {
	e.t.Helper()
	t := e.t
	start := time.Now()
	deadline := start.Add(timeout)
	var last string
	for time.Now().Before(deadline) {
		out, _ := e.kubectl("-n", namespace, "get", "pod", name, "-o",
			`jsonpath={.status.conditions[?(@.type=="Ready")].status}`)
		if strings.TrimSpace(out) == "True" {
			t.Logf("pod %s/%s Ready after %s", namespace, name, time.Since(start).Round(time.Second))
			return
		}
		last = out
		time.Sleep(time.Second)
	}
	t.Logf("pod %s/%s not Ready after %s; diagnostics follow", namespace, name, timeout)
	uid := e.jsonpath("pod", name, namespace, "{.metadata.uid}")
	nodeName := e.jsonpath("pod", name, namespace, "{.spec.nodeName}")
	diag := []struct {
		what string
		run  func() (string, error)
	}{
		{"conditions and container states", func() (string, error) {
			return e.kubectl("-n", namespace, "get", "pod", name, "-o",
				`jsonpath={range .status.conditions[*]}{.type}={.status} {.lastTransitionTime} {.reason} {.message}{"\n"}{end}{range .status.containerStatuses[*]}{.name}: {.state} restarts={.restartCount}{"\n"}{end}`)
		}},
		{"events", func() (string, error) {
			return e.kubectl("-n", namespace, "get", "events", "--field-selector", "involvedObject.name="+name,
				"--sort-by=.lastTimestamp", "-o", "wide")
		}},
		{"container log", func() (string, error) {
			return e.kubectl("-n", namespace, "logs", name, "--all-containers", "--timestamps", "--tail=200")
		}},
		{"previous container log", func() (string, error) {
			return e.kubectl("-n", namespace, "logs", name, "--all-containers", "--timestamps", "--tail=100", "--previous")
		}},
	}
	if nodeName != "" {
		diag = append(diag, []struct {
			what string
			run  func() (string, error)
		}{
			{"huge pages on " + nodeName, func() (string, error) {
				return e.onNode(nodeName, "grep -i huge /proc/meminfo; uptime")
			}},
			{"Kata pods on " + nodeName, func() (string, error) {
				return e.kubectl("get", "pods", "-A", "--field-selector", "spec.nodeName="+nodeName, "-o",
					`jsonpath={range .items[?(@.spec.runtimeClassName)]}{.metadata.namespace}/{.metadata.name} {.status.phase} mem={.spec.containers[*].resources.limits.memory}{"\n"}{end}`)
			}},
			{"containerd log for the pod", func() (string, error) {
				return e.onNode(nodeName, fmt.Sprintf("journalctl -u containerd --since '-%ds' --no-pager | grep -e %q -e %q | tail -n 80",
					int(timeout.Seconds())+120, uid, name))
			}},
		}...)
	}
	for _, d := range diag {
		out, err := d.run()
		t.Logf("--- %s/%s %s (err %v):\n%s", namespace, name, d.what, err, out)
	}
	t.Fatalf("timed out waiting for pod %s/%s Ready; last: %s", namespace, name, last)
}

// table returns the boxe table as `nft list` prints it on the sandbox node.
func (e *env) table() string {
	e.t.Helper()
	return e.mustOnNode(node, "nft list table inet boxe")
}

var counterRE = regexp.MustCompile(`counter packets (\d+) bytes \d+ drop comment "([^"]+)"`)

func (e *env) counters() map[string]int {
	e.t.Helper()
	out := map[string]int{}
	for _, m := range counterRE.FindAllStringSubmatch(e.table(), -1) {
		n, _ := strconv.Atoi(m[1])
		out[m[2]] = n
	}
	return out
}

// elements returns the element lines of the table's sets and maps, which is
// its whole state (the chains are fixed).
func (e *env) elements() string {
	e.t.Helper()
	var keep []string
	in := false
	for _, l := range strings.Split(e.table(), "\n") {
		l = strings.TrimSpace(l)
		switch {
		case strings.HasPrefix(l, "elements = {"):
			in = true
		case strings.HasPrefix(l, "chain "):
			in = false
		}
		if in {
			keep = append(keep, l)
		}
		if in && strings.HasSuffix(l, "}") {
			in = false
		}
	}
	return strings.Join(keep, "\n")
}

// hostIface finds a pod's host-side interface from the node's routes (test
// side only; the agent resolves it generically).
func (e *env) hostIface(podIP string) string {
	e.t.Helper()
	out := e.mustOnNode(node, "ip -o route get "+podIP)
	f := strings.Fields(out)
	for i := range f {
		if f[i] == "dev" && i+1 < len(f) {
			return f[i+1]
		}
	}
	e.t.Fatalf("no dev in %q", out)
	return ""
}

func (e *env) waitRegistered(podIP, podUID string) string {
	e.t.Helper()
	iface := e.hostIface(podIP)
	want := fmt.Sprintf(`"%s" comment "%s" : %s`, iface, podUID, podIP)
	eventually(e.t, "registration of "+iface, 60*time.Second, func() (bool, string) {
		return strings.Contains(e.table(), want), want
	})
	return iface
}

func (e *env) guestTest(t *testing.T, namespace, pod, container string, prefix ...string) {
	t.Helper()
	outsiderIP := e.jsonpath("pod", "outsider", ns, "{.status.podIP}")
	nodeIP := e.jsonpath("node", node, "", `{.status.addresses[?(@.type=="InternalIP")].address}`)
	args := []string{"-n", namespace, "exec", pod, "-c", container, "--"}
	args = append(args, prefix...)
	args = append(args, "python3", "/t/guest_test.py", nodeIP, apiSvc, outsiderIP, dnsSvc)
	before := e.counters()
	out, _ := e.kubectl(args...)
	t.Logf("guest_test.py in %s/%s %v:\n%s", namespace, pod, prefix, out)
	if !strings.Contains(out, "SUMMARY 13/13 passed") {
		t.Fatalf("guest checks failed")
	}
	after := e.counters()
	for _, c := range []string{"spoofed source", "sandbox non-tcp, non-dns"} {
		if after[c] <= before[c] {
			t.Errorf("counter %q did not increase (%d -> %d)", c, before[c], after[c])
		}
	}
	// IPv6: counted only if the Guest has IPv6 on eth0 at all.
	t.Logf("counter sandbox ipv6: %d -> %d", before["sandbox ipv6"], after["sandbox ipv6"])
}

func (e *env) noEgress(t *testing.T, pod string) {
	t.Helper()
	out, _ := e.kubectl("-n", ns, "exec", pod, "--", "python3", "/t/no_egress.py", apiSvc, dnsSvc)
	t.Logf("no_egress.py in %s:\n%s", pod, out)
	if !strings.Contains(out, "SUMMARY 4/4 passed") {
		t.Fatalf("%s has egress", pod)
	}
}

// Disruptive, runs alone: deletes boxe-node pods.
func TestNodeAgent(t *testing.T) {
	e := &env{t: t, env: dockerEnv(t)}

	// The agent must be running on the node.
	e.mustKubectl("-n", agentNS, "rollout", "status", "ds/"+agentDS, "--timeout=60s")

	// The Tunnel sends every connection to the test gateway.
	tunGateway(t, e)

	// The spike's dial client stands in for ingress delivery.
	bin := filepath.Join(t.TempDir(), "spike")
	build := exec.Command("go", "build", "-o", bin, "./hack/enforce-spike/spike")
	build.Dir = root
	build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+runtime.GOARCH)
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building the spike client: %v %s", err, out)
	}
	spike, _ := os.ReadFile(bin)
	e.must(spike, "docker", "exec", "-i", node, "sh", "-c", "cat > "+spikeBin+" && chmod +x "+spikeBin)

	// Workloads.
	_, _ = e.kubectl("delete", "ns", ns, "--wait=true", "--timeout=120s")
	e.mustKubectl("create", "ns", ns)
	if os.Getenv("BOXE_E2E_KEEP") == "" {
		t.Cleanup(func() {
			_, _ = e.kubectl("delete", "ns", ns, "--wait=false")
			_, _ = e.kubectl("-n", "kube-system", "delete", "pod", "boxe-e2e-exempt", "--wait=false")
			_, _ = e.onNode(node, "rm -f "+spikeBin)
		})
	}
	td := filepath.Join(root, "test", "e2e", "testdata")
	e.mustKubectl("-n", ns, "create", "configmap", "guest-test",
		"--from-file="+filepath.Join(root, "hack", "enforce-spike", "guest_test.py"),
		"--from-file="+filepath.Join(td, "no_egress.py"))
	e.mustKubectl("apply", "-f", filepath.Join(td, "others.yaml"))
	e.mustKubectl("apply", "-f", filepath.Join(td, "sandboxes.yaml"))
	for _, p := range [][2]string{{ns, "outsider"}, {ns, "unregistered"}, {"kube-system", "boxe-e2e-exempt"}} {
		e.waitPodReady(p[0], p[1], 3*time.Minute)
	}
	for _, p := range []string{"sbx-a", "sbx-docker"} {
		eventually(t, "pod "+p, 2*time.Minute, func() (bool, string) {
			_, err := e.kubectl("-n", ns, "get", "pod", p)
			return err == nil, ""
		})
		e.waitPodReady(ns, p, 4*time.Minute)
	}
	sbxIP := e.jsonpath("pod", "sbx-a", ns, "{.status.podIP}")
	sbxUID := e.jsonpath("pod", "sbx-a", ns, "{.metadata.uid}")
	sbxIface := e.waitRegistered(sbxIP, sbxUID)
	dockerIP := e.jsonpath("pod", "sbx-docker", ns, "{.status.podIP}")
	e.waitRegistered(dockerIP, e.jsonpath("pod", "sbx-docker", ns, "{.metadata.uid}"))
	t.Logf("sbx-a %s on %s", sbxIP, sbxIface)

	t.Run("guest", func(t *testing.T) { e.guestTest(t, ns, "sbx-a", "c") })

	t.Run("nested-docker", func(t *testing.T) {
		eventually(t, "dockerd in the Guest", 2*time.Minute, func() (bool, string) {
			out, err := e.kubectl("-n", ns, "exec", "sbx-docker", "--", "docker", "info", "--format", "{{.ServerVersion}}")
			return err == nil, out
		})
		// The Guest has no egress to pull with: load the image from the node.
		img, err := e.run(nil, "sh", "-c", fmt.Sprintf(
			"docker pull -q --platform linux/%s python:3.13-alpine >/dev/null && docker save python:3.13-alpine | "+
				"kubectl --context %s -n %s exec -i sbx-docker -- docker load", runtime.GOARCH, ctx, ns))
		if err != nil {
			t.Fatalf("loading the image into the Guest: %v %s", err, img)
		}
		e.guestTest(t, ns, "sbx-docker", "docker", "docker", "run", "--rm", "-v", "/t:/t", "python:3.13-alpine")
		e.guestTest(t, ns, "sbx-docker", "docker", "docker", "run", "--rm", "--network", "host", "-v", "/t:/t", "python:3.13-alpine")
	})

	t.Run("unregistered-pod-has-no-connectivity", func(t *testing.T) {
		before := e.counters()["unregistered pod interface"]
		e.noEgress(t, "unregistered")
		if after := e.counters()["unregistered pod interface"]; after <= before {
			t.Errorf("standing drop counter did not increase (%d -> %d)", before, after)
		}
	})

	exemptWorks := func(t *testing.T) {
		t.Helper()
		py, _ := os.ReadFile(filepath.Join(td, "exempt.py"))
		out := e.must(py, "kubectl", "--context", ctx, "-n", "kube-system", "exec", "-i", "boxe-e2e-exempt", "--", "python3", "-", apiSvc)
		if !strings.Contains(out, "EXEMPT OK") {
			t.Fatalf("exempt pod lost connectivity:\n%s", out)
		}
	}
	t.Run("exempt-system-pod-works", exemptWorks)

	t.Run("inbound", func(t *testing.T) {
		before := e.counters()
		target := sbxIP + ":8080"
		// The marker is built at run time: Python prints the -c source in tracebacks.
		py := fmt.Sprintf("import socket; s=socket.socket(); s.settimeout(3); s.connect(('%s', 8080)); print('CONN'+'ECTED')", sbxIP)
		if out, _ := e.kubectl("-n", ns, "exec", "outsider", "--", "python3", "-c", py); strings.Contains(out, "CONNECTED") {
			t.Errorf("pod on another node reached the Sandbox: %s", out)
		} else {
			t.Logf("outsider pod: %s", strings.TrimSpace(out))
		}
		if out, err := e.onNode(other, "curl -sS -m 3 http://"+target); err == nil {
			t.Errorf("another node's host reached the Sandbox: %s", out)
		}
		if out, err := e.onNode(node, "curl -sS -m 3 http://"+target); err == nil {
			t.Errorf("same node, unmarked, reached the Sandbox: %s", out)
		}
		out, err := e.onNode(node, spikeBin+" dial -mark 0xb0e "+target)
		if err != nil || !strings.Contains(out, "dial ok") {
			t.Errorf("same node with the ingress-delivery mark: %v %s", err, out)
		}
		after := e.counters()
		for _, c := range inboundDropCounters() {
			if after[c] <= before[c] {
				t.Errorf("counter %q did not increase (%d -> %d)", c, before[c], after[c])
			}
		}
	})

	t.Run("listener-ports-closed-to-non-sandboxes", func(t *testing.T) {
		// The node itself (lo and its own
		// address) and another node reach no Sandbox listener port, TCP or
		// UDP. curl exit 28 is a timeout (dropped); a listener that answered
		// and closed would give 52 or 56.
		m := regexp.MustCompile(`"`+sbxIface+`" : (\d+)`).FindAllStringSubmatch(e.table(), -1)
		if len(m) != 2 {
			t.Fatalf("ports of %s not found", sbxIface)
		}
		nodeIP := e.jsonpath("node", node, "", `{.status.addresses[?(@.type=="InternalIP")].address}`)
		before := e.counters()
		for _, p := range []string{m[0][1], m[1][1]} {
			for _, from := range []struct{ node, addr string }{{node, "127.0.0.1"}, {node, nodeIP}, {other, nodeIP}} {
				out, err := e.onNode(from.node, fmt.Sprintf("curl -sS -m 2 http://%s:%s/; echo exit=$?", from.addr, p))
				if err != nil || !strings.Contains(out, "exit=28") {
					t.Errorf("TCP from %s to %s:%s was not dropped: %v %s", from.node, from.addr, p, err, out)
				}
				_, _ = e.onNode(from.node, fmt.Sprintf(`bash -c 'echo probe > /dev/udp/%s/%s'`, from.addr, p))
			}
		}
		after := e.counters()
		for _, c := range []string{"listener port, tcp, not from a sandbox", "listener port, udp, not from a sandbox"} {
			if after[c] <= before[c] {
				t.Errorf("counter %q did not increase (%d -> %d)", c, before[c], after[c])
			}
		}
		t.Logf("listener-port drops: tcp %d -> %d, udp %d -> %d",
			before["listener port, tcp, not from a sandbox"], after["listener port, tcp, not from a sandbox"],
			before["listener port, udp, not from a sandbox"], after["listener port, udp, not from a sandbox"])
		// The Sandbox itself still reaches its listener.
		e.guestTest(t, ns, "sbx-a", "c")
	})

	t.Run("kube-proxy-and-kindnet-restart", func(t *testing.T) {
		before := e.elements()
		for _, app := range cniApps() {
			name := strings.TrimSpace(e.mustKubectl("-n", "kube-system", "get", "pod", "-l", app,
				"--field-selector", "spec.nodeName="+node, "-o", "jsonpath={.items[0].metadata.name}"))
			e.mustKubectl("-n", "kube-system", "delete", "pod", name, "--wait=true")
		}
		for _, app := range cniApps() {
			eventually(t, app+" back", 2*time.Minute, func() (bool, string) {
				out, _ := e.kubectl("-n", "kube-system", "get", "pod", "-l", app, "--field-selector", "spec.nodeName="+node,
					"-o", `jsonpath={.items[0].status.conditions[?(@.type=="Ready")].status}`)
				return strings.TrimSpace(out) == "True", out
			})
		}
		if ciliumCNI() {
			// boxe-node keeps the node tainted while cilium-agent does not
			// answer; it asks again within 10 seconds.
			eventually(t, node+" untainted with cilium-agent back", 2*time.Minute, func() (bool, string) {
				out, _ := e.kubectl("get", "node", node, "-o", "jsonpath={.spec.taints[*].key}")
				return !strings.Contains(out, taintKey), out
			})
		}
		time.Sleep(5 * time.Second)
		if after := e.elements(); after != before {
			t.Errorf("rule set changed across the restarts:\n%s\n---\n%s", before, after)
		}
		exemptWorks(t)
		e.guestTest(t, ns, "sbx-a", "c")
	})

	t.Run("agent-restart-keeps-enforcing", func(t *testing.T) {
		before := e.elements()
		old := strings.TrimSpace(e.mustKubectl("-n", agentNS, "get", "pod", "-l", "app.kubernetes.io/name=boxe-node",
			"--field-selector", "spec.nodeName="+node, "-o", "jsonpath={.items[0].metadata.name}"))
		e.mustKubectl("-n", agentNS, "delete", "pod", old, "--wait=false")

		// While the agent is gone or starting, the table never changes, and
		// the Guest's connections are refused (its listener is gone) or
		// reset (listening, no certificate yet) rather than reaching
		// anything.
		sawDown := false
		deadline := time.Now().Add(2 * time.Minute)
		var newPod string
		for time.Now().Before(deadline) {
			if got := e.elements(); got != before {
				t.Fatalf("rule set changed during the restart:\n%s", got)
			}
			out, _ := e.kubectl("-n", ns, "exec", "sbx-a", "--", "python3", "-c",
				"import socket; s=socket.socket(); s.settimeout(3)\ntry:\n s.connect(('1.1.1.1',443)); print('GOT', s.recv(100))\nexcept Exception as e: print('ERR', e)")
			out = strings.TrimSpace(out)
			switch {
			case strings.Contains(out, "Connection refused"), strings.Contains(out, "Connection reset"):
				sawDown = true
			case strings.Contains(out, "SPIKE origdst=1.1.1.1:443"):
			default:
				t.Fatalf("Guest connection during restart: %q", out)
			}
			p, _ := e.kubectl("-n", agentNS, "get", "pod", "-l", "app.kubernetes.io/name=boxe-node",
				"--field-selector", "spec.nodeName="+node, "-o",
				`jsonpath={range .items[?(@.status.phase=="Running")]}{.metadata.name}{" "}{end}`)
			for _, n := range strings.Fields(p) {
				if n != old {
					newPod = n
				}
			}
			if newPod != "" && strings.Contains(out, "SPIKE") {
				break
			}
			time.Sleep(500 * time.Millisecond)
		}
		if newPod == "" {
			t.Fatal("agent did not come back")
		}
		t.Logf("saw the Tunnel down (refused or reset) during the restart: %v", sawDown)
		time.Sleep(3 * time.Second)
		if after := e.elements(); after != before {
			t.Errorf("rule set after restart differs:\n%s\n---\n%s", before, after)
		}
		// The old agent's table was left in place unowned; the new one takes
		// it over by rebuilding it in one transaction, with the same
		// elements, and owns it again.
		logs := e.mustKubectl("-n", agentNS, "logs", newPod)
		if !strings.Contains(logs, `"mismatch":"table flags 0x4, want 0x6"`) {
			t.Errorf("restarted agent did not find the table left unowned:\n%s", logs)
		}
		if tbl := e.table(); !strings.Contains(tbl, "flags owner,persist") {
			t.Errorf("restarted agent does not own the table:\n%s", tbl)
		}
		if !strings.Contains(logs, "recovered registration") {
			t.Errorf("restarted agent did not recover registrations:\n%s", logs)
		}
		e.guestTest(t, ns, "sbx-a", "c")
	})

	t.Run("unclaimed-warm-pool-pod-has-no-egress", func(t *testing.T) {
		e.mustKubectl("apply", "-f", filepath.Join(td, "warmpool.yaml"))
		var warm string
		eventually(t, "warm pool pod", 2*time.Minute, func() (bool, string) {
			out, _ := e.kubectl("-n", ns, "get", "pod", "-l", "agents.x-k8s.io/warm-pool-sandbox", "-o", "jsonpath={.items[0].metadata.name}")
			warm = strings.TrimSpace(out)
			return warm != "", out
		})
		e.waitPodReady(ns, warm, 4*time.Minute)
		warmIP := e.jsonpath("pod", warm, ns, "{.status.podIP}")
		warmIface := e.hostIface(warmIP)
		time.Sleep(3 * time.Second)
		if strings.Contains(e.table(), `"`+warmIface+`"`) {
			t.Fatalf("unclaimed warm pod %s registered:\n%s", warmIface, e.elements())
		}
		e.noEgress(t, warm)

		// Claiming it registers it in place.
		e.mustKubectl("apply", "-f", filepath.Join(td, "claim.yaml"))
		eventually(t, "claim adoption", 2*time.Minute, func() (bool, string) {
			out := e.jsonpath("pod", warm, ns, "{.metadata.labels.agents\\.x-k8s\\.io/claim-uid}")
			return out != "", out
		})
		e.waitRegistered(warmIP, e.jsonpath("pod", warm, ns, "{.metadata.uid}"))
		out, _ := e.kubectl("-n", ns, "exec", warm, "--", "python3", "-c",
			"import socket; s=socket.create_connection(('1.1.1.1',443),3); print(s.recv(100))")
		if !strings.Contains(out, "SPIKE origdst=1.1.1.1:443") {
			t.Errorf("claimed Sandbox not redirected: %s", out)
		}
	})

	t.Run("sandbox-deletion-removes-rules-and-listeners", func(t *testing.T) {
		table := e.table()
		m := regexp.MustCompile(`"`+sbxIface+`" : (\d+)`).FindAllStringSubmatch(table, -1)
		if len(m) != 2 {
			t.Fatalf("ports of %s not found", sbxIface)
		}
		ports := []string{m[0][1], m[1][1]}
		listening := func() string {
			out, _ := e.onNode(node, "ss -Hltnu")
			var open []string
			for _, p := range ports {
				if strings.Contains(out, ":"+p+" ") {
					open = append(open, p)
				}
			}
			return strings.Join(open, ",")
		}
		if listening() == "" {
			t.Fatalf("listeners on %v not open", ports)
		}
		e.mustKubectl("-n", ns, "delete", "sandboxes.agents.x-k8s.io", "sbx-a", "--wait=false")
		eventually(t, "rules for "+sbxIface+" removed", time.Minute, func() (bool, string) {
			tb := e.table()
			return !strings.Contains(tb, `"`+sbxIface+`"`) && !strings.Contains(tb, sbxUID), tb
		})
		eventually(t, "listeners closed", 30*time.Second, func() (bool, string) {
			l := listening()
			return l == "", l
		})
	})

	t.Run("recycled-interface-name-gets-no-stale-rule", func(t *testing.T) {
		// Wait for the old veth to be gone, then create a new link with the
		// same name and the old pod's address, the way a CNI reusing the
		// name and IP would. The agent must not register it, and its
		// traffic must hit the standing drop.
		eventually(t, "old veth gone", 2*time.Minute, func() (bool, string) {
			_, err := e.onNode(node, "ip link show "+sbxIface)
			return err != nil, ""
		})
		script := fmt.Sprintf(`set -e
ip netns add boxe-recycle
ip link add %[1]s type veth peer name eth0 netns boxe-recycle
ip link set %[1]s up
ip -n boxe-recycle addr add %[2]s/32 dev eth0
ip -n boxe-recycle link set eth0 up
ip -n boxe-recycle link set lo up
ip -n boxe-recycle route add 169.254.1.1 dev eth0
ip -n boxe-recycle route add default via 169.254.1.1 dev eth0
`, sbxIface, sbxIP)
		t.Cleanup(func() {
			_, _ = e.onNode(node, "ip link del "+sbxIface+" 2>/dev/null; ip netns del boxe-recycle 2>/dev/null")
		})
		e.mustOnNode(node, script)
		before := e.counters()["unregistered pod interface"]
		_, _ = e.onNode(node, "ip netns exec boxe-recycle curl -sS -m 3 http://1.1.1.1/ ; ip netns exec boxe-recycle curl -sS -m 3 http://"+apiSvc+"/")
		time.Sleep(liveTiming().Resync + 5*time.Second) // a full resync
		if tb := e.table(); strings.Contains(tb, `"`+sbxIface+`"`) {
			t.Fatalf("recycled interface %s has rules:\n%s", sbxIface, e.elements())
		}
		if after := e.counters()["unregistered pod interface"]; after <= before {
			t.Errorf("recycled interface's traffic did not hit the standing drop (%d -> %d)", before, after)
		}
	})

	nodes := e.mustKubectl("get", "nodes")
	if strings.Contains(nodes, "NotReady") {
		t.Errorf("a node went NotReady:\n%s", nodes)
	}
}
