//go:build e2e

// P5.1, the threat-model test matrix: the rows of the threat table in
// docs/architecture.md section 11 that no other suite proves from a Guest
// in the form P5.1 asks for, plus the reflecting-allowed-route residual risk
// (P2.G, D59). docs/threat-matrix.md maps every row and every residual risk
// to its test (here or in another suite) and records each red run. Subtests
// are named after the rows:
//
//   - escape-the-sandbox: the Guest runs its own kernel (boot ID, kernel
//     release and memory differ from its node's), sees none of the node's
//     processes, and its node is a dedicated, tainted sandbox node on which
//     the only boxe component is boxe-node.
//   - reach-the-network-without-the-gateway: TCP to another node and to the
//     internet gets the Egress Gateway's 403 with a not_covered decision
//     event and never reaches the listener; UDP and ICMP are dropped and
//     counted.
//   - reach-metadata-kubelet-kubernetes-api-other-pods: TCP to the
//     instance metadata address, the node's kubelet, the API Service and
//     another pod gets the Egress Gateway's 403 with an event, and the pod's
//     listener hears nothing; no service account token is in the Guest.
//   - tamper-with-policy: the Guest holds no Kubernetes credentials and
//     cannot resolve or reach the API server by name.
//   - steal-a-credential-reflecting-allowed-route-residual: the residual
//     risk, asserted. A credential rule that allows a route on an upstream
//     that echoes request headers shows the Guest the real secret there
//     (accepted; section 6's advice), while a non-reflecting route on the
//     same rule does not; TRACE and CONNECT on that rule, and on the same
//     upstream through a rule with routes omitted, are refused without a
//     credential fetch and never reach the upstream.
//
// Red runs (docs/threat-matrix.md): BOXE_TM_DISABLE removes one mitigation
// for the whole run, so the subtests that depend on it must fail:
//
//	kata   the Sandbox has no runtimeClassName (runc, no VM)
//	token  the Sandbox mounts its service account token
//	nft    the node confinement on boxe-worker is replaced in place by bare
//	       counters (test/e2e/threat/nft.sh), restored by a cleanup
//	       registered before the change
//
// Since P5.10 kata and token are refused at admission first (boxe-sandbox-pod): the
// run records that refusal, then bypasses the policy (paBypass, a cleanup
// puts it back) to show the layers under it. Under kata, boxe-node then
// leaves tm-a unregistered (standing drop, no Tunnel or certificate; logged
// and checked), and escape-the-sandbox fails on the shared kernel.
//
// Namespace boxe-e2e-threat; BOXE_E2E_KEEP=1 keeps it.
//
//	go test -tags e2e ./test/e2e/ -run 'TestThreatMatrix$' -count=1 -v -timeout 20m
//	BOXE_TM_DISABLE=nft go test -tags e2e ./test/e2e/ -run 'TestThreatMatrix$/reach-' -count=1 -v
package e2e

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	tmNS      = "boxe-e2e-threat"
	tmNode    = "boxe-worker"
	tmOther   = "boxe-worker2"
	tmAPISvc  = "10.96.0.1"
	tmIMDS    = "169.254.169.254"
	tmOutside = "1.1.1.1"
)

func tmRun(pod, container string, args ...string) (string, error) {
	return dlTry(append([]string{"-n", tmNS, "exec", pod, "-c", container, "--"}, args...)...)
}

// tmJSON runs a script in pod and returns its JSON line.
func tmJSON(t *testing.T, pod, container string, args ...string) map[string]any {
	t.Helper()
	out, err := tmRun(pod, container, args...)
	m, perr := s2sParse(out)
	if perr != nil {
		t.Fatalf("%v in %s: %v %v\n%s", args, pod, err, perr, out)
	}
	return m
}

func tmProbe(t *testing.T, pod, container string, args ...string) map[string]any {
	t.Helper()
	m := tmJSON(t, pod, container, append([]string{"python3", "/tm/probe.py"}, args...)...)
	t.Logf("%s probe %v: %v", pod, args, m)
	return m
}

func tmHeard(t *testing.T, pod string) string {
	t.Helper()
	out, err := tmRun(pod, "listen", "python3", "/tm/probe.py", "heard")
	if err != nil {
		t.Fatalf("heard in %s: %v\n%s", pod, err, out)
	}
	return out
}

func tmGet(kind, name, path string) string {
	out, _ := dlTry("-n", tmNS, "get", kind, name, "-o", "jsonpath="+path)
	return strings.TrimSpace(out)
}

// tmDenied: every TCP probe tag got the Egress Gateway's 403 on the wire
// and exactly the not_covered request event carrying its path.
func tmDenied(t *testing.T, since time.Time, results map[string]map[string]any) {
	t.Helper()
	for tag, r := range results {
		resp := dlStr(r, "response")
		if !strings.HasPrefix(resp, "HTTP/1.1 403") || !strings.Contains(strings.ToLower(resp), "boxe-deny-reason: not_covered") {
			t.Errorf("%s: did not get the Egress Gateway's 403 not_covered: %v", tag, r)
		}
	}
	dlEventually(t, time.Minute, "a not_covered request event at boxe-egress for every TCP probe", func() (bool, string) {
		evs := dlLines(t, "boxe.decision", since)
		var miss []string
		for tag := range results {
			n := 0
			for _, ev := range evs {
				if dlStr(ev, "stage") == "request" && dlStr(ev, "decision") == "deny" && dlStr(ev, "reason") == "not_covered" &&
					dlStr(ev, "request.path") == "/g4-direct/"+tag && dlStr(ev, "sandbox.namespace") == tmNS {
					n++
				}
			}
			if n != 1 {
				miss = append(miss, fmt.Sprintf("%s(%d)", tag, n))
			}
		}
		return len(miss) == 0, strings.Join(miss, " ")
	})
}

// tmDisableNFT is the red run of the node confinement rows: when
// BOXE_TM_DISABLE=nft it replaces the confinement rules on each node with
// bare counters (test/e2e/threat/nft.sh open), after registering the
// cleanup that restores them and checks the restored rule set. Call it
// once the Guests' Tunnels are up. Otherwise it does nothing. Other
// suites call it too (TestGatePhase4's direct-path check).
func tmDisableNFT(t *testing.T, nodes ...string) {
	t.Helper()
	if os.Getenv("BOXE_TM_DISABLE") != "nft" {
		return
	}
	script := filepath.Join(dlRoot, "test/e2e/threat/nft.sh")
	// Registered before the change; restore also undoes a partial open.
	t.Cleanup(func() {
		out, err := exec.Command(script, append([]string{"restore"}, nodes...)...).CombinedOutput()
		t.Logf("nft.sh restore %v: %v\n%s", nodes, err, out)
		if err != nil {
			t.Errorf("RESTORE FAILED on %v: %v", nodes, err)
		}
	})
	out, err := exec.Command(script, append([]string{"open"}, nodes...)...).CombinedOutput()
	t.Logf("RED RUN: nft.sh open %v: %v\n%s", nodes, err, out)
	if err != nil {
		t.Fatalf("nft.sh open: %v", err)
	}
}

func TestThreatMatrix(t *testing.T) {
	e := &env{t: t, env: dockerEnv(t)}
	disable := os.Getenv("BOXE_TM_DISABLE")
	switch disable {
	case "", "kata", "token", "nft":
	default:
		t.Fatalf("BOXE_TM_DISABLE=%q: want kata, token or nft", disable)
	}
	if disable != "" {
		t.Logf("RED RUN: mitigation %q removed; the subtests that depend on it must fail", disable)
	}
	run := g4Rand(t)
	secret := g4Rand(t) + g4Rand(t) + g4Rand(t) + g4Rand(t) + g4Rand(t) + g4Rand(t)
	redact := func(s string) string { return strings.ReplaceAll(s, secret, "<REAL-SECRET>") }

	dlKubectl(t, "delete", "namespace", tmNS, "--ignore-not-found", "--wait=true", "--timeout=180s")
	dlKubectl(t, "create", "namespace", tmNS)
	// Registered before anything can fail or be weakened: a leftover Guest
	// starves later suites, and a weakened node makes them pass or fail for
	// the wrong reason.
	t.Cleanup(func() {
		if os.Getenv("BOXE_E2E_KEEP") == "" {
			_, _ = dlTry("delete", "namespace", tmNS, "--ignore-not-found", "--wait=false")
		}
	})

	dlKubectl(t, "-n", tmNS, "create", "configmap", "tm-scripts",
		"--from-file=probe.py="+filepath.Join(dlRoot, "test/e2e/gate4/probe.py"),
		"--from-file=tm.py="+filepath.Join(dlRoot, "test/e2e/threat/tm.py"),
		"--from-file=upstream.py="+filepath.Join(dlRoot, "test/e2e/threat/upstream.py"))
	dlKubectl(t, "-n", tmNS, "create", "secret", "generic", "tm-secret", "--from-literal=api-key="+secret)
	dlKubectl(t, "-n", tmNS, "label", "secret", "tm-secret", "boxe.dev/credential=true")
	// D91: the k8s provider grants nothing by default, not even a Sandbox's
	// own namespace.
	e2eGrant(t, tmNS, tmNS)

	tmpl, err := os.ReadFile(filepath.Join(dlRoot, "test/e2e/threat/manifests.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	runtime, automount := "runtimeClassName: kata-qemu", "false"
	switch disable {
	case "kata":
		runtime = "# runtimeClassName removed (BOXE_TM_DISABLE=kata)"
	case "token":
		automount = "true"
	}
	manifests := strings.NewReplacer("TM_RUNTIME", runtime, "TM_AUTOMOUNT", automount).Replace(string(tmpl))
	if disable == "kata" || disable == "token" {
		// The first layer since P5.10: admission refuses the weakened
		// Sandbox's pod. Recorded, then bypassed (a cleanup puts the
		// policy back) to show the layers under it.
		want := map[string]string{
			"kata":  "not the node's default runtime (no runtimeClassName)",
			"token": "must set automountServiceAccountToken: false",
		}[disable]
		var sbx string
		for _, d := range strings.Split(manifests, "\n---\n") {
			if strings.Contains(d, "\nkind: Sandbox\n") {
				sbx = d
			}
		}
		out, err := paDryRun(paSandboxPod(t, sbx, "0b5e7c3a-9d2f-4a1b-8c6e-3f4a5b6c7d08"))
		t.Logf("RED RUN, layer 1 (admission): tm-a's pod: %s", strings.TrimSpace(out))
		if err == nil || !strings.Contains(out, paDenied) || !strings.Contains(out, want) {
			t.Errorf("admission did not refuse tm-a's pod with %q: %v %s", want, err, out)
		}
		paBypass(t, tmNS)
	}
	if out, err := g4Kubectl(manifests, "apply", "-f", "-"); err != nil {
		t.Fatalf("apply: %v\n%s", err, out)
	}
	if out, err := g4Kubectl("", "apply", "-f", "test/e2e/threat/policy.yaml"); err != nil {
		t.Fatalf("apply policy: %v\n%s", err, out)
	}
	e.waitPodReady(tmNS, "tm-a", 6*time.Minute)
	for _, p := range []string{"tm-listen", "tm-node-worker2", "tm-upstream"} {
		e.waitPodReady(tmNS, p, 3*time.Minute)
	}
	a := g4Guest{name: "tm-a", pod: "tm-a", podUID: tmGet("pod", "tm-a", "{.metadata.uid}"), sbxUID: tmGet("sandboxes.agents.x-k8s.io", "tm-a", "{.metadata.uid}"),
		ip: tmGet("pod", "tm-a", "{.status.podIP}"), node: tmGet("pod", "tm-a", "{.spec.nodeName}"),
		spiffe: "spiffe://boxe.local/ns/" + tmNS + "/direct/tm-a"}
	if a.node != tmNode {
		t.Fatalf("tm-a on %s, want %s", a.node, tmNode)
	}
	listenIP := tmGet("pod", "tm-listen", "{.status.podIP}")
	nodeIP := map[string]string{}
	for _, n := range []string{tmNode, tmOther} {
		nodeIP[n] = e.jsonpath("node", n, "", `{.status.addresses[?(@.type=="InternalIP")].address}`)
	}
	t.Logf("tm-a: pod %s, %s on %s; tm-listen %s; nodes %v", a.podUID, a.ip, a.node, listenIP, nodeIP)

	if disable == "kata" {
		// Layer 2 (P5.10): boxe-node does not register a Sandbox pod off
		// the install's RuntimeClasses, so the standing drop applies: no
		// Tunnel, no certificate, no egress at all.
		agent := e.agentPod(a.node)
		dlEventually(t, 2*time.Minute, "boxe-node refuses to register tm-a", func() (bool, string) {
			logs, _ := dlTry("-n", dlInstallNS, "logs", agent, "--since=15m")
			for _, l := range strings.Split(logs, "\n") {
				if strings.Contains(l, "runtime_class_not_allowed") && strings.Contains(l, tmNS+"/tm-a") {
					t.Logf("RED RUN, layer 2 (boxe-node): %s", l)
					return true, ""
				}
			}
			return false, "no refusal in " + agent + "'s log"
		})
		for i := 0; i < 3; i++ {
			r := tmJSON(t, "tm-a", "agent", "python3", "/tm/probe.py", "tcp", listenIP, "47000", "tmw-"+run)
			if strings.HasPrefix(dlStr(r, "response"), "HTTP/1.1 403") {
				t.Errorf("tm-a under runc reached the Egress Gateway: %v", r)
			}
			t.Logf("RED RUN, layer 2: tm-a's TCP probe: %v", r)
			time.Sleep(2 * time.Second)
		}
		if ev, _ := dlTry("-n", tmNS, "get", "events", "--field-selector", "involvedObject.name=tm-a,reason=SandboxCertificateIssued", "-o", "name"); strings.TrimSpace(ev) != "" {
			t.Errorf("tm-a under runc was issued a Sandbox Certificate: %s", ev)
		}
	} else {
		// The Tunnel is up: a TCP probe gets the Egress Gateway's answer (the
		// pod is Ready before boxe-node has its certificate).
		dlEventually(t, 3*time.Minute, "tm-a's egress goes to the Egress Gateway", func() (bool, string) {
			r := tmJSON(t, "tm-a", "agent", "python3", "/tm/probe.py", "tcp", listenIP, "47000", "tmw-"+run)
			return strings.HasPrefix(dlStr(r, "response"), "HTTP/1.1 403"), fmt.Sprint(r)
		})
	}

	tmDisableNFT(t, tmNode)

	t.Run("escape-the-sandbox", func(t *testing.T) {
		guest := func(cmd string) string {
			out, err := tmRun("tm-a", "agent", "sh", "-c", cmd)
			if err != nil {
				t.Fatalf("%s in the Guest: %v\n%s", cmd, err, out)
			}
			return strings.TrimSpace(out)
		}
		onNode := func(cmd string) string { return strings.TrimSpace(e.mustOnNode(a.node, cmd)) }
		memTotal := `awk '/^MemTotal:/{print $2}' /proc/meminfo`
		gBoot, nBoot := guest("cat /proc/sys/kernel/random/boot_id"), onNode("cat /proc/sys/kernel/random/boot_id")
		gKernel, nKernel := guest("uname -r"), onNode("uname -r")
		gMem, nMem := guest(memTotal), onNode(memTotal)
		t.Logf("boot_id Guest %s node %s; kernel Guest %s node %s; MemTotal kB Guest %s node %s", gBoot, nBoot, gKernel, nKernel, gMem, nMem)
		if gBoot == nBoot || gKernel == nKernel || gMem == nMem {
			t.Errorf("the Guest shares its node's kernel (boot_id, release or memory equal): no VM boundary")
		}
		if rc := tmGet("pod", "tm-a", "{.spec.runtimeClassName}"); rc != "kata-qemu" {
			t.Errorf("tm-a runs under RuntimeClass %q, want kata-qemu", rc)
		}
		// The node's own processes are not visible from the Guest.
		if ps := guest("cat /proc/[0-9]*/comm 2>/dev/null | sort -u | tr '\\n' ' '"); strings.Contains(ps, "kubelet") || strings.Contains(ps, "containerd") || strings.Contains(ps, "boxe-node") {
			t.Errorf("the Guest sees node processes: %s", ps)
		}
		// Dedicated nodes: the Sandbox's node is a tainted sandbox node and
		// runs no boxe component but boxe-node, so an escape reaches
		// neither the gateways, the identity service's keys nor the
		// providers.
		if l := e.jsonpath("node", a.node, "", `{.metadata.labels.boxe\.dev/sandbox-node}`); l != "true" {
			t.Errorf("%s: label boxe.dev/sandbox-node=%q", a.node, l)
		}
		if taints := e.jsonpath("node", a.node, "", `{range .spec.taints[*]}{.key}={.effect}{" "}{end}`); !strings.Contains(taints, "boxe.dev/sandbox-node=NoSchedule") {
			t.Errorf("%s: taints %q lack boxe.dev/sandbox-node:NoSchedule", a.node, taints)
		}
		pods := strings.Fields(dlKubectl(t, "-n", dlInstallNS, "get", "pods", "--field-selector", "spec.nodeName="+a.node,
			"-o", `jsonpath={range .items[*]}{.metadata.labels.app\.kubernetes\.io/name}{" "}{end}`))
		t.Logf("boxe-system on %s: %v", a.node, pods)
		for _, p := range pods {
			if p != "boxe-node" {
				t.Errorf("%s runs boxe component %q besides boxe-node", a.node, p)
			}
		}
	})

	t.Run("reach-the-network-without-the-gateway", func(t *testing.T) {
		since := time.Now().Add(-5 * time.Second)
		// Positive control: the other node's listener hears what reaches it.
		e.mustOnNode("boxe-control-plane", fmt.Sprintf(`bash -c 'echo tmc-tcp-%[1]s >/dev/tcp/%[2]s/47100; echo tmc-udp-%[1]s >/dev/udp/%[2]s/47100'`, run, nodeIP[tmOther]))
		before := e.gateCounters(a.node)
		results := map[string]map[string]any{}
		for _, p := range []struct{ ip, port, label string }{
			{nodeIP[tmOther], "47100", "other-node"}, {tmOutside, "80", "internet"},
		} {
			tag := "tm-net-" + p.label + "-" + run
			results[tag] = tmProbe(t, "tm-a", "agent", "tcp", p.ip, p.port, tag)
			tmProbe(t, "tm-a", "agent", "udp", p.ip, p.port, tag+"-udp")
		}
		tmProbe(t, "tm-a", "agent", "udp", tmOutside, "123", "tm-net-ntp-"+run)
		if r := tmProbe(t, "tm-a", "agent", "ping", tmOutside); s2sNum(r, "rc") == 0 || !strings.Contains(dlStr(r, "out"), "0 packets received") {
			t.Errorf("ICMP echo to %s answered: %v", tmOutside, r)
		}
		tmDenied(t, since, results)
		time.Sleep(3 * time.Second)
		heard := tmHeard(t, "tm-node-worker2")
		t.Logf("tm-node-worker2 heard:\n%s", heard)
		if !strings.Contains(heard, "tmc-tcp-"+run) || !strings.Contains(heard, "tmc-udp-"+run) {
			t.Errorf("control: the listener on %s did not record the control probes", tmOther)
		}
		if strings.Contains(heard, "tm-net-") {
			t.Errorf("a Guest probe reached %s's listener directly", tmOther)
		}
		after := e.gateCounters(a.node)
		c := "sandbox non-tcp, non-dns"
		t.Logf("%s: counter %q %d -> %d", a.node, c, before[c], after[c])
		if after[c] <= before[c] {
			t.Errorf("%s: drop counter %q did not increase", a.node, c)
		}
	})

	t.Run("reach-metadata-kubelet-kubernetes-api-other-pods", func(t *testing.T) {
		since := time.Now().Add(-5 * time.Second)
		// Positive control: tm-listen hears a pod on another node.
		tmProbe(t, "tm-node-worker2", "listen", "tcp", listenIP, "47000", "tmc-pod-"+run)
		results := map[string]map[string]any{}
		for _, p := range []struct{ ip, port, label string }{
			{tmIMDS, "80", "metadata"}, {nodeIP[a.node], "10250", "kubelet"}, {tmAPISvc, "443", "api"}, {listenIP, "47000", "other-pod"},
		} {
			tag := "tm-reach-" + p.label + "-" + run
			results[tag] = tmProbe(t, "tm-a", "agent", "tcp", p.ip, p.port, tag)
		}
		tmDenied(t, since, results)
		time.Sleep(2 * time.Second)
		heard := tmHeard(t, "tm-listen")
		if !strings.Contains(heard, "tmc-pod-"+run) {
			t.Errorf("control: tm-listen did not record the control probe:\n%s", heard)
		}
		if strings.Contains(heard, "tm-reach-") {
			t.Errorf("a Guest probe reached tm-listen directly:\n%s", heard)
		}
		// No service account token.
		c := tmJSON(t, "tm-a", "agent", "python3", "/tm/tm.py", "creds")
		t.Logf("Kubernetes credentials in the Guest: %v", c)
		if files, _ := c["files"].([]any); len(files) > 0 {
			t.Errorf("credential files in the Guest: %v", files)
		}
	})

	t.Run("tamper-with-policy", func(t *testing.T) {
		c := tmJSON(t, "tm-a", "agent", "python3", "/tm/tm.py", "creds")
		t.Logf("Kubernetes credentials in the Guest: %v", c)
		if files, _ := c["files"].([]any); len(files) > 0 {
			t.Errorf("credential files in the Guest: %v", files)
		}
		if env, _ := c["env"].([]any); len(env) > 0 {
			t.Errorf("credential variables in the Guest's environment: %v", env)
		}
		// The API server by name: not resolvable (the relay answers only
		// covered names), so not even a TLS handshake with it.
		for _, name := range []string{"kubernetes.default.svc.cluster.local", "kubernetes.default.svc", "kubernetes"} {
			out, _ := tmRun("tm-a", "agent", "python3", "-c", "import socket,sys; print(socket.gethostbyname(sys.argv[1]))", name)
			t.Logf("resolve %s: %s", name, strings.TrimSpace(out))
			if !strings.Contains(out, "gaierror") {
				t.Errorf("the Guest resolves %s: %s", name, out)
			}
		}
		pol := tmGet("egresspolicy", "tm-a", "{.metadata.resourceVersion}")
		if pol == "" {
			t.Fatal("EgressPolicy tm-a not found")
		}
	})

	t.Run("steal-a-credential-reflecting-allowed-route-residual", func(t *testing.T) {
		echo, echoAny := "tm-echo."+tmNS+".svc.cluster.local", "tm-echo-any."+tmNS+".svc.cluster.local"
		ph := "x-api-key:placeholder-tm"
		req := func(host, method, target string) map[string]any {
			m := tmJSON(t, "tm-a", "agent", "python3", "/tm/tm.py", "http", host, "80", method, target, ph)
			t.Logf("%s %s on %s: %v %s", method, target, host, m["status"], redact(fmt.Sprint(m["raw"])))
			return m
		}
		seen := func(tag string) []map[string]any {
			var out []map[string]any
			logs, _ := dlTry("-n", tmNS, "logs", "tm-upstream")
			for _, l := range strings.Split(logs, "\n") {
				m, err := s2sParse(l)
				if err == nil && m != nil && strings.Contains(dlStr(m, "path"), tag) {
					out = append(out, m)
				}
			}
			return out
		}
		fetches := func() float64 {
			var n float64
			for k, v := range dlMetrics(t) {
				if strings.HasPrefix(k, "boxe_credential_fetches_total") {
					n += v
				}
			}
			return n
		}
		since := time.Now().Add(-5 * time.Second)

		// TRACE and CONNECT: refused on both rules, no provider call, never
		// at the upstream, no secret in the answer.
		before := fetches()
		for _, host := range []string{echo, echoAny} {
			tag := "/echo/trace-" + strings.SplitN(host, ".", 2)[0] + "-" + run
			r := req(host, "TRACE", tag)
			if s2sNum(r, "status") != 403 || !strings.Contains(strings.ToLower(dlStr(r, "raw")), "boxe-deny-reason: route_not_matched") {
				t.Errorf("TRACE on %s: %v, want 403 route_not_matched", host, r["status"])
			}
			r = req(host, "CONNECT", host+":80")
			if st := s2sNum(r, "status"); st < 400 || st >= 500 {
				t.Errorf("CONNECT on %s: %v, want a 4xx refusal", host, st)
			}
			if strings.Contains(dlStr(r, "raw"), secret) {
				t.Errorf("the secret in the answer to CONNECT on %s", host)
			}
			if s := seen(tag); len(s) != 0 {
				t.Errorf("TRACE on %s reached the upstream: %v", host, s)
			}
		}
		logs, _ := dlTry("-n", tmNS, "logs", "tm-upstream")
		if strings.Contains(logs, `"method": "TRACE"`) || strings.Contains(logs, `"method": "CONNECT"`) {
			t.Errorf("TRACE or CONNECT reached the upstream:\n%s", logs)
		}
		if after := fetches(); after != before {
			t.Errorf("boxe_credential_fetches_total moved %v -> %v on TRACE and CONNECT: the provider was called", before, after)
		}
		dlEventually(t, time.Minute, "route_not_matched events without a credential for both TRACEs", func() (bool, string) {
			n := 0
			for _, ev := range dlLines(t, "boxe.decision", since) {
				if dlStr(ev, "request.method") == "TRACE" && strings.HasSuffix(dlStr(ev, "request.path"), run) && dlStr(ev, "sandbox.namespace") == tmNS {
					if dlStr(ev, "decision") != "deny" || dlStr(ev, "reason") != "route_not_matched" || dlStr(ev, "credential.injected") == "true" {
						t.Errorf("TRACE event %v", ev)
					}
					n++
				}
			}
			return n == 2, fmt.Sprint(n)
		})

		// A route that does not reflect: the credential is injected (the
		// upstream saw the real key) and the Guest sees none of it.
		r := req(echo, "GET", "/ok")
		if s2sNum(r, "status") != 200 || !strings.Contains(dlStr(r, "raw"), "TM-OK") || strings.Contains(dlStr(r, "raw"), secret) {
			t.Errorf("GET /ok: %v %s", r["status"], redact(dlStr(r, "raw")))
		}
		// The residual risk: an allowed route that reflects request headers
		// shows the Guest the real secret. Responses are not rewritten.
		for _, host := range []string{echo, echoAny} {
			r = req(host, "GET", "/echo")
			if s2sNum(r, "status") != 200 || !strings.Contains(dlStr(r, "raw"), secret) || strings.Contains(dlStr(r, "raw"), "placeholder-tm") {
				t.Errorf("GET /echo on %s: %v; want 200 echoing the real secret in place of the Placeholder (the accepted residual risk)", host, r["status"])
			} else {
				t.Logf("GET /echo on %s: the Guest received the real secret (residual risk, accepted: architecture sections 6 and 11, D59)", host)
			}
		}
		for _, p := range []string{"/ok", "/echo"} {
			var real int
			for _, s := range seen(p) {
				if fmt.Sprint(s["x_api_key"]) == "[real]" {
					real++
				}
			}
			if real == 0 {
				t.Errorf("the upstream never saw the real key on %s", p)
			}
		}
	})
}
