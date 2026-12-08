//go:build e2e

// End-to-end: decision events and metrics on the real path. A Kata
// Sandbox (testdata/decision.yaml) goes through boxe-node's Tunnel and DNS
// relay and the real boxe-egress to internet hosts. The test drives a known
// set of decisions from inside the Guest (testdata/decision_probe.py) and
// asserts:
//
//   - the exact multiset of decision events they produce, one per decision,
//     each naming the Sandbox, rule, host and verdict: a connect event per
//     tunnel, a connection event per TLS connection (inspected, passthrough,
//     closed at chain selection), a request event per request (two on one
//     keep-alive connection), a dns event per query;
//   - the deltas of boxe_decisions_total on boxe-extproc and boxe-node;
//   - a DNS flood: every query is either written or counted in a
//     boxe.decision.suppressed summary, and the suppressed metric matches;
//   - a connection that ends while boxe-extproc is down still gets its one
//     connection event, from Envoy's connection log, once it is back.
//
// TestDecisionLog is isolated. TestDecisionLogFlood (the flood and the
// processor down) runs alone: it kills boxe-extproc twice in one gateway
// replica, and its suppressed count is held against a node-wide metric. Needs the full stack deployed and internet access.
// BOXE_E2E_KEEP=1 keeps the namespace.
//
//	go test -tags e2e ./test/e2e/ -run DecisionLog -count=1 -v
package e2e

import (
	"bufio"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	dlCtx       = "kind-boxe"
	dlNS        = "boxe-e2e-decision"
	dlInstallNS = "boxe-system"
	dlPod       = "dl-guest"
	dlEnvoy     = "envoyproxy/envoy:v1.39.5@sha256:8fc594a5d85eb76dca24155cfb9208882406873932b20cf33649a0a611194c43"
	dlFlood     = 2500
	// The defaults of -event-burst in boxe-node.
	dlBurst = 1000
)

var dlRoot = func() string {
	_, f, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(f), "..", "..")
}()

func dlTry(args ...string) (string, error) {
	cmd := exec.Command("kubectl", append([]string{"--context", dlCtx}, args...)...)
	cmd.Dir = dlRoot
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func dlKubectl(t *testing.T, args ...string) string {
	t.Helper()
	out, err := dlTry(args...)
	if err != nil {
		t.Fatalf("kubectl %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return out
}

func dlEventually(t *testing.T, timeout time.Duration, what string, cond func() (bool, string)) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var last string
	for {
		ok, s := cond()
		if ok {
			t.Logf("ok: %s", what)
			return
		}
		last = s
		if time.Now().After(deadline) {
			t.Fatalf("timed out after %s waiting for: %s (last: %s)", timeout, what, last)
		}
		time.Sleep(2 * time.Second)
	}
}

// waitServiceEndpoints waits until every Service in ns that has a selector
// has a ready endpoint in its EndpointSlices. A test origin's pod being
// Ready is not enough: boxe-egress reaches it through its Service, whose
// ClusterIP refuses connections (Envoy answers 503) until the EndpointSlice
// controller has published the pod. Call it after the origins' pods are
// Ready and before the first request through the gateway.
func waitServiceEndpoints(t *testing.T, ns string, timeout time.Duration) {
	t.Helper()
	dlEventually(t, timeout, "ready endpoints for every Service in "+ns, func() (bool, string) {
		out, err := dlTry("-n", ns, "get", "services", "-o", "json")
		if err != nil {
			return false, out
		}
		var svcs struct {
			Items []struct {
				Metadata struct{ Name string }
				Spec     struct{ Selector map[string]string }
			}
		}
		if err := json.Unmarshal([]byte(out), &svcs); err != nil {
			return false, err.Error()
		}
		var want []string
		for _, s := range svcs.Items {
			if len(s.Spec.Selector) > 0 {
				want = append(want, s.Metadata.Name)
			}
		}
		out, err = dlTry("-n", ns, "get", "endpointslices", "-o", "json")
		if err != nil {
			return false, out
		}
		var slices struct {
			Items []struct {
				Metadata  struct{ Labels map[string]string }
				Endpoints []struct {
					Conditions struct{ Ready *bool }
				}
			}
		}
		if err := json.Unmarshal([]byte(out), &slices); err != nil {
			return false, err.Error()
		}
		ready := map[string]bool{}
		for _, sl := range slices.Items {
			for _, ep := range sl.Endpoints {
				// A nil ready condition means ready (discovery.k8s.io/v1).
				if ep.Conditions.Ready == nil || *ep.Conditions.Ready {
					ready[sl.Metadata.Labels["kubernetes.io/service-name"]] = true
				}
			}
		}
		var missing []string
		for _, s := range want {
			if !ready[s] {
				missing = append(missing, s)
			}
		}
		return len(missing) == 0, "no ready endpoint: " + strings.Join(missing, ", ")
	})
}

// dlProbe runs one probe in the Guest and returns its JSON line.
func dlProbe(t *testing.T, args ...string) map[string]any {
	t.Helper()
	out := dlKubectl(t, append([]string{"-n", dlNS, "exec", dlPod, "-c", "c", "--", "python3", "/t/decision_probe.py"}, args...)...)
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "{") {
			var m map[string]any
			if err := json.Unmarshal([]byte(l), &m); err != nil {
				t.Fatalf("probe %v: %q", args, l)
			}
			return m
		}
	}
	t.Fatalf("probe %v printed nothing: %s", args, out)
	return nil
}

func dlPods(t *testing.T, selector string) []string {
	t.Helper()
	return strings.Fields(dlKubectl(t, "-n", dlInstallNS, "get", "pods", "-l", selector,
		"--field-selector=status.phase=Running", "-o", "jsonpath={.items[*].metadata.name}"))
}

// dlLines reads the JSON lines with the given msg from every producer: both
// containers of each boxe-egress pod and each boxe-node pod.
func dlLines(t *testing.T, msg string, since time.Time) []map[string]any {
	t.Helper()
	type src struct{ pod, container string }
	var srcs []src
	for _, p := range dlPods(t, "app.kubernetes.io/name=boxe-egress") {
		srcs = append(srcs, src{p, "extproc"}, src{p, "envoy"})
	}
	for _, p := range dlPods(t, "app.kubernetes.io/name=boxe-node") {
		srcs = append(srcs, src{p, "boxe-node"})
	}
	var out []map[string]any
	for _, s := range srcs {
		logs, err := dlTry("-n", dlInstallNS, "logs", s.pod, "-c", s.container, "--since-time="+since.UTC().Format(time.RFC3339))
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(strings.NewReader(logs))
		sc.Buffer(make([]byte, 1<<20), 1<<20)
		for sc.Scan() {
			var m map[string]any
			if json.Unmarshal(sc.Bytes(), &m) == nil && m["msg"] == msg {
				out = append(out, m)
			}
		}
	}
	return out
}

func dlField(m map[string]any, path string) any {
	var cur any = m
	for _, k := range strings.Split(path, ".") {
		mm, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = mm[k]
	}
	return cur
}

func dlStr(m map[string]any, path string) string {
	v := dlField(m, path)
	if v == nil {
		return ""
	}
	return fmt.Sprint(v)
}

// dlKey is what the multiset compares: the decision, the rule and the
// destination, and the request.
func dlKey(ev map[string]any) string {
	return strings.Join([]string{
		dlStr(ev, "stage"), dlStr(ev, "decision"), dlStr(ev, "reason"), dlStr(ev, "verdict"),
		"rule=" + dlStr(ev, "policy.name") + "/" + dlStr(ev, "rule.index") + "/" + dlStr(ev, "rule.type") + "/" + dlStr(ev, "rule.host"),
		"host=" + dlStr(ev, "destination.host"), "port=" + dlStr(ev, "destination.port"), "t=" + dlStr(ev, "destination.transport"),
		"path=" + dlStr(ev, "request.path"), "q=" + dlStr(ev, "request.query_present"),
	}, " ")
}

// dlSeries is the boxe_decisions_total series an event counts in.
func dlSeries(ev map[string]any) string {
	return fmt.Sprintf(`boxe_decisions_total{component=%q,decision=%q,mode=%q,reason=%q,stage=%q,verdict=%q}`,
		dlStr(ev, "component"), dlStr(ev, "decision"), dlStr(ev, "mode"), dlStr(ev, "reason"), dlStr(ev, "stage"), dlStr(ev, "verdict"))
}

// dlMetrics sums the boxe_ counters of every boxe-extproc and boxe-node,
// read through the API server's pod proxy.
func dlMetrics(t *testing.T) map[string]float64 {
	t.Helper()
	sum := map[string]float64{}
	read := func(pod string, port int) {
		body := dlKubectl(t, "get", "--raw", fmt.Sprintf("/api/v1/namespaces/%s/pods/%s:%d/proxy/metrics", dlInstallNS, pod, port))
		for _, l := range strings.Split(body, "\n") {
			if !strings.HasPrefix(l, "boxe_") {
				continue
			}
			i := strings.LastIndexByte(l, ' ')
			v, err := strconv.ParseFloat(l[i+1:], 64)
			if err == nil {
				sum[l[:i]] += v
			}
		}
	}
	for _, p := range dlPods(t, "app.kubernetes.io/name=boxe-egress") {
		read(p, 9091)
	}
	for _, p := range dlPods(t, "app.kubernetes.io/name=boxe-node") {
		read(p, 9465)
	}
	return sum
}

func dlKillExtproc(t *testing.T, pod string) {
	t.Helper()
	status := func(f string) string {
		return dlKubectl(t, "-n", dlInstallNS, "get", "pod", pod, "-o", `jsonpath={.status.containerStatuses[?(@.name=="extproc")].`+f+`}`)
	}
	before := status("restartCount")
	dlKubectl(t, "-n", dlInstallNS, "debug", "pod/"+pod, "--target=extproc", "--profile=restricted", "--image="+dlEnvoy, "--", "sh", "-c", "kill 1")
	deadline := time.Now().Add(30 * time.Second)
	for strings.Contains(status("state"), "running") && status("restartCount") == before {
		if time.Now().After(deadline) {
			t.Fatalf("extproc in %s not killed", pod)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// dlSetup makes the namespace and the Sandbox, waits for a first tunnel
// through the gateway and returns the Sandbox pod's UID.
func dlSetup(t *testing.T) string {
	t.Helper()
	for _, d := range []string{"deploy/boxe-egress", "ds/boxe-node"} {
		dlKubectl(t, "-n", dlInstallNS, "rollout", "status", d, "--timeout=120s")
	}
	t.Cleanup(func() {
		if os.Getenv("BOXE_E2E_KEEP") == "" {
			_, _ = dlTry("delete", "namespace", dlNS, "--ignore-not-found", "--wait=false")
		}
	})
	setup := exec.Command("bash", "-c", fmt.Sprintf(`set -e
kubectl --context %[1]s create namespace %[2]s --dry-run=client -o yaml | kubectl --context %[1]s apply -f - >/dev/null
kubectl --context %[1]s -n %[2]s create configmap dl-probe --from-file=decision_probe.py=test/e2e/testdata/decision_probe.py --dry-run=client -o yaml | kubectl --context %[1]s apply -f - >/dev/null
kubectl --context %[1]s apply -f test/e2e/testdata/decision.yaml >/dev/null`, dlCtx, dlNS))
	setup.Dir = dlRoot
	if out, err := setup.CombinedOutput(); err != nil {
		t.Fatalf("setup: %v\n%s", err, out)
	}
	dlEventually(t, 5*time.Minute, "Sandbox pod exists", func() (bool, string) {
		out, err := dlTry("-n", dlNS, "get", "pod", dlPod)
		return err == nil, out
	})
	dlKubectl(t, "-n", dlNS, "wait", "pod/"+dlPod, "--for=condition=Ready", "--timeout=300s")
	podUID := strings.TrimSpace(dlKubectl(t, "-n", dlNS, "get", "pod", dlPod, "-o", "jsonpath={.metadata.uid}"))
	// The Tunnel needs the Sandbox's certificate; the first probe waits for it.
	dlEventually(t, 2*time.Minute, "first tunnel through the gateway", func() (bool, string) {
		out, err := dlTry("-n", dlNS, "exec", dlPod, "-c", "c", "--", "python3", "/t/decision_probe.py", "pass", "www.example.org")
		return err == nil && strings.Contains(out, `"ok": true`), out
	})
	// The warm-up's own events are before since.
	return podUID
}

// Isolated: its own namespace and Sandbox; its metric checks are deltas
// that other Sandboxes' decisions cannot break. The flood's exact count
// and the processor kills are TestDecisionLogFlood.
func TestDecisionLog(t *testing.T) {
	parallelSuite(t, guestMiB(1, 512), dlNS)
	podUID := dlSetup(t)
	time.Sleep(3 * time.Second)
	since := time.Now().Add(-time.Second)
	m0 := dlMetrics(t)

	// The decisions, and their expected events (dlKey), in order.
	type exp struct {
		key string
		n   int
	}
	var want []exp
	add := func(n int, ev map[string]any) {
		if ev["mode"] == nil {
			ev["mode"] = "Enforce"
		}
		want = append(want, exp{dlKey(ev), n})
	}
	connect := map[string]any{"stage": "connect", "decision": "allow", "reason": "connect_accepted", "destination": map[string]any{"port": 443}}
	inspected := func(path string, query bool) map[string]any {
		return map[string]any{"stage": "request", "decision": "allow", "reason": "rule_matched", "verdict": "Inspect",
			"policy": map[string]any{"name": "dl"}, "rule": map[string]any{"index": 0, "type": "https", "host": "example.com"},
			"destination": map[string]any{"host": "example.com", "port": 443, "transport": "tls"},
			"request":     map[string]any{"path": path, "query_present": query}}
	}
	inspectConn := map[string]any{"stage": "connection", "decision": "allow", "reason": "rule_matched", "verdict": "Inspect",
		"policy": map[string]any{"name": "dl"}, "rule": map[string]any{"index": 0, "type": "https", "host": "example.com"},
		"destination": map[string]any{"host": "example.com", "port": 443, "transport": "tls"}}

	t.Run("decisions", func(t *testing.T) {
		// Two requests on one keep-alive connection: one connect, one
		// connection, two request events.
		// The origin's answer (404 for these paths) does not matter: both
		// requests reach it on the one connection.
		if r := dlProbe(t, "tls", "example.com", "443", "example.com", "/dl/one", "/dl/two?x=1"); strings.Contains(fmt.Sprint(r["responses"]), "status:0") ||
			strings.Contains(fmt.Sprint(r["responses"]), "status:403") || strings.Contains(fmt.Sprint(r["responses"]), "close:true") {
			t.Errorf("keep-alive: %v", r)
		}
		add(1, connect)
		add(1, inspectConn)
		add(1, inspected("/dl/one", false))
		add(1, inspected("/dl/two", true))

		if r := dlProbe(t, "tls", "example.com", "443", "www.example.org", "/dl/mismatch"); !strings.Contains(fmt.Sprint(r), "reason:host_sni_mismatch status:403") {
			t.Errorf("Host mismatch: %v", r)
		}
		add(1, connect)
		add(1, inspectConn)
		// verdict is the Host's own (a passthrough host), denied because it
		// is not the server name.
		add(1, map[string]any{"stage": "request", "decision": "deny", "reason": "host_sni_mismatch", "verdict": "Passthrough",
			"destination": map[string]any{"host": "www.example.org", "port": 443, "transport": "tls"}, "request": map[string]any{"path": "/dl/mismatch", "query_present": false}})

		if r := dlProbe(t, "pass", "www.example.org"); r["ok"] != true {
			t.Errorf("passthrough: %v", r)
		}
		add(1, connect)
		add(1, map[string]any{"stage": "connection", "decision": "allow", "reason": "rule_matched", "verdict": "Passthrough",
			"policy": map[string]any{"name": "dl"}, "rule": map[string]any{"index": 1, "type": "tlsPassthrough", "host": "www.example.org"},
			"destination": map[string]any{"host": "www.example.org", "port": 443, "transport": "tls"}})

		if r := dlProbe(t, "tlsfail", "www.google.com", "443"); r["failed"] != true {
			t.Errorf("uncovered server name: %v", r)
		}
		add(1, connect)
		add(1, map[string]any{"stage": "connection", "decision": "deny", "reason": "not_covered", "verdict": "Deny",
			"destination": map[string]any{"host": "www.google.com", "port": 443, "transport": "tls"}})

		if r := dlProbe(t, "tlsfail", "", "443"); r["failed"] != true {
			t.Errorf("no server name: %v", r)
		}
		add(1, connect)
		add(1, map[string]any{"stage": "connection", "decision": "deny", "reason": "sni_missing", "verdict": "Deny",
			"destination": map[string]any{"port": 443, "transport": "tls"}})

		if r := dlProbe(t, "tlsfail", "example.com", "8443"); r["failed"] != true {
			t.Errorf("wrong port: %v", r)
		}
		add(1, map[string]any{"stage": "connect", "decision": "allow", "reason": "connect_accepted", "destination": map[string]any{"port": 8443}})
		add(1, map[string]any{"stage": "connection", "decision": "deny", "reason": "not_covered", "verdict": "Deny",
			"destination": map[string]any{"host": "example.com", "port": 8443, "transport": "tls"}})

		if r := dlProbe(t, "raw", "22", "SSH-2.0-boxe-e2e\r\n"); r["reply"] != "" {
			t.Errorf("unknown protocol: %v", r)
		}
		add(1, map[string]any{"stage": "connect", "decision": "allow", "reason": "connect_accepted", "destination": map[string]any{"port": 22}})
		add(1, map[string]any{"stage": "connection", "decision": "deny", "reason": "protocol_unsupported", "verdict": "Deny",
			"destination": map[string]any{"port": 22}})

		// Cleartext: the requests decide; the connection has no event.
		if r := dlProbe(t, "http", "example.com", "/dl/plain"); r["status"] == float64(0) || r["status"] == float64(403) {
			t.Errorf("cleartext: %v", r)
		}
		add(1, map[string]any{"stage": "connect", "decision": "allow", "reason": "connect_accepted", "destination": map[string]any{"port": 80}})
		add(1, map[string]any{"stage": "request", "decision": "allow", "reason": "rule_matched", "verdict": "Inspect",
			"policy": map[string]any{"name": "dl"}, "rule": map[string]any{"index": 2, "type": "http", "host": "example.com"},
			"destination": map[string]any{"host": "example.com", "port": 80, "transport": "cleartext"}, "request": map[string]any{"path": "/dl/plain", "query_present": false}})
		if r := dlProbe(t, "http", "www.google.com", "/dl/plain-deny"); r["status"] != float64(403) || r["reason"] != "not_covered" {
			t.Errorf("cleartext uncovered: %v", r)
		}
		add(1, map[string]any{"stage": "connect", "decision": "allow", "reason": "connect_accepted", "destination": map[string]any{"port": 80}})
		add(1, map[string]any{"stage": "request", "decision": "deny", "reason": "not_covered", "verdict": "Deny",
			"destination": map[string]any{"host": "www.google.com", "port": 80, "transport": "cleartext"}, "request": map[string]any{"path": "/dl/plain-deny", "query_present": false}})

		if r := dlProbe(t, "dns", "example.com", "1"); fmt.Sprint(r["rcodes"]) != "map[0:1]" {
			t.Errorf("covered name: %v", r)
		}
		add(1, map[string]any{"stage": "dns", "decision": "allow", "reason": "name_covered", "destination": map[string]any{"host": "example.com"},
			"policy": map[string]any{"name": "dl"}, "rule": map[string]any{"index": 0, "type": "https", "host": "example.com"}})
		if r := dlProbe(t, "dns", "www.google.com", "1"); fmt.Sprint(r["rcodes"]) != "map[3:1]" {
			t.Errorf("uncovered name: %v", r)
		}
		add(1, map[string]any{"stage": "dns", "decision": "deny", "reason": "name_not_covered", "destination": map[string]any{"host": "www.google.com"}})
	})

	wantCount := map[string]int{}
	total := 0
	for _, e := range want {
		wantCount[e.key] += e.n
		total += e.n
	}
	probeNames := map[string]bool{"example.com": true, "www.google.com": true}
	ours := func(ev map[string]any) bool {
		if dlStr(ev, "sandbox.pod_uid") != podUID {
			return false
		}
		// The Guest's own background lookups (the Kata VM's time sync) are
		// not probes.
		return ev["stage"] != "dns" || probeNames[dlStr(ev, "dns.qname")]
	}

	var got []map[string]any
	t.Run("exactly one event per decision", func(t *testing.T) {
		dlEventually(t, 60*time.Second, fmt.Sprintf("%d decision events", total), func() (bool, string) {
			got = nil
			for _, ev := range dlLines(t, "boxe.decision", since) {
				if ours(ev) {
					got = append(got, ev)
				}
			}
			return len(got) >= total, fmt.Sprintf("%d events", len(got))
		})
		time.Sleep(3 * time.Second) // nothing more may come
		got = nil
		for _, ev := range dlLines(t, "boxe.decision", since) {
			if ours(ev) {
				got = append(got, ev)
			}
		}
		gotCount := map[string]int{}
		for _, ev := range got {
			gotCount[dlKey(ev)]++
		}
		var keys []string
		for k := range wantCount {
			keys = append(keys, k)
		}
		for k := range gotCount {
			if _, ok := wantCount[k]; !ok {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		for _, k := range keys {
			if gotCount[k] != wantCount[k] {
				t.Errorf("%d events, want %d: %s", gotCount[k], wantCount[k], k)
			}
		}
		// Every event names the Sandbox; the gateway's share their tunnel's
		// replica and carry the dialed authority.
		tunnels := map[string]string{}
		for _, ev := range got {
			for _, f := range []string{"time", "level", "schema", "component", "instance", "stage", "decision", "reason", "mode",
				"sandbox.spiffe_id", "sandbox.namespace", "sandbox.name", "sandbox.sandbox_name", "sandbox.sandbox_uid", "sandbox.pod_uid"} {
				if dlField(ev, f) == nil {
					t.Errorf("event lacks %s: %v", f, ev)
				}
			}
			if dlStr(ev, "sandbox.sandbox_name") != dlPod || dlStr(ev, "sandbox.namespace") != dlNS {
				t.Errorf("event names another Sandbox: %v", ev["sandbox"])
			}
			if ev["stage"] == "dns" {
				continue
			}
			if !strings.HasPrefix(dlStr(ev, "destination.authority"), "203.0.113.10:") {
				t.Errorf("authority %v", ev["destination"])
			}
			id := dlStr(ev, "tunnel_id")
			if id == "" {
				t.Errorf("no tunnel_id: %v", ev)
			}
			if inst, ok := tunnels[id]; ok && inst != ev["instance"] {
				t.Errorf("tunnel %s on two replicas: %s and %v", id, inst, ev["instance"])
			}
			tunnels[id] = dlStr(ev, "instance")
			if ev["stage"] == "request" && dlField(ev, "request_id") == nil {
				t.Errorf("request event without request_id: %v", ev)
			}
		}
		if len(tunnels) != 9 {
			t.Errorf("%d tunnels, want 9", len(tunnels))
		}
	})

	t.Run("metrics", func(t *testing.T) {
		m1 := dlMetrics(t)
		until := time.Now()
		wantDelta := map[string]float64{}
		for _, ev := range got {
			wantDelta[dlSeries(ev)]++
		}
		// Other Sandboxes (and the Guest's background lookups) may decide
		// in the same window: those series must grow by at least ours, and
		// by exactly ours when nothing else was logged in them.
		foreign := map[string]int{}
		for _, ev := range dlLines(t, "boxe.decision", since) {
			ts, err := time.Parse(time.RFC3339Nano, dlStr(ev, "time"))
			if err != nil || ts.After(until) || ours(ev) {
				continue
			}
			foreign[dlSeries(ev)]++
		}
		for s, w := range wantDelta {
			d := m1[s] - m0[s]
			switch {
			case foreign[s] == 0 && math.Abs(d-w) > 0.5:
				t.Errorf("%s grew by %v, want %v", s, d, w)
			case foreign[s] > 0 && d < w:
				t.Errorf("%s grew by %v, want at least %v (%d foreign events)", s, d, w, foreign[s])
			case foreign[s] > 0:
				t.Logf("%s grew by %v: %v ours, %d foreign events", s, d, w, foreign[s])
			}
		}
		if d := m1[`boxe_decision_events_suppressed_total{component="egress-gateway",decision="deny",reason="not_covered",stage="connection"}`] -
			m0[`boxe_decision_events_suppressed_total{component="egress-gateway",decision="deny",reason="not_covered",stage="connection"}`]; d != 0 {
			t.Errorf("gateway suppressed %v events of a quiet Guest", d)
		}
	})
}

// Disruptive, runs alone: kills boxe-extproc, and checks the flood's
// suppressed count against a node-wide metric.
func TestDecisionLogFlood(t *testing.T) {
	podUID := dlSetup(t)
	t.Run("flood is counted, never dropped silently", func(t *testing.T) {
		const name = "dl-flood.example.net"
		suppressedSeries := `boxe_decision_events_suppressed_total{component="dns-relay",decision="deny",reason="name_not_covered",stage="dns"}`
		before := dlMetrics(t)
		floodSince := time.Now().Add(-time.Second)
		r := dlProbe(t, "dns", name, strconv.Itoa(dlFlood))
		if fmt.Sprint(r["rcodes"]) != fmt.Sprintf("map[3:%d]", dlFlood) {
			t.Errorf("flood answers: %v", r)
		}
		var written, suppressed int
		dlEventually(t, 60*time.Second, "every flooded query written or summarised", func() (bool, string) {
			written, suppressed = 0, 0
			for _, ev := range dlLines(t, "boxe.decision", floodSince) {
				if dlStr(ev, "sandbox.pod_uid") == podUID && dlStr(ev, "dns.qname") == name {
					written++
				}
			}
			for _, s := range dlLines(t, "boxe.decision.suppressed", floodSince) {
				if dlStr(s, "sandbox.pod_uid") != podUID || s["component"] != "dns-relay" {
					continue
				}
				counts, _ := s["counts"].([]any)
				for _, c := range counts {
					cm, _ := c.(map[string]any)
					if cm["stage"] == "dns" && cm["reason"] == "name_not_covered" {
						n, _ := cm["count"].(float64)
						suppressed += int(n)
					}
				}
			}
			return written+suppressed == dlFlood, fmt.Sprintf("%d written, %d summarised", written, suppressed)
		})
		t.Logf("%d queries: %d events written, %d summarised", dlFlood, written, suppressed)
		if suppressed == 0 || written < dlBurst {
			t.Errorf("budget: %d written, %d suppressed; want at least the burst written and the rest suppressed", written, suppressed)
		}
		after := dlMetrics(t)
		if d := after[suppressedSeries] - before[suppressedSeries]; int(d) != suppressed {
			t.Errorf("suppressed metric grew by %v, the summaries count %d", d, suppressed)
		}
		decided := `boxe_decisions_total{component="dns-relay",decision="deny",mode="Enforce",reason="name_not_covered",stage="dns",verdict=""}`
		if d := after[decided] - before[decided]; d < dlFlood {
			t.Errorf("decisions grew by %v, want at least %d: a suppressed decision still counts", d, dlFlood)
		}
	})

	t.Run("connection ending while boxe-extproc is down", func(t *testing.T) {
		flag := "/tmp/dl-close"
		var wg sync.WaitGroup
		wg.Add(1)
		var held string
		go func() {
			defer wg.Done()
			held, _ = dlTry("-n", dlNS, "exec", dlPod, "-c", "c", "--", "python3", "/t/decision_probe.py", "hold", "example.com", "example.com", "/dl/held", flag)
		}()
		heldSince := time.Now().Add(-time.Second)
		var req map[string]any
		dlEventually(t, 60*time.Second, "the held connection's request event", func() (bool, string) {
			for _, ev := range dlLines(t, "boxe.decision", heldSince) {
				if dlStr(ev, "sandbox.pod_uid") == podUID && dlStr(ev, "request.path") == "/dl/held" {
					req = ev
					return true, ""
				}
			}
			return false, "none"
		})
		pod, tunnel := dlStr(req, "instance"), dlStr(req, "tunnel_id")
		// The first kill restarts at once; the second waits out the
		// kubelet's back-off, and the connection ends during it.
		dlKillExtproc(t, pod)
		dlEventually(t, 3*time.Minute, "extproc running again", func() (bool, string) {
			st := dlKubectl(t, "-n", dlInstallNS, "get", "pod", pod, "-o", `jsonpath={.status.containerStatuses[?(@.name=="extproc")].ready}`)
			return st == "true", st
		})
		dlKillExtproc(t, pod)
		killed := time.Now()
		dlKubectl(t, "-n", dlNS, "exec", dlPod, "-c", "c", "--", "touch", flag)
		wg.Wait()
		if !strings.Contains(held, `"responses": [{"status": `) || strings.Contains(held, `"status": 0`) || strings.Contains(held, `"status": 403`) {
			t.Errorf("held connection: %v", held)
		}
		down := dlKubectl(t, "-n", dlInstallNS, "get", "pod", pod, "-o", `jsonpath={.status.containerStatuses[?(@.name=="extproc")].state}`)
		t.Logf("extproc %s when the connection closed: %s", pod, down)
		var conn []map[string]any
		dlEventually(t, 3*time.Minute, "the held connection's one connection event", func() (bool, string) {
			conn = nil
			// The current container only: it started after the kill.
			logs, _ := dlTry("-n", dlInstallNS, "logs", pod, "-c", "extproc")
			for _, l := range strings.Split(logs, "\n") {
				var m map[string]any
				if json.Unmarshal([]byte(l), &m) == nil && m["msg"] == "boxe.decision" && m["stage"] == "connection" && m["tunnel_id"] == tunnel {
					conn = append(conn, m)
				}
			}
			return len(conn) >= 1, fmt.Sprint(len(conn))
		})
		time.Sleep(3 * time.Second)
		if len(conn) != 1 {
			t.Fatalf("%d connection events for tunnel %s", len(conn), tunnel)
		}
		ev := conn[0]
		if ev["decision"] != "allow" || ev["verdict"] != "Inspect" || dlStr(ev, "rule.host") != "example.com" || dlStr(ev, "sandbox.pod_uid") != podUID {
			t.Errorf("connection event %v", ev)
		}
		if ts, err := time.Parse(time.RFC3339Nano, dlStr(ev, "time")); err != nil || !ts.Before(killed) {
			t.Errorf("connection event time %v, want the connection's start, before %v", ev["time"], killed)
		}
		dlEventually(t, 3*time.Minute, "ext_proc ready again", func() (bool, string) {
			st := dlKubectl(t, "-n", dlInstallNS, "get", "pod", pod, "-o", `jsonpath={.status.containerStatuses[?(@.name=="extproc")].ready}`)
			return st == "true", st
		})
	})
}
