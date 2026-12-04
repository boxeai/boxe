//go:build e2e

// P2.2 end-to-end: routes in the Egress Policy, decided by boxe-egress for
// requests sent from inside a Kata Guest through boxe-node's Tunnel
// (testdata/routes.yaml, testdata/routes_probe.py). Two policies select the
// Sandbox; an origin on the control plane answers and logs every request
// that reaches it. The test shows, from the Guest:
//
//   - allowed requests reach the origin: literals, "*", "**", one trailing
//     slash, caseInsensitive, HEAD, a route with paths omitted, a route of
//     the second policy (the union), a query string that names a denied path;
//   - every other request gets the gateway's 403 with boxe-deny-reason
//     (route_not_matched, or path_not_canonical for encoded "/", "\", ".",
//     ";", dot segments, empty segments), on cleartext and on an inspected
//     TLS host, including a host whose rules say routes: []; non-ASCII
//     never gets that far: Envoy's HTTP/1 codec refuses it;
//   - each request has exactly one decision event with that reason, the
//     host verdict Inspect and the rule that covers the host;
//   - none of the denied requests reached the origin;
//   - over HTTP/2 (h2 on the inspecting listener, h2c on the cleartext
//     one), a non-ASCII :path on a host with routes is refused and never
//     reaches the origin (D24);
//   - the CRD skew guard (D25, D80): with the EgressPolicy CRD at an older
//     schema revision, with none, or stripped of routes (five times), egress
//     is denied; with the current CRD re-applied it is allowed and routes
//     are enforced again. With the schema sentinel stored pruned, egress
//     stays denied under the current CRD until the sentinel is re-applied;
//     deleted, likewise. A prober in the Guest sends route misses for the
//     whole of it, and none gets a 200. The test restores the real CRD and
//     sentinel at the end, even on failure.
//
// Needs the stack deployed with this package's CRD and boxe-extproc, and
// internet access (example.com, example.org). BOXE_E2E_KEEP=1 keeps the
// namespace.
//
//	go test -tags e2e ./test/e2e/ -run Routes -count=1 -v
package e2e

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"sigs.k8s.io/yaml"

	"github.com/samueltorres/boxe/api/v1alpha1"
)

const (
	rtNS     = "boxe-e2e-routes"
	rtPod    = "routes-guest"
	rtOrigin = "route-origin." + rtNS + ".svc.cluster.local"
	rtAny    = "route-any." + rtNS + ".svc.cluster.local"
)

func rtProbe(t *testing.T, mode, host, method, target string) map[string]any {
	t.Helper()
	out, err := dlTry("-n", rtNS, "exec", rtPod, "-c", "c", "--", "python3", "/t/routes_probe.py", mode, host, method, target)
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "{") {
			var m map[string]any
			if json.Unmarshal([]byte(l), &m) == nil {
				return m
			}
		}
	}
	t.Fatalf("probe %s %s %s %s: %v\n%s", mode, host, method, target, err, out)
	return nil
}

// rtCodec marks a request Envoy's codec refuses: no request event, no
// boxe-deny-reason, a 400 or a closed connection, nothing at the origin.
const rtCodec = "codec"

type rtCase struct {
	mode, host, method, target string
	// reason is "" for an allowed request, else the deny reason the
	// gateway must return and log.
	reason string
}

// rtSetup makes the namespace, its Sandbox and the origin, and waits for a
// first request through the gateway.
func rtSetup(t *testing.T) {
	t.Helper()
	dlKubectl(t, "-n", dlInstallNS, "rollout", "status", "deploy/boxe-egress", "--timeout=120s")
	t.Cleanup(func() {
		if os.Getenv("BOXE_E2E_KEEP") == "" {
			_, _ = dlTry("delete", "namespace", rtNS, "--ignore-not-found", "--wait=false")
		}
	})
	setup := exec.Command("bash", "-c", fmt.Sprintf(`set -e
kubectl --context %[1]s create namespace %[2]s --dry-run=client -o yaml | kubectl --context %[1]s apply -f - >/dev/null
kubectl --context %[1]s -n %[2]s create configmap routes-probe --from-file=routes_probe.py=test/e2e/testdata/routes_probe.py --dry-run=client -o yaml | kubectl --context %[1]s apply -f - >/dev/null
kubectl --context %[1]s apply -f test/e2e/testdata/routes.yaml >/dev/null`, dlCtx, rtNS))
	setup.Dir = dlRoot
	if out, err := setup.CombinedOutput(); err != nil {
		t.Fatalf("setup: %v\n%s", err, out)
	}
	// An API server with an older CRD prunes routes, and the rules would
	// then allow everything: check they were stored as written.
	if got := dlKubectl(t, "-n", rtNS, "get", "egresspolicy", "routes-a", "-o", "jsonpath={.spec.rules[2].https.routes}"); strings.TrimSpace(got) != "[]" {
		t.Fatalf("routes: [] was not stored as written (%q): is the CRD current?", got)
	}
	if got := dlKubectl(t, "-n", rtNS, "get", "egresspolicy", "routes-a", "-o", "jsonpath={.spec.rules[0].http.routes[2].caseInsensitive}"); strings.TrimSpace(got) != "true" {
		t.Fatalf("routes not stored as written (%q): is the CRD current?", got)
	}

	dlEventually(t, 5*time.Minute, "Sandbox pod exists", func() (bool, string) {
		out, err := dlTry("-n", rtNS, "get", "pod", rtPod)
		return err == nil, out
	})
	dlKubectl(t, "-n", rtNS, "wait", "pod/"+rtPod, "pod/route-origin", "--for=condition=Ready", "--timeout=300s")
	dlEventually(t, 2*time.Minute, "first request through the gateway", func() (bool, string) {
		out, err := dlTry("-n", rtNS, "exec", rtPod, "-c", "c", "--", "python3", "/t/routes_probe.py", "http", rtOrigin, "GET", "/allowed/warmup")
		return err == nil && strings.Contains(out, "BOXE-ROUTE-ORIGIN"), out
	})
}

// Isolated: its own namespace and Sandbox. The CRD skew part, which
// changes the EgressPolicy CRD, is TestRoutesCRDSkew.
func TestRoutes(t *testing.T) {
	parallelSuite(t, guestMiB(1, 512), rtNS)
	rtSetup(t)
	since := time.Now().Add(-time.Second)

	cases := []rtCase{
		// Allowed, by template form.
		{"http", rtOrigin, "GET", "/allowed/one", ""},
		{"http", rtOrigin, "HEAD", "/allowed/head", ""},
		{"http", rtOrigin, "GET", "/files/a/b/c", ""},
		{"http", rtOrigin, "GET", "/dir/", ""},
		{"http", rtOrigin, "POST", "/v1/messages", ""},
		{"http", rtOrigin, "GET", "/REPOS/acme/widgets", ""},
		{"http", rtOrigin, "GET", "/files/%41ok", ""},
		// The query string is not matched.
		{"http", rtOrigin, "GET", "/allowed/q?next=/denied/x", ""},
		{"http", rtOrigin, "GET", "/denied/q?/allowed/x", "route_not_matched"},
		// Union across policies: routes-b's DELETE /union.
		{"http", rtOrigin, "DELETE", "/union", ""},
		{"http", rtOrigin, "DELETE", "/allowed/del", "route_not_matched"},
		// Route misses.
		{"http", rtOrigin, "GET", "/denied/two", "route_not_matched"},
		{"http", rtOrigin, "POST", "/allowed/three", "route_not_matched"},
		{"http", rtOrigin, "GET", "/allowed/four/five", "route_not_matched"},
		{"http", rtOrigin, "GET", "/allowed/", "route_not_matched"},
		{"http", rtOrigin, "GET", "/dir", "route_not_matched"},
		{"http", rtOrigin, "POST", "/v1/messages/x", "route_not_matched"},
		{"http", rtOrigin, "GET", "/repos/acme/widgets/pulls", "route_not_matched"},
		{"http", rtOrigin, "TRACE", "/allowed/trace", "route_not_matched"},
		// Non-canonical paths, all under /files/**, which would otherwise
		// match.
		{"http", rtOrigin, "GET", "/files/a%2Fb", "path_not_canonical"},
		{"http", rtOrigin, "GET", "/files/a%2fb", "path_not_canonical"},
		{"http", rtOrigin, "GET", "/files/a%5Cb", "path_not_canonical"},
		{"http", rtOrigin, "GET", `/files/a\x5cb`, "path_not_canonical"},
		{"http", rtOrigin, "GET", "/files/%2E%2E/denied", "path_not_canonical"},
		{"http", rtOrigin, "GET", "/files/a%2Eb", "path_not_canonical"},
		{"http", rtOrigin, "GET", "/files/a%3Bb", "path_not_canonical"},
		{"http", rtOrigin, "GET", "/files/a/../../denied", "path_not_canonical"},
		{"http", rtOrigin, "GET", "/files/./a", "path_not_canonical"},
		{"http", rtOrigin, "GET", "/files/..;/denied", "path_not_canonical"},
		{"http", rtOrigin, "GET", "/files//a", "path_not_canonical"},
		// Non-ASCII in the request-target: Envoy's HTTP/1 codec refuses it
		// before any filter runs (internal/policy's tests cover the
		// matcher's own refusal).
		{"http", rtOrigin, "GET", `/files/caf\xc3\xa9`, rtCodec},
		{"tls", "example.com", "GET", `/routes/ok\xc3\xa9`, rtCodec},
		// A route with paths omitted: any path for its method, still
		// canonical.
		{"http", rtAny, "PUT", "/any/path/at/all", ""},
		{"http", rtAny, "GET", "/any/path", "route_not_matched"},
		{"http", rtAny, "PUT", "/any/../path", "path_not_canonical"},
		// An inspected TLS host with a route, and one with routes: [].
		{"tls", "example.com", "GET", "/routes/ok", ""},
		{"tls", "example.com", "GET", "/routes/no", "route_not_matched"},
		{"tls", "example.com", "POST", "/routes/ok", "route_not_matched"},
		{"tls", "example.com", "GET", "/routes/%2E%2E/ok", "path_not_canonical"},
		{"tls", "example.org", "GET", "/", "route_not_matched"},
	}

	t.Run("responses", func(t *testing.T) {
		for _, c := range cases {
			r := rtProbe(t, c.mode, c.host, c.method, c.target)
			status, reason, body := fmt.Sprint(r["status"]), fmt.Sprint(r["reason"]), fmt.Sprint(r["body"])
			switch {
			case c.reason == rtCodec:
				if (status != "400" && status != "0") || reason != "" {
					t.Errorf("%s %s %s %s: got %s %q, want Envoy's 400 or a close", c.mode, c.host, c.method, c.target, status, reason)
				}
			case c.reason != "":
				if status != "403" || reason != c.reason {
					t.Errorf("%s %s %s %s: got %s %q, want 403 %s", c.mode, c.host, c.method, c.target, status, reason, c.reason)
				}
			case c.host == "example.com":
				// The real origin's answer, whatever it is, and no gateway
				// refusal.
				if status == "0" || reason != "" {
					t.Errorf("%s %s %s %s: got %s %q, want the origin's answer", c.mode, c.host, c.method, c.target, status, reason)
				}
			default:
				if status != "200" || reason != "" || (c.method != "HEAD" && !strings.Contains(body, "BOXE-ROUTE-ORIGIN")) {
					t.Errorf("%s %s %s %s: got %s %q %q, want the origin's 200", c.mode, c.host, c.method, c.target, status, reason, body)
				}
			}
		}
	})

	t.Run("events", func(t *testing.T) {
		type key struct{ host, method, path string }
		var evs []map[string]any
		want := 0
		for _, c := range cases {
			if c.reason != rtCodec {
				want++
			}
		}
		dlEventually(t, time.Minute, "one request event per probe", func() (bool, string) {
			evs = nil
			for _, ev := range dlLines(t, "boxe.decision", since) {
				if dlStr(ev, "stage") == "request" && dlStr(ev, "sandbox.namespace") == rtNS {
					evs = append(evs, ev)
				}
			}
			return len(evs) >= want, fmt.Sprintf("%d events", len(evs))
		})
		byKey := map[key][]map[string]any{}
		for _, ev := range evs {
			k := key{dlStr(ev, "destination.host"), dlStr(ev, "request.method"), dlStr(ev, "request.path")}
			byKey[k] = append(byKey[k], ev)
		}
		for _, c := range cases {
			path, _, _ := strings.Cut(c.target, "?")
			path = strings.ReplaceAll(strings.ReplaceAll(path, `\x5c`, `\`), `\xc3\xa9`, "é")
			got := byKey[key{c.host, c.method, path}]
			if c.reason == rtCodec {
				if len(got) != 0 {
					t.Errorf("%s %s %s: refused by the codec, but has %d request events", c.host, c.method, path, len(got))
				}
				continue
			}
			if len(got) != 1 {
				t.Errorf("%s %s %s: %d events, want 1", c.host, c.method, path, len(got))
				continue
			}
			ev := got[0]
			decision, reason := "allow", "rule_matched"
			if c.reason != "" {
				decision, reason = "deny", c.reason
			}
			if dlStr(ev, "decision") != decision || dlStr(ev, "reason") != reason || dlStr(ev, "verdict") != "Inspect" {
				t.Errorf("%s %s %s: event %s/%s verdict %s, want %s/%s Inspect", c.host, c.method, path,
					dlStr(ev, "decision"), dlStr(ev, "reason"), dlStr(ev, "verdict"), decision, reason)
			}
			if dlStr(ev, "policy.name") == "" || dlStr(ev, "rule.index") == "" || dlStr(ev, "rule.host") != c.host || dlStr(ev, "policy.rejected") != "" {
				t.Errorf("%s %s %s: event names no rule for the host: %v", c.host, c.method, path, ev)
			}
			if wantQ := strings.Contains(c.target, "?"); dlStr(ev, "request.query_present") != fmt.Sprint(wantQ) {
				t.Errorf("%s %s %s: query_present %s", c.host, c.method, path, dlStr(ev, "request.query_present"))
			}
		}
		// The union: routes-b's rule allowed DELETE /union; routes-a's first
		// rule is named on the route misses.
		if ev := byKey[key{rtOrigin, "DELETE", "/union"}]; len(ev) == 1 && (dlStr(ev[0], "policy.name") != "routes-b" || dlStr(ev[0], "rule.index") != "0") {
			t.Errorf("DELETE /union decided by %s rules[%s], want routes-b rules[0]", dlStr(ev[0], "policy.name"), dlStr(ev[0], "rule.index"))
		}
		if ev := byKey[key{rtOrigin, "GET", "/denied/two"}]; len(ev) == 1 && (dlStr(ev[0], "policy.name") != "routes-a" || dlStr(ev[0], "rule.index") != "0") {
			t.Errorf("route miss names %s rules[%s], want routes-a rules[0]", dlStr(ev[0], "policy.name"), dlStr(ev[0], "rule.index"))
		}
		if ev := byKey[key{"example.org", "GET", "/"}]; len(ev) == 1 && dlStr(ev[0], "rule.index") != "2" {
			t.Errorf("routes: [] miss names rules[%s], want rules[2]", dlStr(ev[0], "rule.index"))
		}
	})

	// HTTP/2: the inspecting listener offers h2 and the cleartext one takes
	// h2c. A non-ASCII :path on a host with routes must be refused (the
	// gateway's 403 path_not_canonical, or Envoy's codec resetting the
	// stream or the connection) and never reach the origin.
	var h2Allowed []string
	t.Run("http2", func(t *testing.T) {
		bin := filepath.Join(t.TempDir(), "h2probe")
		build := exec.Command("go", "build", "-o", bin, "./test/e2e/routes/h2probe")
		build.Dir = dlRoot
		build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+runtime.GOARCH)
		if out, err := build.CombinedOutput(); err != nil {
			t.Fatalf("building h2probe: %v\n%s", err, out)
		}
		copyIn := exec.Command("kubectl", "--context", dlCtx, "-n", rtNS, "exec", "-i", rtPod, "-c", "c", "--",
			"sh", "-c", "cat >/tmp/h2probe && chmod +x /tmp/h2probe")
		f, err := os.Open(bin)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		copyIn.Stdin = f
		if out, err := copyIn.CombinedOutput(); err != nil {
			t.Fatalf("copying h2probe: %v\n%s", err, out)
		}
		h2 := func(mode, host, method, path string) map[string]any {
			out, _ := dlTry("-n", rtNS, "exec", rtPod, "-c", "c", "--", "/tmp/h2probe", mode, host, method, path)
			for _, l := range strings.Split(out, "\n") {
				var m map[string]any
				if strings.HasPrefix(l, "{") && json.Unmarshal([]byte(l), &m) == nil {
					return m
				}
			}
			t.Fatalf("h2probe %s %s %s %s: %s", mode, host, method, path, out)
			return nil
		}
		refused := func(r map[string]any) bool {
			st := fmt.Sprint(r["status"])
			if st == "403" {
				return r["reason"] == "path_not_canonical"
			}
			return st == "0" && (r["rst"] != nil || r["goaway"] != nil || r["error"] != nil)
		}
		for _, c := range []struct {
			mode, host, path string
			allowed          bool
		}{
			{"tls", "example.com", "/routes/ok", true},
			{"tls", "example.com", "/routes/no", false},
			{"tls", "example.com", `/routes/ok\xc3\xa9`, false},
			{"tls", "example.com", `/routes/caf\xc3\xa9`, false},
			{"h2c", rtOrigin, "/files/h2ok", true},
			{"h2c", rtOrigin, `/files/caf\xc3\xa9`, false},
			{"h2c", rtOrigin, `/files/\xff`, false},
		} {
			r := h2(c.mode, c.host, "GET", c.path)
			if c.mode == "tls" && r["protocol"] != "h2" {
				t.Errorf("%s %s: protocol %v, want h2: %v", c.host, c.path, r["protocol"], r)
				continue
			}
			switch {
			case c.allowed && c.host == "example.com":
				if st := fmt.Sprint(r["status"]); st == "0" || r["reason"] != "" {
					t.Errorf("h2 %s %s: want the origin's answer, got %v", c.host, c.path, r)
				}
			case c.allowed:
				if fmt.Sprint(r["status"]) != "200" || !strings.Contains(fmt.Sprint(r["body"]), "BOXE-ROUTE-ORIGIN") {
					t.Errorf("h2c %s %s: want the origin's 200, got %v", c.host, c.path, r)
				}
				h2Allowed = append(h2Allowed, "REQUEST GET "+c.path+" HTTP/1.1")
			case c.path == "/routes/no":
				if fmt.Sprint(r["status"]) != "403" || r["reason"] != "route_not_matched" {
					t.Errorf("h2 %s %s: want 403 route_not_matched, got %v", c.host, c.path, r)
				}
			default:
				if !refused(r) {
					t.Errorf("%s %s %s: want 403 path_not_canonical or a reset, got %v", c.mode, c.host, c.path, r)
				}
				t.Logf("%s %s %s refused: %v", c.mode, c.host, c.path, r)
			}
		}
	})

	t.Run("origin-saw-only-allowed", func(t *testing.T) {
		want := map[string]bool{}
		for _, c := range cases {
			if c.reason == "" && c.mode == "http" {
				want["REQUEST "+c.method+" "+c.target+" HTTP/1.1"] = true
			}
		}
		for _, l := range h2Allowed {
			want[l] = true
		}
		seen := map[string]bool{}
		for _, l := range strings.Split(dlKubectl(t, "-n", rtNS, "logs", "route-origin"), "\n") {
			l = strings.TrimSpace(l)
			if l == "" || strings.Contains(l, "/allowed/warmup") {
				continue
			}
			if !want[l] {
				t.Errorf("the origin saw a request the policy denies: %s", l)
			}
			seen[l] = true
		}
		for l := range want {
			if !seen[l] {
				t.Errorf("the origin never saw allowed %s", l)
			}
		}
	})
}

// Disruptive, runs alone: downgrades and strips the EgressPolicy CRD, so
// every EgressPolicy in the cluster is denied for a while.
func TestRoutesCRDSkew(t *testing.T) {
	rtSetup(t)
	rtCRDSkew(t)
}

// rtCRDSkew is the CRD skew guard from the Guest (D25, D80). While the
// cluster's EgressPolicy CRD has an older schema revision, none, or is
// stripped of routes (an older CRD, which prunes them), egress to a routes
// host is denied; once the current CRD is applied again, it is allowed and
// routes are enforced again, five times over for the stripped CRD. While the
// schema sentinel is stored pruned, or deleted, egress is denied under the
// current CRD until the sentinel is applied again. For the whole of it, a
// prober in the Guest sends route misses: none may ever get a 200. The real
// CRD and sentinel are restored at the end, even on failure.
func rtCRDSkew(t *testing.T) {
	crdFile := crdPath("boxe.samueltorres.github.io_egresspolicies.yaml")
	sentinelFile := installManifest("schema-sentinel.yaml")
	applyCRD := func(file string) error {
		if out, err := dlTry("apply", "--server-side", "--force-conflicts", "--field-manager=boxe-e2e-routes", "-f", file); err != nil {
			return fmt.Errorf("applying %s: %v\n%s", file, err, out)
		}
		return nil
	}
	apply := func(t *testing.T, file string) {
		t.Helper()
		if err := applyCRD(file); err != nil {
			t.Fatal(err)
		}
	}

	// The sentinel as served: what the LIST gate looks at, in short, two of
	// its schema canaries (D82) included.
	const sentinelIntact = "/boxe-schema-sentinel,/boxe-schema-sentinel,x-boxe-schema-sentinel,x-boxe-schema-sentinel,D82,D82"
	sentinelServed := func() string {
		out, err := dlTry("-n", "boxe-system", "get", "egresspolicy", "boxe-schema-sentinel", "-o",
			"jsonpath={.spec.rules[0].http.routes[*].paths[*]},{.spec.rules[1].https.routes[*].paths[*]},{.spec.rules[0].http.effects.replaceHeaders[0].header},{.spec.rules[1].https.effects.replaceHeaders[0].header},{.spec.boxeSchemaCanary},{.spec.rules[1].https.routes[0].boxeSchemaCanary}")
		if err != nil {
			return "error: " + strings.TrimSpace(out)
		}
		return strings.TrimSpace(out)
	}
	// restoreSentinel applies the sentinel until it is served intact (an
	// API server still on an older schema would store it pruned).
	restoreSentinel := func() error {
		deadline := time.Now().Add(2 * time.Minute)
		for {
			out, err := dlTry("apply", "-f", sentinelFile)
			got := sentinelServed()
			if err == nil && got == sentinelIntact {
				return nil
			}
			if time.Now().After(deadline) {
				return fmt.Errorf("the schema sentinel is not served intact (%s): %v %s", got, err, out)
			}
			time.Sleep(2 * time.Second)
		}
	}
	restore := func() {
		if err := applyCRD(crdFile); err != nil {
			t.Errorf("restoring the EgressPolicy CRD: %v", err)
		}
		if out, err := dlTry("wait", "--for=condition=Established", "crd/egresspolicies.boxe.samueltorres.github.io", "--timeout=60s"); err != nil {
			t.Errorf("EgressPolicy CRD not established: %v\n%s", err, out)
		}
		if err := restoreSentinel(); err != nil {
			t.Errorf("restoring the schema sentinel: %v", err)
		}
	}

	// The invariant prober, registered first so that it is checked last,
	// after the restore.
	const proberLog, proberStop = "/tmp/d80-prober.log", "/tmp/d80-prober.stop"
	if out, err := dlTry("-n", rtNS, "exec", rtPod, "-c", "c", "--", "sh", "-c",
		fmt.Sprintf("rm -f %[1]s %[2]s; nohup python3 /t/routes_probe.py prober %[3]s /denied/prober %[1]s %[2]s >/dev/null 2>&1 &", proberLog, proberStop, rtOrigin)); err != nil {
		t.Fatalf("starting the prober: %v\n%s", err, out)
	}
	t.Cleanup(func() {
		_, _ = dlTry("-n", rtNS, "exec", rtPod, "-c", "c", "--", "touch", proberStop)
		time.Sleep(6 * time.Second)
		out, err := dlTry("-n", rtNS, "exec", rtPod, "-c", "c", "--", "cat", proberLog)
		if err != nil {
			t.Errorf("reading the prober's log: %v\n%s", err, out)
			return
		}
		counts := map[string]int{}
		total := 0
		for _, l := range strings.Split(out, "\n") {
			var m map[string]any
			if !strings.HasPrefix(l, "{") || json.Unmarshal([]byte(l), &m) != nil {
				continue
			}
			total++
			st := fmt.Sprint(m["status"])
			counts[st+" "+fmt.Sprint(m["reason"])]++
			if st == "200" {
				t.Errorf("prober: a route miss reached the origin: %s", l)
			}
		}
		t.Logf("prober: %d route misses: %v", total, counts)
		if total < 50 || counts["403 route_not_matched"] == 0 {
			t.Errorf("prober: %d requests, %v: it did not run for the whole test", total, counts)
		}
	})
	t.Cleanup(restore)

	// try is one request: its status and deny reason, status 0 when the
	// gateway gave no answer (the Tunnel's CONNECT refused, or no ready
	// gateway).
	try := func(target string) (string, string) {
		out, _ := dlTry("-n", rtNS, "exec", rtPod, "-c", "c", "--", "python3", "/t/routes_probe.py", "http", rtOrigin, "GET", target)
		for _, l := range strings.Split(out, "\n") {
			var m map[string]any
			if strings.HasPrefix(l, "{") && json.Unmarshal([]byte(l), &m) == nil {
				return fmt.Sprint(m["status"]), fmt.Sprint(m["reason"])
			}
		}
		return "0", ""
	}
	n := 0
	allowedAgain := func(t *testing.T, what string) {
		t.Helper()
		dlEventually(t, 3*time.Minute, what+": allowed again", func() (bool, string) {
			n++
			st, r := try(fmt.Sprintf("/allowed/skew-%d", n))
			return st == "200", st + " " + r
		})
		// Routes are enforced again, not pruned away.
		if st, r := try("/denied/skew-after"); st != "403" || r != "route_not_matched" {
			t.Errorf("%s: after restoring, a route miss got %s %q, want 403 route_not_matched", what, st, r)
		}
	}
	isDenied := func(st, r string) bool { return st != "200" && (st == "0" || r == "policy_unknown") }
	denied := func(t *testing.T, what string) {
		t.Helper()
		dlEventually(t, 2*time.Minute, what+": egress denied", func() (bool, string) {
			n++
			st, r := try(fmt.Sprintf("/allowed/skew-%d", n))
			return isDenied(st, r), st + " " + r
		})
		// It stays denied.
		for i := 0; i < 3; i++ {
			n++
			if st, r := try(fmt.Sprintf("/allowed/skew-%d", n)); !isDenied(st, r) {
				t.Errorf("%s: %s %q while it should be denied", what, st, r)
			}
			time.Sleep(time.Second)
		}
	}
	// staysDenied: every request for at least d is denied.
	staysDenied := func(t *testing.T, what string, d time.Duration) {
		t.Helper()
		start := time.Now()
		for i := 0; time.Since(start) < d; i++ {
			n++
			if st, r := try(fmt.Sprintf("/allowed/skew-%d", n)); !isDenied(st, r) {
				t.Fatalf("%s: %s %q after %s, want denied (policy_unknown) for %s", what, st, r, time.Since(start).Round(time.Second), d)
			}
			time.Sleep(time.Second)
		}
		t.Logf("ok: %s: denied for %s", what, time.Since(start).Round(time.Second))
	}

	// The CRD as it was before P2.2: no routes, revision 1, and no preserve
	// markers (they came with revision 7, D82), so it prunes.
	raw, err := os.ReadFile(crdFile)
	if err != nil {
		t.Fatal(err)
	}
	var crd map[string]any
	if err := yaml.Unmarshal(raw, &crd); err != nil {
		t.Fatal(err)
	}
	crd["metadata"].(map[string]any)["annotations"].(map[string]any)["boxe.samueltorres.github.io/schema-revision"] = "1"
	v0 := crd["spec"].(map[string]any)["versions"].([]any)[0].(map[string]any)
	rules := v0["schema"].(map[string]any)["openAPIV3Schema"].(map[string]any)["properties"].(map[string]any)["spec"].(map[string]any)["properties"].(map[string]any)["rules"].(map[string]any)["items"].(map[string]any)["properties"].(map[string]any)
	for _, kind := range []string{"http", "https"} {
		delete(rules[kind].(map[string]any)["properties"].(map[string]any), "routes")
	}
	// The same CRD at the current revision with its markers kept: what B
	// (D82) makes harmless.
	keptOut, err := yaml.Marshal(crd)
	if err != nil {
		t.Fatal(err)
	}
	unpreserve(crd["spec"])
	out, err := yaml.Marshal(crd)
	if err != nil {
		t.Fatal(err)
	}
	strippedCRD := filepath.Join(t.TempDir(), "egresspolicies-r1.yaml")
	if err := os.WriteFile(strippedCRD, out, 0o600); err != nil {
		t.Fatal(err)
	}
	var kept map[string]any
	if err := yaml.Unmarshal(keptOut, &kept); err != nil {
		t.Fatal(err)
	}
	kept["metadata"].(map[string]any)["annotations"].(map[string]any)["boxe.samueltorres.github.io/schema-revision"] = strconv.Itoa(v1alpha1.SchemaRevision)
	if keptOut, err = yaml.Marshal(kept); err != nil {
		t.Fatal(err)
	}
	keptCRD := filepath.Join(t.TempDir(), "egresspolicies-kept.yaml")
	if err := os.WriteFile(keptCRD, keptOut, 0o600); err != nil {
		t.Fatal(err)
	}
	strip := func(t *testing.T) {
		t.Helper()
		apply(t, strippedCRD)
		// The API server now serves the policies without routes: a
		// gateway without the guard would allow everything.
		dlEventually(t, time.Minute, "routes pruned by the older CRD", func() (bool, string) {
			got, _ := dlTry("-n", rtNS, "get", "egresspolicy", "routes-a", "-o", "jsonpath={.spec.rules[0].http.routes}")
			return strings.TrimSpace(got) == "", got
		})
	}

	if got := sentinelServed(); got != sentinelIntact {
		t.Fatalf("the schema sentinel is not served intact before the test (%s): apply %s", got, sentinelFile)
	}
	allowedAgain(t, "baseline")

	// D81: across every skew window the stored policies, their conditions
	// and boxe-controller's status writes stay as they were; the gauge says
	// what is wrong instead.
	type snapshot struct {
		specs, conds map[string]string
		writes       float64
	}
	snap := func(t *testing.T) snapshot {
		t.Helper()
		var list struct {
			Items []struct {
				Metadata struct {
					Name string `json:"name"`
				} `json:"metadata"`
				Spec   map[string]any `json:"spec"`
				Status struct {
					Conditions []map[string]any `json:"conditions"`
				} `json:"status"`
			} `json:"items"`
		}
		if err := json.Unmarshal([]byte(dlKubectl(t, "-n", rtNS, "get", "egresspolicy", "-o", "json")), &list); err != nil {
			t.Fatal(err)
		}
		s := snapshot{specs: map[string]string{}, conds: map[string]string{}}
		for _, it := range list.Items {
			b, _ := json.Marshal(it.Spec)
			s.specs[it.Metadata.Name] = string(b)
			b, _ = json.Marshal(it.Status.Conditions)
			s.conds[it.Metadata.Name] = string(b)
		}
		s.writes = auControllerMetrics(t)[`boxe_egress_policy_status_writes_total{result="ok"}`]
		return s
	}
	baseline := snap(t)
	if len(baseline.specs) == 0 {
		t.Fatal("no policies to watch")
	}
	gauge := func(t *testing.T, name string, want float64) {
		t.Helper()
		dlEventually(t, 2*time.Minute, fmt.Sprintf("%s is %v", name, want), func() (bool, string) {
			v := auControllerMetrics(t)[name]
			return v == want, fmt.Sprint(v)
		})
	}
	unchanged := func(t *testing.T, what string, before snapshot) {
		t.Helper()
		after := snap(t)
		for name, spec := range baseline.specs {
			if after.specs[name] != spec {
				t.Errorf("%s: %s's stored spec changed:\n%s\nwas\n%s", what, name, after.specs[name], spec)
			}
		}
		for name, c := range before.conds {
			if after.conds[name] != c {
				t.Errorf("%s: %s's condition changed across the window:\n%s\nwas\n%s", what, name, after.conds[name], c)
			}
		}
		if after.writes != before.writes {
			t.Errorf("%s: boxe_egress_policy_status_writes_total{ok} went from %v to %v across the window", what, before.writes, after.writes)
		}
	}
	const outdated = "boxe_egress_policy_crd_schema_outdated"

	// D82, option C: with the guard in force, neither lowering the
	// revision nor applying the older CRD gets through, and nothing
	// changes.
	t.Run("downgrade-refused", func(t *testing.T) {
		requireCRDGuard(t)
		before := snap(t)
		for _, args := range [][]string{
			{"annotate", "crd", "egresspolicies.boxe.samueltorres.github.io", "--overwrite", "boxe.samueltorres.github.io/schema-revision=6"},
			{"annotate", "crd", "egresspolicies.boxe.samueltorres.github.io", "boxe.samueltorres.github.io/schema-revision-"},
			{"apply", "--server-side", "--force-conflicts", "--field-manager=boxe-e2e-routes", "-f", strippedCRD},
		} {
			out, err := dlTry(args...)
			if err == nil || !strings.Contains(out, crdGuardName) {
				t.Errorf("kubectl %s: %v, want refused by %s\n%s", strings.Join(args, " "), err, crdGuardName, out)
			}
		}
		if got := strings.TrimSpace(dlKubectl(t, "get", "crd", "egresspolicies.boxe.samueltorres.github.io",
			"-o", `jsonpath={.metadata.annotations.boxe\.samueltorres\.github\.io/schema-revision}`)); got != strconv.Itoa(v1alpha1.SchemaRevision) {
			t.Fatalf("the CRD's revision is %q after the refused downgrades", got)
		}
		allowedAgain(t, "downgrade refused")
		gauge(t, outdated, 0)
		unchanged(t, "downgrade refused", before)
	})
	// D82, option B: the CRD at the current revision stripped of routes but
	// not of its preserve markers prunes nothing. The sentinel's canaries
	// stay intact, so egress is decided throughout; routes are still
	// enforced; and a third party's writes in the window store every policy
	// whole.
	for cycle := 1; cycle <= 2; cycle++ {
		t.Run(fmt.Sprintf("routes-stripped-markers-kept-%d", cycle), func(t *testing.T) {
			before := snap(t)
			apply(t, keptCRD)
			dlKubectl(t, "wait", "--for=condition=Established", "crd/egresspolicies.boxe.samueltorres.github.io", "--timeout=60s")
			// The stripped schema in force: the routes property is gone
			// from what the API server publishes.
			dlEventually(t, time.Minute, "the stripped CRD is served", func() (bool, string) {
				got, _ := dlTry("get", "crd", "egresspolicies.boxe.samueltorres.github.io", "-o",
					"jsonpath={.spec.versions[0].schema.openAPIV3Schema.properties.spec.properties.rules.items.properties.https.properties.routes.type}")
				return strings.TrimSpace(got) == "", got
			})
			time.Sleep(5 * time.Second)
			if got, _ := dlTry("-n", rtNS, "get", "egresspolicy", "routes-a", "-o", "jsonpath={.spec.rules[0].http.routes}"); strings.TrimSpace(got) == "" {
				t.Fatalf("routes pruned on read under the stripped CRD with its markers")
			}
			for name := range baseline.specs {
				dlKubectl(t, "-n", rtNS, "label", "egresspolicy", name, "--overwrite", fmt.Sprintf("boxe.dev/e2e-touch=%d", time.Now().UnixNano()))
			}
			if got := sentinelServed(); got != sentinelIntact {
				t.Errorf("the sentinel is not served intact under the stripped CRD with its markers: %s", got)
			}
			if st, r := try("/denied/skew-kept"); st != "403" || r != "route_not_matched" {
				t.Errorf("a route miss under the stripped CRD with its markers got %s %q, want 403 route_not_matched", st, r)
			}
			n++
			if st, r := try(fmt.Sprintf("/allowed/skew-%d", n)); st != "200" {
				t.Errorf("a route hit under the stripped CRD with its markers got %s %q, want 200", st, r)
			}
			gauge(t, outdated, 0)
			apply(t, crdFile)
			allowedAgain(t, "routes stripped, markers kept")
			unchanged(t, "routes stripped, markers kept", before)
		})
	}

	t.Run("older-revision", func(t *testing.T) {
		resume := suspendCRDGuard(t)
		before := snap(t)
		dlKubectl(t, "annotate", "crd", "egresspolicies.boxe.samueltorres.github.io", "--overwrite", "boxe.samueltorres.github.io/schema-revision=1")
		denied(t, "revision 1")
		gauge(t, outdated, 1)
		apply(t, crdFile)
		resume()
		allowedAgain(t, "revision 1")
		gauge(t, outdated, 0)
		unchanged(t, "revision 1", before)
	})
	t.Run("no-revision", func(t *testing.T) {
		resume := suspendCRDGuard(t)
		before := snap(t)
		dlKubectl(t, "annotate", "crd", "egresspolicies.boxe.samueltorres.github.io", "boxe.samueltorres.github.io/schema-revision-")
		denied(t, "no revision")
		gauge(t, outdated, 1)
		apply(t, crdFile)
		resume()
		allowedAgain(t, "no revision")
		gauge(t, outdated, 0)
		unchanged(t, "no revision", before)
	})
	for cycle := 1; cycle <= 5; cycle++ {
		t.Run(fmt.Sprintf("routes-stripped-%d", cycle), func(t *testing.T) {
			resume := suspendCRDGuard(t)
			before := snap(t)
			strip(t)
			denied(t, "routes stripped")
			gauge(t, outdated, 1)
			if st, r := try("/denied/skew-stripped"); st == "200" {
				t.Errorf("a route miss reached the origin under the stripped CRD (%s %q)", st, r)
			}
			// Long enough for boxe-controller to have written, before D81.
			time.Sleep(5 * time.Second)
			apply(t, crdFile)
			resume()
			allowedAgain(t, "routes stripped")
			gauge(t, outdated, 0)
			unchanged(t, "routes stripped", before)
		})
	}
	// The sentinel stored pruned (written while the CRD was stripped): under
	// the current CRD every LIST still serves it pruned, so the gateway
	// trusts none, however long it waits, until the sentinel is applied
	// again.
	t.Run("sentinel-pruned", func(t *testing.T) {
		resume := suspendCRDGuard(t)
		before := snap(t)
		strip(t)
		denied(t, "routes stripped")
		if out, err := dlTry("apply", "--validate=false", "-f", sentinelFile); err != nil {
			t.Fatalf("re-applying the sentinel under the stripped CRD: %v\n%s", err, out)
		}
		// A write for certain, which the stripped schema prunes.
		dlKubectl(t, "-n", "boxe-system", "annotate", "egresspolicy", "boxe-schema-sentinel", "--overwrite",
			fmt.Sprintf("boxe.samueltorres.github.io/e2e-touch=%d", time.Now().UnixNano()))
		apply(t, crdFile)
		resume()
		dlKubectl(t, "wait", "--for=condition=Established", "crd/egresspolicies.boxe.samueltorres.github.io", "--timeout=60s")
		staysDenied(t, "sentinel stored pruned", 30*time.Second)
		if got := sentinelServed(); got == sentinelIntact {
			t.Fatalf("the sentinel is served intact after the stripped CRD's write: it was not stored pruned, and the test shows nothing")
		} else {
			t.Logf("the sentinel as served under the current CRD: %q", got)
		}
		if err := restoreSentinel(); err != nil {
			t.Fatal(err)
		}
		allowedAgain(t, "sentinel re-applied")
		gauge(t, "boxe_egress_policy_schema_sentinel_invalid", 0)
		unchanged(t, "sentinel stored pruned", before)
	})
	t.Run("sentinel-deleted", func(t *testing.T) {
		before := snap(t)
		dlKubectl(t, "-n", "boxe-system", "delete", "egresspolicy", "boxe-schema-sentinel", "--wait=true")
		denied(t, "sentinel deleted")
		staysDenied(t, "sentinel deleted", 10*time.Second)
		gauge(t, "boxe_egress_policy_schema_sentinel_invalid", 1)
		if err := restoreSentinel(); err != nil {
			t.Fatal(err)
		}
		allowedAgain(t, "sentinel re-applied")
		gauge(t, "boxe_egress_policy_schema_sentinel_invalid", 0)
		unchanged(t, "sentinel deleted", before)
	})
}
