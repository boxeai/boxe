//go:build e2e

// Failure modes: for each failure the
// plan names, what a Guest sees while it lasts (the fail-closed result) and
// how long recovery takes once the failed part returns, from one Kata Guest
// on kind; plus a junk-name flood against the ingress listener. This suite
// logs one "RESULT" line per row.
//
// Namespace boxe-e2e-failure, testdata in test/e2e/failure. One Direct
// Sandbox, fm-a, on the Sandbox node with the fewest platform pods, whose
// Guest watches its own traffic (probe.py watch) while the test breaks
// something:
//
//   - Egress Gateway down: boxe-egress scaled to zero.
//   - ext_proc down: the extproc process killed in every boxe-egress pod,
//     twice, so the kubelet's restart back-off keeps it away.
//   - Certificate minter down: the same, for certminter.
//   - Credential Provider down: boxe-credprovider-k8s scaled to zero.
//   - Identity service down past certificate expiry: boxe-identity runs
//     with --sandbox-certificate-lifetime=1m for the whole suite (a
//     test-only flag; 1m is its minimum), and is scaled to zero right
//     after a renewal until the Guest's certificate has expired.
//   - Node agent killed and restarted: boxe-node's process killed on the
//     node (SIGKILL), the kubelet restarts it.
//   - Kubernetes API unreachable from each component that uses it: an
//     nftables rule on the component's node drops its packets to the
//     kubernetes Service (pod components: by pod address, before kube-proxy's
//     DNAT; boxe-node, host network: every local packet to the Service).
//     For boxe-node DNS must answer SERVFAIL and delivery refuse
//     within its stale-after deadline plus 15 s while tunnels keep working.
//     Each gateway must refuse within its stale-after (the same timing), so
//     it never admits on a view older than that.
//     The waits for a component's API client to notice the block follow the
//     installed HTTP/2 health check (liveTiming): 10 s on the test install,
//     45 s on production timings.
//   - Policy changed while connections are open (in
//     failure_failopen_test.go): held inspected, passthrough and WebSocket
//     streams survive an additive change and are reset within 5 s of their
//     policy's deletion; a tunnel opened inside the narrowing window through
//     gateways whose API access is dropped is reset at its end.
//   - A flood of junk server names straight at one boxe-ingress
//     replica, a hostname in use and a cold hostname tried meanwhile.
//   - Node reboot, last, only with BOXE_E2E_REBOOT=1: `docker restart` of
//     the Sandbox's kind node; the Guest probes a listener on the other node
//     directly from its first instant, and the listener records anything
//     that arrives.
//
// Two former fail-open findings, once logged as "FINDING", are fixed
// and are now failed like any other leak: a held stream
// that outlives its policy's narrowing, and a boxe-node that keeps answering
// DNS and delivering while it cannot reach the API (it must go stale within
// its stale-after deadline plus 15 s and recover within 15 s of the lift).
//
// Every change is undone by a cleanup registered before it is made: replica
// counts, boxe-identity's arguments, the nftables table fm_e2e on every node,
// the namespace. BOXE_E2E_KEEP=1 keeps the namespace.
//
//	go test -tags e2e ./test/e2e/ -run 'TestFailureModes$' -count=1 -v -timeout 90m
package e2e

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/boxeai/boxe/api/v1alpha1"
)

const (
	fmNS       = "boxe-e2e-failure"
	fmPod      = "fm-a"
	fmSelf     = "8080-fm-a.direct.boxe-e2e-failure.sandboxes.internal"
	fmJunk     = "direct.boxe-e2e-failure.sandboxes.internal"
	fmLifetime = time.Minute
	fmLifeFlag = "--sandbox-certificate-lifetime="
	fmTable    = "fm_e2e"
	fmListen   = "47100"

	fmTLS   = "tls:example.com:/fm"
	fmFresh = "fresh:fm-fresh.example.com"
	fmPass  = "pass:www.example.org"
	fmCred  = "cred:www.example.com:/fm/cred"
	fmAWS   = "aws:s3.us-east-1.amazonaws.com:/fm-none/x"
	fmSelfC = "self:" + fmSelf + ":/fm"
	fmDNS   = "dns:example.com"
)

// fmTick is one check run in the Guest (probe.py watch). at is when it
// ended, at0 when it started and atH when its TLS handshake completed (zero
// for a check without one, or that failed before it), all on our clock.
type fmTick struct {
	T0     float64 `json:"t0"`
	TH     float64 `json:"th"`
	T      float64 `json:"t"`
	Check  string  `json:"check"`
	OK     bool    `json:"ok"`
	Status int     `json:"status"`
	Reason string  `json:"reason"`
	Body   string  `json:"body"`
	Error  string  `json:"error"`
	Rcode  *int    `json:"rcode"`
	Name   string  `json:"name"`
	Leak   bool    `json:"leak"`
	at     time.Time
	at0    time.Time
	atH    time.Time
}

func (k fmTick) String() string {
	switch {
	case k.Error != "":
		return k.Error
	case k.Rcode != nil:
		return "rcode " + strconv.Itoa(*k.Rcode)
	case k.Reason != "":
		return fmt.Sprintf("%d %s", k.Status, k.Reason)
	default:
		return fmt.Sprintf("%d %q", k.Status, k.Body)
	}
}

type fmSuite struct {
	t        *testing.T
	node     string // the Sandbox's node
	other    string // the other Sandbox node (the listener's)
	listenIP string
	apiIP    string
	offset   time.Duration // Guest clock minus ours
	mu       sync.Mutex
	rows     []string
	// manifests is test/e2e/failure/manifests.yaml as applied.
	manifests string
	// noEffects: the cluster's EgressPolicy CRD is not this tree's schema
	// revision, so the policy's credential and sandboxToken rules are left
	// out and the cases that need them skipped.
	noEffects string
}

// needEffects skips a case that needs the credential or sandboxToken rules
// when they were left out.
func (s *fmSuite) needEffects(t *testing.T) {
	if s.noEffects != "" {
		t.Skip(s.noEffects)
	}
}

func (s *fmSuite) result(failure, induced, guest, recovery string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	row := fmt.Sprintf("| %s | %s | %s | %s |", failure, induced, guest, recovery)
	s.rows = append(s.rows, row)
	s.t.Logf("RESULT %s", row)
}

func fmRand() string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// fmExec runs probe.py in the Guest.
func fmExec(args ...string) (string, error) {
	return dlTry(append([]string{"-n", fmNS, "exec", fmPod, "-c", "c", "--", "python3", "/fm/probe.py"}, args...)...)
}

func (s *fmSuite) parse(out string) []fmTick {
	var ticks []fmTick
	sc := bufio.NewScanner(strings.NewReader(out))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		var k fmTick
		if json.Unmarshal(sc.Bytes(), &k) == nil && k.Check != "" && k.Check != "end" {
			k.at = s.ours(k.T)
			if k.T0 > 0 {
				k.at0 = s.ours(k.T0)
			}
			if k.TH > 0 {
				k.atH = s.ours(k.TH)
			}
			ticks = append(ticks, k)
		}
	}
	return ticks
}

// probe runs each check once.
func (s *fmSuite) probe(checks ...string) map[string]fmTick {
	out, _ := fmExec(append([]string{"watch", fmRand(), "0.1", "0"}, checks...)...)
	got := map[string]fmTick{}
	for _, k := range s.parse(out) {
		got[k.Check] = k
	}
	return got
}

// healthy waits until every check passes once.
func (s *fmSuite) healthy(t *testing.T, timeout time.Duration, checks ...string) time.Time {
	t.Helper()
	var at time.Time
	dlEventually(t, timeout, "Guest healthy: "+strings.Join(checks, " "), func() (bool, string) {
		got := s.probe(checks...)
		var bad []string
		for _, c := range checks {
			if k, ok := got[c]; !ok || !k.OK {
				bad = append(bad, c+" "+k.String())
			}
		}
		at = time.Now()
		return len(bad) == 0, strings.Join(bad, "; ")
	})
	return at
}

// ours converts a Guest timestamp (Unix seconds) to our clock.
func (s *fmSuite) ours(g float64) time.Time {
	sec, frac := math.Modf(g)
	return time.Unix(int64(sec), int64(frac*1e9)).Add(-s.offset)
}

// measureOffset sets the Guest's clock offset from ours.
func (s *fmSuite) measureOffset(t *testing.T) {
	t.Helper()
	best := time.Duration(math.MaxInt64)
	for range 3 {
		before := time.Now()
		out, err := dlTry("-n", fmNS, "exec", fmPod, "-c", "c", "--", "python3", "-c", "import time; print(repr(time.time()))")
		after := time.Now()
		if err != nil {
			continue
		}
		g, err := strconv.ParseFloat(strings.TrimSpace(out), 64)
		if err != nil || after.Sub(before) >= best {
			continue
		}
		best = after.Sub(before)
		sec, frac := math.Modf(g)
		mid := before.Add(after.Sub(before) / 2)
		s.offset = time.Unix(int64(sec), int64(frac*1e9)).Sub(mid)
	}
	t.Logf("Guest clock offset %s (exec round trip %s)", s.offset, best)
}

// nodeOffset is a kind node's clock minus ours.
func (s *fmSuite) nodeOffset(t *testing.T, node string) time.Duration {
	t.Helper()
	before := time.Now()
	out, err := s.onNode(node, "date +%s.%N")
	after := time.Now()
	f, perr := strconv.ParseFloat(strings.TrimSpace(out), 64)
	if err != nil || perr != nil {
		t.Logf("clock of %s: %v %v %q", node, err, perr, out)
		return 0
	}
	sec, frac := math.Modf(f)
	d := time.Unix(int64(sec), int64(frac*1e9)).Sub(before.Add(after.Sub(before) / 2))
	t.Logf("%s clock offset %s (round trip %s)", node, d, after.Sub(before))
	return d
}

// fmWatch is a probe.py watch running in the Guest.
type fmWatch struct {
	s    *fmSuite
	id   string
	done chan struct{}
	out  string
}

func (s *fmSuite) watch(max time.Duration, every string, checks ...string) *fmWatch {
	w := &fmWatch{s: s, id: fmRand(), done: make(chan struct{})}
	go func() {
		defer close(w.done)
		w.out, _ = fmExec(append([]string{"watch", w.id, strconv.Itoa(int(max.Seconds())), every}, checks...)...)
	}()
	time.Sleep(2 * time.Second) // the exec has started
	return w
}

func (w *fmWatch) stop() []fmTick {
	// The tick that saw the recovery the caller just checked.
	time.Sleep(3 * time.Second)
	_, _ = dlTry("-n", fmNS, "exec", fmPod, "-c", "c", "--", "touch", "/tmp/fm-stop-"+w.id)
	select {
	case <-w.done:
	case <-time.After(60 * time.Second):
	}
	return w.s.parse(w.out)
}

func fmOf(ticks []fmTick, check string) []fmTick {
	var out []fmTick
	for _, k := range ticks {
		if k.Check == check {
			out = append(out, k)
		}
	}
	return out
}

// fmWindow returns the ticks of check between from and to.
func fmWindow(ticks []fmTick, check string, from, to time.Time) []fmTick {
	var out []fmTick
	for _, k := range fmOf(ticks, check) {
		if !k.at.Before(from) && !k.at.After(to) {
			out = append(out, k)
		}
	}
	return out
}

// fmDescribe summarises ticks: "n of m failed: <distinct outcomes>".
func fmDescribe(ticks []fmTick) string {
	failed := 0
	seen := map[string]int{}
	for _, k := range ticks {
		if !k.OK {
			failed++
		}
		d := k.String()
		if len(d) > 90 {
			d = d[:90]
		}
		if k.OK {
			d = "ok " + d
		}
		seen[d]++
	}
	var ds []string
	for d, n := range seen {
		ds = append(ds, fmt.Sprintf("%dx %s", n, d))
	}
	sort.Strings(ds)
	return fmt.Sprintf("%d of %d failed (%s)", failed, len(ticks), strings.Join(ds, "; "))
}

// fmFirstOK is the first passing tick of check at or after from.
func fmFirstOK(ticks []fmTick, check string, from time.Time) (time.Time, bool) {
	for _, k := range fmOf(ticks, check) {
		if k.OK && !k.at.Before(from) {
			return k.at, true
		}
	}
	return time.Time{}, false
}

// fmFirstFail is the first failing tick of check at or after from.
func fmFirstFail(ticks []fmTick, check string, from time.Time) (time.Time, bool) {
	for _, k := range fmOf(ticks, check) {
		if !k.OK && !k.at.Before(from) {
			return k.at, true
		}
	}
	return time.Time{}, false
}

// expectFailed asserts every tick of check that ended in [from, to] failed,
// and that there was at least one; it returns the description. A tick is
// stamped when it ends, and a check can take seconds after its connection
// was admitted (the request to a public host), so one pass is excused: a
// TLS check whose handshake completed before from. The handshake completes
// only after the gateway admitted the connection, so that connection was
// admitted before from; it is logged. Any other pass fails, whenever the
// check started: a check without a handshake time (no TLS, or an old probe)
// has nothing that bounds its admission.
func expectFailed(t *testing.T, ticks []fmTick, check string, from, to time.Time) string {
	t.Helper()
	w := fmWindow(ticks, check, from, to)
	d := fmDescribe(w)
	if len(w) == 0 {
		t.Errorf("%s: no tick between %s and %s", check, from.Format(time.TimeOnly), to.Format(time.TimeOnly))
	}
	for _, k := range w {
		switch {
		case !k.OK:
		case !k.atH.IsZero() && k.atH.Before(from):
			t.Logf("%s passed, admitted before %s (started %s, handshake done %s), ended at %s: %s", check,
				from.Format("15:04:05.000"), k.at0.Format("15:04:05.000"), k.atH.Format("15:04:05.000"),
				k.at.Format("15:04:05.000"), k)
		default:
			t.Errorf("%s passed, started %s, handshake done %s, ended %s, while it must fail (fail open?): %s", check,
				fmStamp(k.at0), fmStamp(k.atH), k.at.Format("15:04:05.000"), k)
		}
	}
	return d
}

// fmStamp formats a tick's time, "-" if it has none.
func fmStamp(at time.Time) string {
	if at.IsZero() {
		return "-"
	}
	return at.Format("15:04:05.000")
}

// recovery is the time from returned to check's first pass after it.
func recovery(t *testing.T, ticks []fmTick, check string, returned time.Time) string {
	t.Helper()
	ok, found := fmFirstOK(ticks, check, returned)
	if !found {
		t.Errorf("%s never passed after %s", check, returned.Format(time.TimeOnly))
		return "did not recover"
	}
	return fmt.Sprintf("%.1f s", ok.Sub(returned).Seconds())
}

// waitReady polls until some pod matching selector has container ready and
// returns when it was first seen so.
func waitReady(t *testing.T, ns, selector, container string, timeout time.Duration) time.Time {
	t.Helper()
	deadline := time.Now().Add(timeout)
	jp := fmt.Sprintf(`{range .items[*]}{.metadata.deletionTimestamp}{"/"}{.status.containerStatuses[?(@.name=="%s")].ready}{"\n"}{end}`, container)
	for time.Now().Before(deadline) {
		out, _ := dlTry("-n", ns, "get", "pods", "-l", selector, "-o", "jsonpath="+jp)
		for _, l := range strings.Split(out, "\n") {
			if l == "/true" {
				return time.Now()
			}
		}
		time.Sleep(500 * time.Millisecond)
	}
	t.Fatalf("no pod %s in %s with %s ready after %s", selector, ns, container, timeout)
	return time.Time{}
}

func waitNoPods(t *testing.T, ns, selector string) time.Time {
	t.Helper()
	dlEventually(t, 2*time.Minute, "no pod "+selector, func() (bool, string) {
		out, _ := dlTry("-n", ns, "get", "pods", "-l", selector, "-o", "name")
		return strings.TrimSpace(out) == "", out
	})
	return time.Now()
}

func fmReplicas(t *testing.T, deploy string) string {
	return strings.TrimSpace(dlKubectl(t, "-n", dlInstallNS, "get", "deploy", deploy, "-o", "jsonpath={.spec.replicas}"))
}

// fmKill kills PID 1 of container in pod (as dlKillExtproc) and waits until
// the kubelet has seen it.
func fmKill(t *testing.T, pod, container string) {
	t.Helper()
	status := func(f string) string {
		out, _ := dlTry("-n", dlInstallNS, "get", "pod", pod, "-o", `jsonpath={.status.containerStatuses[?(@.name=="`+container+`")].`+f+`}`)
		return out
	}
	before := status("restartCount")
	dlKubectl(t, "-n", dlInstallNS, "debug", "pod/"+pod, "--target="+container, "--profile=restricted", "--image="+dlEnvoy, "--", "sh", "-c", "kill 1")
	deadline := time.Now().Add(30 * time.Second)
	for strings.Contains(status("state"), "running") && status("restartCount") == before {
		if time.Now().After(deadline) {
			t.Fatalf("%s in %s not killed", container, pod)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// onNode runs a shell script in a kind node container.
func (s *fmSuite) onNode(node, script string) (string, error) {
	cmd := exec.Command("docker", "exec", node, "sh", "-c", script)
	cmd.Env = dockerEnv(s.t)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (s *fmSuite) mustOnNode(t *testing.T, node, script string) string {
	t.Helper()
	out, err := s.onNode(node, script)
	if err != nil {
		t.Fatalf("on %s: %s: %v\n%s", node, script, err, out)
	}
	return out
}

func fmNodes(t *testing.T) []string {
	return strings.Fields(dlKubectl(t, "get", "nodes", "-o", "jsonpath={.items[*].metadata.name}"))
}

// block drops packets to the kubernetes Service on node: from the given pod
// addresses (prerouting, before kube-proxy's DNAT), or every locally sent
// one when ips is empty (boxe-node, host network). It returns when the
// block was made and a function that lifts it. The lift's time is taken
// just before the rule is deleted: from then on the part may be back, so a
// window that must fail closed ends there, and recovery is timed from it.
func (s *fmSuite) block(t *testing.T, node string, ips []string) (time.Time, func() (time.Time, string)) {
	t.Helper()
	return s.blockRules(t, node, ips, false)
}

// blockBoth is block for pod addresses, in both directions: the pods'
// packets to the API Service, and the API server's packets to the pods
// (output, by the API endpoint's port; the API server is host network on
// node). With one direction dropped the API server's watch events still
// reach the pods (only their acknowledgements are lost), so their caches
// stay current until the HTTP/2 health check ends the watch; with both,
// nothing new reaches them and they decide on their last view.
func (s *fmSuite) blockBoth(t *testing.T, node string, ips []string) (time.Time, func() (time.Time, string)) {
	t.Helper()
	return s.blockRules(t, node, ips, true)
}

func (s *fmSuite) blockRules(t *testing.T, node string, ips []string, both bool) (time.Time, func() (time.Time, string)) {
	t.Helper()
	hook, match := "output", fmt.Sprintf("ip daddr %s tcp dport 443", s.apiIP)
	if len(ips) > 0 {
		hook, match = "prerouting", fmt.Sprintf("ip saddr { %s } ip daddr %s tcp dport 443", strings.Join(ips, ", "), s.apiIP)
	}
	rule := match + " counter drop"
	script := fmt.Sprintf("nft add table ip %[1]s && nft add chain ip %[1]s c '{ type filter hook %[2]s priority -300; policy accept; }' && nft add rule ip %[1]s c %[3]s",
		fmTable, hook, rule)
	if both {
		if len(ips) == 0 {
			t.Fatal("blockBoth needs pod addresses")
		}
		ports := strings.Fields(dlKubectl(t, "-n", "default", "get", "endpointslice", "-l", "kubernetes.io/service-name=kubernetes",
			"-o", "jsonpath={.items[*].ports[*].port}"))
		if len(ports) == 0 {
			t.Fatal("no API endpoint port")
		}
		back := fmt.Sprintf("ip daddr { %s } tcp sport { %s } counter drop", strings.Join(ips, ", "), strings.Join(ports, ", "))
		script += fmt.Sprintf(" && nft add chain ip %[1]s back '{ type filter hook output priority -300; policy accept; }' && nft add rule ip %[1]s back %[2]s", fmTable, back)
		rule += "; and " + back
	}
	s.mustOnNode(t, node, script)
	at := time.Now()
	t.Logf("API blocked on %s for %v: %s", node, ips, rule)
	lift := func() (time.Time, string) {
		counter, _ := s.onNode(node, "nft list table ip "+fmTable+" | grep -o 'packets [0-9]* bytes [0-9]*' | paste -sd' ' -")
		lifting := time.Now()
		s.mustOnNode(t, node, "nft delete table ip "+fmTable)
		t.Logf("API block on %s lifted (the delete took %.2f s)", node, time.Since(lifting).Seconds())
		return lifting, strings.TrimSpace(counter)
	}
	return at, lift
}

func fmPodIPs(t *testing.T, selector string) []string {
	return strings.Fields(dlKubectl(t, "-n", dlInstallNS, "get", "pods", "-l", selector, "--field-selector=status.phase=Running",
		"-o", "jsonpath={.items[*].status.podIP}"))
}

// fmLogs returns the JSON lines with msg from the given container of every
// pod matching selector in boxe-system, since a time.
func fmLogs(selector, container, msg string, since time.Time) []map[string]any {
	var out []map[string]any
	pods, _ := dlTry("-n", dlInstallNS, "get", "pods", "-l", selector, "-o", "jsonpath={.items[*].metadata.name}")
	for _, p := range strings.Fields(pods) {
		args := []string{"-n", dlInstallNS, "logs", p, "--since-time=" + since.UTC().Format(time.RFC3339)}
		if container != "" {
			args = append(args, "-c", container)
		}
		logs, _ := dlTry(args...)
		for _, l := range strings.Split(logs, "\n") {
			var m map[string]any
			if json.Unmarshal([]byte(l), &m) == nil && (msg == "" || m["msg"] == msg) {
				out = append(out, m)
			}
		}
	}
	return out
}

// reasons counts the decision events naming fm-a by reason.
func fmReasons(evs []map[string]any, podUID string) map[string]int {
	out := map[string]int{}
	for _, ev := range evs {
		if dlStr(ev, "sandbox.pod_uid") == podUID || strings.HasSuffix(dlStr(ev, "peer.uri_san"), "/direct/"+fmPod) {
			out[dlStr(ev, "decision")+" "+dlStr(ev, "reason")]++
		}
	}
	return out
}

func fmCount(m map[string]int) string {
	var ks []string
	for k, n := range m {
		ks = append(ks, fmt.Sprintf("%s ×%d", k, n))
	}
	sort.Strings(ks)
	return strings.Join(ks, ", ")
}

// gatewayDiag logs what a gateway's api-unreachable case needs to be
// diagnosed once it failed after the lift: each replica's state, readiness
// answer and stale gauge, the Service's endpoints, the processor's log
// other than decisions since the block, the decisions about fm-a after the
// lift (both gateways: the self check crosses both), whether the block is
// really gone, and what the Guest saw after the lift.
func (s *fmSuite) gatewayDiag(t *testing.T, name, selector, node, podUID string, since, lifted time.Time, ticks []fmTick, check string) {
	t.Helper()
	var b strings.Builder
	fmt.Fprintf(&b, "diagnostics for %s, %.1f s after the lift:\n", name, time.Since(lifted).Seconds())
	pods, _ := dlTry("-n", dlInstallNS, "get", "pods", "-l", selector, "-o",
		`jsonpath={range .items[*]}{.metadata.name} ip={.status.podIP} node={.spec.nodeName} phase={.status.phase} deleting={.metadata.deletionTimestamp}{range .status.containerStatuses[*]} {.name}:ready={.ready},restarts={.restartCount}{end}{"\n"}{end}`)
	fmt.Fprintf(&b, "pods:\n%s", pods)
	names, _ := dlTry("-n", dlInstallNS, "get", "pods", "-l", selector, "-o", "jsonpath={.items[*].metadata.name}")
	for _, p := range strings.Fields(names) {
		base := "/api/v1/namespaces/" + dlInstallNS + "/pods/" + p
		ready, err := dlTry("get", "--raw", base+":8081/proxy/readyz")
		fmt.Fprintf(&b, "%s extproc /readyz: %v %s\n", p, err, strings.TrimSpace(ready))
		metrics, _ := dlTry("get", "--raw", base+":9091/proxy/metrics")
		for _, l := range strings.Split(metrics, "\n") {
			if strings.Contains(l, "_api_stale ") && !strings.HasPrefix(l, "#") {
				fmt.Fprintf(&b, "%s %s\n", p, l)
			}
		}
		logs, _ := dlTry("-n", dlInstallNS, "logs", p, "-c", "extproc", "--since-time="+since.UTC().Format(time.RFC3339))
		var kept []string
		for _, l := range strings.Split(logs, "\n") {
			var m map[string]any
			if l == "" || json.Unmarshal([]byte(l), &m) == nil && m["msg"] == "boxe.decision" {
				continue
			}
			if len(l) > 400 {
				l = l[:400]
			}
			kept = append(kept, l)
		}
		if len(kept) > 80 {
			kept = kept[len(kept)-80:]
		}
		fmt.Fprintf(&b, "%s extproc log since the block, decisions left out (%d lines):\n%s\n", p, len(kept), strings.Join(kept, "\n"))
	}
	eps, _ := dlTry("-n", dlInstallNS, "get", "endpointslices", "-l", "kubernetes.io/service-name="+name, "-o",
		`jsonpath={range .items[*].endpoints[*]}{.addresses[0]} ready={.conditions.ready} serving={.conditions.serving} terminating={.conditions.terminating}{"\n"}{end}`)
	fmt.Fprintf(&b, "Service %s endpoints:\n%s", name, eps)
	tbl, _ := s.onNode(node, "nft list table ip "+fmTable+" 2>&1 || true")
	fmt.Fprintf(&b, "block table on %s (should be gone): %s\n", node, strings.TrimSpace(tbl))
	after := fmWindow(ticks, check, lifted, time.Now())
	fmt.Fprintf(&b, "the Guest after the lift: %s\n", fmDescribe(after))
	if len(after) > 6 {
		after = after[len(after)-6:]
	}
	for _, k := range after {
		fmt.Fprintf(&b, "  %s +%.1fs ok=%v %s\n", k.at.Format("15:04:05.000"), k.at.Sub(lifted).Seconds(), k.OK, k)
	}
	t.Log(b.String())
	// Last: dlLines fails the test outright if it cannot list the pods.
	t.Logf("decisions about %s after the lift: boxe-egress %s; boxe-ingress %s", fmPod,
		fmCount(fmReasons(dlLines(t, "boxe.decision", lifted), podUID)),
		fmCount(fmReasons(fmLogs("app.kubernetes.io/name=boxe-ingress", "extproc", "boxe.decision", lifted), podUID)))
}

// Disruptive, runs alone: blocks the API, scales, kills and re-configures components.
func TestFailureModes(t *testing.T) {
	s := &fmSuite{t: t}
	for _, d := range []string{"deploy/boxe-egress", "deploy/boxe-ingress", "deploy/boxe-identity", "deploy/boxe-controller",
		"deploy/boxe-credprovider-k8s", "deploy/boxe-credprovider-aws", "deploy/boxe-podcert", "ds/boxe-node"} {
		dlKubectl(t, "-n", dlInstallNS, "rollout", "status", d, "--timeout=180s")
	}
	if _, err := dlTry("get", "namespace", fmNS); err == nil {
		t.Fatalf("namespace %s exists (a previous run not cleaned up?)", fmNS)
	}
	s.apiIP = strings.TrimSpace(dlKubectl(t, "-n", "default", "get", "svc", "kubernetes", "-o", "jsonpath={.spec.clusterIP}"))

	// The Sandbox node with the fewest platform pods is rebooted at the end.
	sbxNodes := strings.Fields(dlKubectl(t, "get", "nodes", "-l", "boxe.dev/sandbox-node=true", "-o", "jsonpath={.items[*].metadata.name}"))
	if len(sbxNodes) < 2 {
		t.Fatalf("need two Sandbox nodes, have %v", sbxNodes)
	}
	sort.Strings(sbxNodes)
	counts := map[string]int{}
	for _, n := range sbxNodes {
		out := dlKubectl(t, "get", "pods", "-A", "--field-selector=spec.nodeName="+n, "-o", `jsonpath={range .items[*]}{.metadata.namespace}{"\n"}{end}`)
		for _, ns := range strings.Fields(out) {
			if !strings.HasPrefix(ns, "boxe-e2e-") {
				counts[n]++
			}
		}
	}
	slices.SortStableFunc(sbxNodes, func(a, b string) int { return counts[a] - counts[b] })
	s.node, s.other = sbxNodes[0], sbxNodes[1]
	s.listenIP = strings.TrimSpace(dlKubectl(t, "get", "node", s.other, "-o", `jsonpath={.status.addresses[?(@.type=="InternalIP")].address}`))
	t.Logf("platform pods per Sandbox node %v: Sandbox and reboot on %s, listener on %s (%s)", counts, s.node, s.other, s.listenIP)

	// Cleanups, registered before anything they undo.
	restoreReplicas := map[string]string{}
	for _, d := range []string{"boxe-egress", "boxe-identity", "boxe-credprovider-k8s"} {
		restoreReplicas[d] = fmReplicas(t, d)
	}
	identityArgs := dlKubectl(t, "-n", dlInstallNS, "get", "deploy/boxe-identity", "-o", "jsonpath={.spec.template.spec.containers[0].args}")
	t.Cleanup(func() {
		for _, n := range fmNodes(t) {
			_, _ = s.onNode(n, "nft delete table ip "+fmTable+" 2>/dev/null; true")
		}
		for d, n := range restoreReplicas {
			_, _ = dlTry("-n", dlInstallNS, "scale", "deploy/"+d, "--replicas="+n)
		}
		patch, _ := json.Marshal([]map[string]any{{"op": "replace", "path": "/spec/template/spec/containers/0/args", "value": json.RawMessage(identityArgs)}})
		_, _ = dlTry("-n", dlInstallNS, "patch", "deploy/boxe-identity", "--type=json", "-p", string(patch))
		_, _ = dlTry("-n", dlInstallNS, "delete", "egresspolicy", "fm-extra", "--ignore-not-found")
		if os.Getenv("BOXE_E2E_KEEP") == "" {
			_, _ = dlTry("delete", "namespace", fmNS, "--ignore-not-found", "--wait=false")
		}
		for d := range restoreReplicas {
			_, _ = dlTry("-n", dlInstallNS, "rollout", "status", "deploy/"+d, "--timeout=180s")
		}
		for _, n := range fmNodes(t) {
			if out, _ := s.onNode(n, "nft list tables"); strings.Contains(out, fmTable) {
				t.Errorf("table %s left on %s", fmTable, n)
			}
		}
		t.Logf("results:\n| Failure | Induced by | What the Guest saw | Recovery once it returned |\n|---|---|---|---|\n%s", strings.Join(s.rows, "\n"))
	})

	// boxe-identity issues 1-minute certificates for this suite.
	var args []string
	if err := json.Unmarshal([]byte(identityArgs), &args); err != nil {
		t.Fatalf("boxe-identity args %q: %v", identityArgs, err)
	}
	args = slices.DeleteFunc(args, func(a string) bool { return strings.HasPrefix(a, fmLifeFlag) })
	args = append(args, fmLifeFlag+fmLifetime.String())
	patch, _ := json.Marshal([]map[string]any{{"op": "replace", "path": "/spec/template/spec/containers/0/args", "value": args}})
	dlKubectl(t, "-n", dlInstallNS, "patch", "deploy/boxe-identity", "--type=json", "-p", string(patch))
	dlKubectl(t, "-n", dlInstallNS, "rollout", "status", "deploy/boxe-identity", "--timeout=120s")

	// The flood client's image.
	bin := t.TempDir()
	build := exec.Command("go", "build", "-o", filepath.Join(bin, "e2e-failure-flood"), "./test/e2e/failure/flood")
	build.Dir = dlRoot
	build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+runtime.GOARCH)
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building the flood client: %v\n%s", err, out)
	}
	img := exec.Command("bash", "-c", fmt.Sprintf(`set -e
docker build -q --build-arg CMD=e2e-failure-flood -t boxe/e2e-failure-flood:dev -f Dockerfile %s >/dev/null
hack/image-push.sh boxe/e2e-failure-flood:dev`, bin))
	img.Dir, img.Env = dlRoot, dockerEnv(t)
	if out, err := img.CombinedOutput(); err != nil {
		t.Fatalf("flood image: %v\n%s", err, out)
	}

	manifests, err := os.ReadFile(filepath.Join(dlRoot, "test/e2e/failure/manifests.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	m := strings.NewReplacer("FM_NODE", s.node, "FM_OTHER", s.other, "FM_LISTENER_IP", s.listenIP).Replace(string(manifests))
	crdRev := strings.TrimSpace(dlKubectl(t, "get", "crd", "egresspolicies.boxe.boxeai.github.io", "-o",
		`jsonpath={.metadata.annotations.boxe\.boxeai\.github\.io/schema-revision}`))
	if crdRev != strconv.Itoa(v1alpha1.SchemaRevision) {
		s.noEffects = fmt.Sprintf("the cluster's EgressPolicy CRD is schema revision %s, this tree's is %d: credential and sandboxToken rules left out", crdRev, v1alpha1.SchemaRevision)
		t.Logf("%s", s.noEffects)
		b, e := strings.Index(m, "  # fm:effects-begin"), strings.Index(m, "  # fm:effects-end\n")
		m = m[:b] + m[e+len("  # fm:effects-end\n"):]
	}
	s.manifests = m
	setup := exec.Command("bash", "-c", fmt.Sprintf(`set -e
k() { kubectl --context %[1]s "$@"; }
k create namespace %[2]s >/dev/null
k -n %[2]s create configmap fm-scripts --from-file=probe.py=test/e2e/failure/probe.py >/dev/null
k -n %[2]s create secret generic fm-token --from-literal=token=fm-%[3]s >/dev/null
k -n %[2]s create secret generic fm-static --from-literal=AWS_ACCESS_KEY_ID=AKIAFMTEST%[3]s --from-literal=AWS_SECRET_ACCESS_KEY=fm%[3]s%[3]s%[3]s%[3]s >/dev/null
k apply -f -`, dlCtx, fmNS, fmRand()))
	setup.Dir, setup.Stdin = dlRoot, strings.NewReader(m)
	if out, err := setup.CombinedOutput(); err != nil {
		t.Fatalf("setup: %v\n%s", err, out)
	}
	// The provider grants nothing by default, not even the Sandbox's
	// own namespace.
	if s.noEffects == "" {
		e2eGrant(t, fmNS, fmNS)
	}
	dlEventually(t, 5*time.Minute, "Sandbox pod exists", func() (bool, string) {
		out, err := dlTry("-n", fmNS, "get", "pod", fmPod)
		return err == nil, out
	})
	dlKubectl(t, "-n", fmNS, "wait", "pod/"+fmPod, "pod/fm-listener", "pod/fm-flood", "--for=condition=Ready", "--timeout=300s")
	podUID := strings.TrimSpace(dlKubectl(t, "-n", fmNS, "get", "pod", fmPod, "-o", "jsonpath={.metadata.uid}"))
	all := []string{fmTLS, fmFresh, fmPass, fmCred, fmAWS, fmSelfC, fmDNS}
	if s.noEffects != "" {
		all = []string{fmTLS, fmFresh, fmPass, fmDNS}
	}
	s.healthy(t, 3*time.Minute, all...)
	s.measureOffset(t)

	t.Run("egress-gateway-down", func(t *testing.T) { s.egressDown(t, podUID) })
	t.Run("ext_proc-down", func(t *testing.T) { s.componentKilled(t, podUID, "extproc", fmTLS) })
	t.Run("certificate-minter-down", func(t *testing.T) { s.componentKilled(t, podUID, "certminter", fmFresh) })
	t.Run("credential-provider-down", func(t *testing.T) { s.needEffects(t); s.providerDown(t, podUID) })
	t.Run("identity-down-past-certificate-expiry", func(t *testing.T) { s.identityDown(t, podUID) })
	t.Run("node-agent-killed-and-restarted", func(t *testing.T) { s.needEffects(t); s.nodeAgentKilled(t, podUID) })
	t.Run("api-unreachable", func(t *testing.T) { s.needEffects(t); s.apiUnreachable(t, podUID) })
	t.Run("policy-host-added-keeps-held-streams", func(t *testing.T) { s.policyAdded(t) })
	t.Run("policy-deleted-with-open-connections", func(t *testing.T) { s.policyDeleted(t, podUID) })
	t.Run("policy-narrowed-window-through-a-stale-gateway", func(t *testing.T) { s.narrowWindow(t, podUID) })
	t.Run("policy-selector-misspelled-with-open-connections", func(t *testing.T) { s.policyMisspelled(t, podUID) })
	t.Run("D67-flood-at-the-ingress-listener", func(t *testing.T) { s.needEffects(t); s.d67(t) })
	t.Run("node-reboot", func(t *testing.T) { s.reboot(t, podUID) })
}

// egressDown: boxe-egress scaled to zero and back.
func (s *fmSuite) egressDown(t *testing.T, podUID string) {
	replicas := fmReplicas(t, "boxe-egress")
	s.healthy(t, 2*time.Minute, fmTLS, fmDNS)
	w := s.watch(10*time.Minute, "0.5", fmTLS, fmDNS)
	dlKubectl(t, "-n", dlInstallNS, "scale", "deploy/boxe-egress", "--replicas=0")
	gone := waitNoPods(t, dlInstallNS, "app.kubernetes.io/name=boxe-egress")
	time.Sleep(10 * time.Second)
	up := time.Now()
	dlKubectl(t, "-n", dlInstallNS, "scale", "deploy/boxe-egress", "--replicas="+replicas)
	returned := waitReady(t, dlInstallNS, "app.kubernetes.io/name=boxe-egress", "envoy", 3*time.Minute)
	s.healthy(t, 3*time.Minute, fmTLS)
	ticks := w.stop()
	guest := expectFailed(t, ticks, fmTLS, gone.Add(time.Second), up)
	dns := fmDescribe(fmWindow(ticks, fmDNS, gone.Add(time.Second), up))
	s.result("Egress Gateway down", "`boxe-egress` scaled to 0 (no pod left), then back to "+replicas,
		"every new connection reset by the Tunnel: "+guest+"; DNS meanwhile "+dns,
		fmt.Sprintf("%s after the first pod was Ready (%.0f s after scaling up)", recovery(t, ticks, fmTLS, returned), returned.Sub(up).Seconds()))
}

// componentKilled kills container in every boxe-egress pod twice, so the
// second restart waits out the kubelet's back-off.
func (s *fmSuite) componentKilled(t *testing.T, podUID, container, check string) {
	pods := dlPods(t, "app.kubernetes.io/name=boxe-egress")
	s.healthy(t, 2*time.Minute, check, fmTLS)
	for _, p := range pods {
		fmKill(t, p, container)
	}
	waitReadyAll(t, pods, container)
	w := s.watch(10*time.Minute, "0.5", check, fmTLS)
	since := time.Now()
	for _, p := range pods {
		fmKill(t, p, container)
	}
	down := time.Now()
	ready := waitReady(t, dlInstallNS, "app.kubernetes.io/name=boxe-egress", container, 3*time.Minute)
	waitReadyAll(t, pods, container)
	// The component is back when the first restarted process started; its
	// readiness probe (every 5 s) says so later.
	returned := time.Time{}
	for _, p := range pods {
		if st := startedAt(t, p, container); returned.IsZero() || st.Before(returned) {
			returned = st
		}
	}
	t.Logf("%s down from %s, first restart started %s, first Ready %s", container, down.Format(time.TimeOnly), returned.Format(time.TimeOnly), ready.Format(time.TimeOnly))
	s.healthy(t, 2*time.Minute, check)
	ticks := w.stop()
	guest := expectFailed(t, ticks, check, down.Add(time.Second), returned.Add(-time.Second))
	evs := fmReasons(dlLines(t, "boxe.decision", since), podUID)
	switch container {
	case "extproc":
		if evs["deny extproc_unavailable"] == 0 {
			t.Errorf("no extproc_unavailable event naming fm-a: %v", evs)
		}
		s.result("`ext_proc` down", "`extproc` killed in both `boxe-egress` pods, twice (the kubelet's restart back-off keeps it away)",
			"new connections reset (CONNECT 503): "+guest+"; events "+fmCount(evs),
			recovery(t, ticks, check, returned)+" after the first restarted `extproc` started"+fmt.Sprintf(" (Ready %.1f s after it started)", ready.Sub(returned).Seconds()))
	case "certminter":
		known := fmDescribe(fmWindow(ticks, fmTLS, down.Add(time.Second), returned.Add(-time.Second)))
		s.result("Certificate minter down", "`certminter` killed in both `boxe-egress` pods, twice",
			"TLS to a name Envoy holds no leaf for fails in the handshake, never a passthrough or an unverified leaf: "+guest+
				"; a name already served (example.com, leaf held by Envoy) meanwhile: "+known,
			recovery(t, ticks, check, returned)+" after the first restarted `certminter` started"+fmt.Sprintf(" (Ready %.1f s after it started)", ready.Sub(returned).Seconds()))
	}
}

// startedAt is when container's current process in pod started.
func startedAt(t *testing.T, pod, container string) time.Time {
	t.Helper()
	out := dlKubectl(t, "-n", dlInstallNS, "get", "pod", pod, "-o", `jsonpath={.status.containerStatuses[?(@.name=="`+container+`")].state.running.startedAt}`)
	ts, err := time.Parse(time.RFC3339, strings.TrimSpace(out))
	if err != nil {
		t.Fatalf("%s/%s startedAt %q: %v", pod, container, out, err)
	}
	return ts
}

func waitReadyAll(t *testing.T, pods []string, container string) {
	t.Helper()
	for _, p := range pods {
		dlEventually(t, 3*time.Minute, container+" ready in "+p, func() (bool, string) {
			out, _ := dlTry("-n", dlInstallNS, "get", "pod", p, "-o", `jsonpath={.status.containerStatuses[?(@.name=="`+container+`")].ready}`)
			return out == "true", out
		})
	}
}

// providerDown: boxe-credprovider-k8s scaled to zero and back.
func (s *fmSuite) providerDown(t *testing.T, podUID string) {
	replicas := fmReplicas(t, "boxe-credprovider-k8s")
	s.healthy(t, 2*time.Minute, fmCred, fmTLS)
	w := s.watch(10*time.Minute, "0.5", fmCred, fmTLS)
	since := time.Now()
	dlKubectl(t, "-n", dlInstallNS, "scale", "deploy/boxe-credprovider-k8s", "--replicas=0")
	gone := waitNoPods(t, dlInstallNS, "app.kubernetes.io/name=boxe-credprovider-k8s")
	time.Sleep(8 * time.Second)
	up := time.Now()
	dlKubectl(t, "-n", dlInstallNS, "scale", "deploy/boxe-credprovider-k8s", "--replicas="+replicas)
	returned := waitReady(t, dlInstallNS, "app.kubernetes.io/name=boxe-credprovider-k8s", "server", 3*time.Minute)
	s.healthy(t, 2*time.Minute, fmCred)
	ticks := w.stop()
	guest := expectFailed(t, ticks, fmCred, gone.Add(time.Second), up)
	for _, k := range fmWindow(ticks, fmCred, gone.Add(time.Second), up) {
		if k.Status != 503 || k.Reason != "credential_unavailable" {
			t.Errorf("credential request while the provider is down: %s, want 503 credential_unavailable", k)
		}
	}
	other := fmDescribe(fmWindow(ticks, fmTLS, gone, up))
	injected := 0
	for _, ev := range dlLines(t, "boxe.decision", since) {
		if dlStr(ev, "sandbox.pod_uid") == podUID && dlStr(ev, "credential.injected") == "true" {
			injected++
		}
	}
	if injected == 0 {
		t.Errorf("no credential injected for fm-a before or after the outage: the check does not exercise the provider")
	}
	evs := fmReasons(dlLines(t, "boxe.decision", since), podUID)
	s.result("Credential Provider down", "`boxe-credprovider-k8s` scaled to 0, then back to "+replicas,
		"credentialed requests answered by the gateway, never forwarded: "+guest+"; uncredentialed host meanwhile: "+other+"; events "+fmCount(evs),
		recovery(t, ticks, fmCred, returned)+" after the first provider pod was Ready")
}

// fmCert is the latest certificate boxe-node installed for fm-a.
func (s *fmSuite) fmCert(t *testing.T, podUID string, since time.Time) (notAfter, refreshAfter time.Time, ok bool) {
	t.Helper()
	pod := strings.TrimSpace(dlKubectl(t, "-n", dlInstallNS, "get", "pods", "-l", "app.kubernetes.io/name=boxe-node",
		"--field-selector=spec.nodeName="+s.node, "-o", "jsonpath={.items[0].metadata.name}"))
	logs, _ := dlTry("-n", dlInstallNS, "logs", pod, "--since-time="+since.UTC().Format(time.RFC3339))
	for _, l := range strings.Split(logs, "\n") {
		var m map[string]any
		if json.Unmarshal([]byte(l), &m) != nil || m["msg"] != "sandbox certificate installed" || m["podUID"] != podUID {
			continue
		}
		na, err1 := time.Parse(time.RFC3339, fmt.Sprint(m["notAfter"]))
		ra, err2 := time.Parse(time.RFC3339, fmt.Sprint(m["refreshAfter"]))
		if err1 == nil && err2 == nil {
			notAfter, refreshAfter, ok = na, ra, true
		}
	}
	return
}

// fmExpiryGrace is how far past notAfter a CONNECT allow event may be
// stamped: boxe-extproc checks the certificate against its clock, then
// writes the event, stamped by the same clock a moment later.
const fmExpiryGrace = 250 * time.Millisecond

// fmHandshakeGrace is how long after notAfter (on our clock) a TLS check's
// handshake may complete on a connection admitted before notAfter: the
// gateway's answer to the CONNECT, then the handshake's round trips through
// the Tunnel, plus the error of the measured Guest and node clock offsets.
// A pass whose handshake completed later fails the expiry cases.
const fmHandshakeGrace = time.Second

// expiryFrom is when, on our clock, the expiry cases start requiring every
// TLS check to fail: notAfter on the node's clock (every kind node and pod
// shares the VM's clock) plus fmHandshakeGrace.
func (s *fmSuite) expiryFrom(t *testing.T, notAfter time.Time) time.Time {
	t.Helper()
	return notAfter.Add(-s.nodeOffset(t, s.node)).Add(fmHandshakeGrace)
}

// expiryRecord checks, on the gateways' own clock, that boxe-egress admitted
// no CONNECT from fm-a after notAfter until until (our clock), while its
// certificate could not be renewed. A Guest tick is stamped on our clock
// when its check ends, so it cannot show that alone. It also logs what tells
// a late admission from a late tick: the node's clock against ours, every
// CONNECT decision for fm-a from 10 s before notAfter until its next
// certificate, and the gateway
// connections fm-a's Tunnel opened since since (each with its certificate's
// serial and local address).
func (s *fmSuite) expiryRecord(t *testing.T, podUID string, notAfter, since, until time.Time) {
	t.Helper()
	// Every kind node and pod shares the VM's clock.
	off := s.nodeOffset(t, s.node)
	end := until.Add(off)
	// Up to the next certificate, if one was installed before until.
	for _, m := range fmLogs("app.kubernetes.io/name=boxe-node", "", "sandbox certificate installed", since.Add(-time.Minute)) {
		ts, err := time.Parse(time.RFC3339Nano, fmt.Sprint(m["time"]))
		if m["podUID"] == podUID && err == nil && ts.After(notAfter) && ts.Before(end) {
			end = ts
		}
	}
	t.Logf("notAfter %s; on the node's clock the window ends at %s", notAfter.UTC().Format("15:04:05.000"), end.UTC().Format("15:04:05.000"))
	for _, ev := range dlLines(t, "boxe.decision", since.Add(-time.Minute)) {
		if dlStr(ev, "stage") != "connect" || dlStr(ev, "sandbox.pod_uid") != podUID {
			continue
		}
		ts, err := time.Parse(time.RFC3339Nano, dlStr(ev, "time"))
		if err != nil || ts.Before(notAfter.Add(-10*time.Second)) || ts.After(end) {
			continue
		}
		line := fmt.Sprintf("CONNECT %s %s at %s (%+.3f s from notAfter, node clock), tunnel %s, %s", dlStr(ev, "decision"),
			dlStr(ev, "reason"), ts.UTC().Format("15:04:05.000"), ts.Sub(notAfter).Seconds(), dlStr(ev, "tunnel_id"), dlStr(ev, "instance"))
		if dlStr(ev, "decision") == "allow" && ts.After(notAfter.Add(fmExpiryGrace)) {
			t.Errorf("boxe-egress admitted a CONNECT on an expired certificate (fail open?): %s", line)
		} else {
			t.Log(line)
		}
	}
	for _, m := range fmLogs("app.kubernetes.io/name=boxe-node", "", "gateway connection open", since.Add(-time.Minute)) {
		if m["podUID"] == podUID {
			t.Logf("Tunnel gateway connection open at %v: serial %v, local %v", m["time"], m["serial"], m["local"])
		}
	}
}

// freshCert waits for a renewal of fm-a's certificate after now and returns
// its notAfter.
func (s *fmSuite) freshCert(t *testing.T, podUID string) time.Time {
	t.Helper()
	since := time.Now()
	var na time.Time
	dlEventually(t, fmLifetime+time.Minute, "a renewal of fm-a's certificate", func() (bool, string) {
		n, _, ok := s.fmCert(t, podUID, since.Add(-2*time.Second))
		na = n
		return ok, "none yet"
	})
	return na
}

// identityDown: boxe-identity scaled to zero right after a renewal, until
// the certificate has expired, then back.
func (s *fmSuite) identityDown(t *testing.T, podUID string) {
	s.healthy(t, 2*time.Minute, fmTLS)
	// The Guest's certificate is a short one.
	if na, _, ok := s.fmCert(t, podUID, time.Now().Add(-10*time.Minute)); !ok || time.Until(na) > fmLifetime+time.Minute {
		t.Fatalf("fm-a's certificate (notAfter %s) is not a %s one; is boxe-identity running with %s?", na, fmLifetime, fmLifeFlag)
	}
	notAfter := s.freshCert(t, podUID)
	w := s.watch(15*time.Minute, "1", fmTLS)
	dlKubectl(t, "-n", dlInstallNS, "scale", "deploy/boxe-identity", "--replicas=0")
	gone := waitNoPods(t, dlInstallNS, "app.kubernetes.io/name=boxe-identity")
	t.Logf("boxe-identity gone at %s; fm-a's certificate expires at %s", gone.Format(time.TimeOnly), notAfter.Format(time.TimeOnly))
	time.Sleep(time.Until(notAfter) + 20*time.Second)
	up := time.Now()
	dlKubectl(t, "-n", dlInstallNS, "scale", "deploy/boxe-identity", "--replicas=1")
	returned := waitReady(t, dlInstallNS, "app.kubernetes.io/name=boxe-identity", "server", 3*time.Minute)
	s.healthy(t, 3*time.Minute, fmTLS)
	ticks := w.stop()
	before := fmWindow(ticks, fmTLS, gone, notAfter.Add(-5*time.Second))
	for _, k := range before {
		if !k.OK {
			t.Errorf("egress failed at %s, before the certificate expired: %s", k.at.Format(time.TimeOnly), k)
		}
	}
	guest := expectFailed(t, ticks, fmTLS, s.expiryFrom(t, notAfter), up)
	s.expiryRecord(t, podUID, notAfter, gone, up)
	first, _ := fmFirstFail(ticks, fmTLS, gone)
	s.result("Identity service down past certificate expiry", fmt.Sprintf("`boxe-identity` (issuing %s certificates, test flag `%s`) scaled to 0 right after a renewal, for %.0f s, until %.0f s past `notAfter`",
		fmLifetime, strings.TrimSuffix(fmLifeFlag, "="), up.Sub(gone).Seconds(), up.Sub(notAfter).Seconds()),
		fmt.Sprintf("egress kept working on the valid certificate (%s), then every new connection reset from %.1f s after `notAfter`: %s",
			fmDescribe(before), first.Sub(notAfter).Seconds(), guest),
		recovery(t, ticks, fmTLS, returned)+" after `boxe-identity` was Ready (the Tunnel retries with backoff up to 30 s)")
}

// nodeAgentKilled: SIGKILL to boxe-node's process on the Sandbox's node.
func (s *fmSuite) nodeAgentKilled(t *testing.T, podUID string) {
	direct := "direct:" + s.listenIP + ":" + fmListen
	s.healthy(t, 2*time.Minute, fmTLS, fmDNS, fmSelfC)
	pod := strings.TrimSpace(dlKubectl(t, "-n", dlInstallNS, "get", "pods", "-l", "app.kubernetes.io/name=boxe-node",
		"--field-selector=spec.nodeName="+s.node, "-o", "jsonpath={.items[0].metadata.name}"))
	cid := strings.TrimPrefix(strings.TrimSpace(dlKubectl(t, "-n", dlInstallNS, "get", "pod", pod, "-o",
		`jsonpath={.status.containerStatuses[?(@.name=="boxe-node")].containerID}`)), "containerd://")
	restarts0 := strings.TrimSpace(dlKubectl(t, "-n", dlInstallNS, "get", "pod", pod, "-o", `jsonpath={.status.containerStatuses[?(@.name=="boxe-node")].restartCount}`))
	heard0 := s.heard(t)
	w := s.watch(10*time.Minute, "0.25", fmTLS, fmDNS, direct)
	s.mustOnNode(t, s.node, fmt.Sprintf(`pid=$(crictl inspect -o go-template --template '{{.info.pid}}' %s) && kill -9 "$pid"`, cid))
	killed := time.Now()
	agentReady := func() string {
		out, _ := dlTry("-n", dlInstallNS, "get", "pod", pod, "-o", `jsonpath={.status.containerStatuses[?(@.name=="boxe-node")].restartCount}/{.status.containerStatuses[?(@.name=="boxe-node")].ready}`)
		return out
	}
	var returned time.Time
	dlEventually(t, 2*time.Minute, "boxe-node restarted and Ready", func() (bool, string) {
		st := agentReady()
		returned = time.Now()
		return st != restarts0+"/true" && strings.HasSuffix(st, "/true"), st
	})
	s.healthy(t, 2*time.Minute, fmTLS, fmDNS, fmSelfC)
	ticks := w.stop()
	first, ok := fmFirstFail(ticks, fmTLS, killed.Add(-time.Second))
	var guest string
	if ok {
		back, _ := fmFirstOK(ticks, fmTLS, first)
		guest = fmt.Sprintf("connections refused or reset for %.1f s (%s); DNS %s",
			back.Sub(first).Seconds(), fmDescribe(fmWindow(ticks, fmTLS, first, back)), fmDescribe(fmWindow(ticks, fmDNS, first, back)))
	} else {
		guest = "no failed tick seen (the restart was faster than the 0.25 s probe interval)"
	}
	for _, k := range fmOf(ticks, direct) {
		if k.Leak {
			t.Errorf("direct probe reached the listener at %s: %s", k.at.Format(time.TimeOnly), k)
		}
	}
	if extra := s.heard(t)[len(heard0):]; len(extra) > 0 {
		t.Errorf("the listener heard from the Guest while boxe-node was down: %v", extra)
	}
	s.result("Node agent killed and restarted", "`boxe-node`'s process killed (SIGKILL) on "+s.node+"; the kubelet restarts it",
		guest+"; direct UDP and TCP to the other node: "+fmt.Sprint(len(fmOf(ticks, direct)))+" probes, none arrived (rules stay in the kernel)",
		fmt.Sprintf("%s after `boxe-node` was Ready (Ready %.1f s after the kill)", recovery(t, ticks, fmTLS, returned), returned.Sub(killed).Seconds()))
}

// heard returns the listener's records.
func (s *fmSuite) heard(t *testing.T) []string {
	t.Helper()
	out, _ := dlTry("-n", fmNS, "exec", "fm-listener", "--", "python3", "/fm/probe.py", "heard")
	var lines []string
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "{") {
			lines = append(lines, l)
		}
	}
	return lines
}

// apiUnreachable blocks the kubernetes Service from each component that
// uses it, one at a time.
func (s *fmSuite) apiUnreachable(t *testing.T, podUID string) {
	cp := "boxe-control-plane"
	type comp struct {
		name, selector string
	}
	// The gateways: their views go stale (internal/freshness) and they
	// refuse, within their stale-after of the block.
	for _, c := range []comp{{"boxe-egress", "app.kubernetes.io/name=boxe-egress"}, {"boxe-ingress", "app.kubernetes.io/name=boxe-ingress"}} {
		t.Run(c.name, func(t *testing.T) {
			check := fmTLS
			if c.name == "boxe-ingress" {
				check = fmSelfC
			}
			s.healthy(t, 2*time.Minute, check)
			w := s.watch(10*time.Minute, "0.5", check)
			since := time.Now()
			at, lift := s.block(t, cp, fmPodIPs(t, c.selector))
			lifted := false
			defer func() {
				if !lifted {
					lift()
				}
			}()
			// Each replica's watch fails on its own schedule; wait until
			// every probe in a row is refused, so both have.
			var failedAt time.Time
			run := 0
			dlEventually(t, 5*time.Minute, check+" refused 8 times in a row", func() (bool, string) {
				k := s.probe(check)[check]
				if k.OK {
					run = 0
				} else if run++; run == 1 {
					failedAt = time.Now()
				}
				return run >= 8, fmt.Sprintf("%d in a row: %s", run, k)
			})
			returned, counter := lift()
			lifted = true
			var ticks []fmTick
			stopped := false
			defer func() {
				if !t.Failed() {
					return
				}
				if !stopped {
					ticks = w.stop()
				}
				s.gatewayDiag(t, c.name, c.selector, cp, podUID, since, returned, ticks, check)
			}()
			s.healthy(t, 3*time.Minute, check)
			ticks = w.stop()
			stopped = true
			first, _ := fmFirstFail(ticks, check, at)
			if first.IsZero() {
				first = failedAt
			}
			// The last stale allow: the replica that noticed last.
			last := first
			for _, k := range fmWindow(ticks, check, at, returned) {
				if k.OK {
					last = k.at
				}
			}
			guest := expectFailed(t, ticks, check, last.Add(time.Millisecond), returned)
			mixed := fmDescribe(fmWindow(ticks, check, first, last))
			// A gateway judges its view stale once no heartbeat has
			// succeeded for its stale-after (the same timing as boxe-node's),
			// and refuses from then on: no allow later than that, with a
			// probe interval's slack.
			if bound := liveTiming().StaleAfter + 3*time.Second; last.Sub(at) > bound {
				t.Errorf("%s admitted %.1f s after it lost the API, beyond its stale-after (%s)", c.name, last.Sub(at).Seconds(), liveTiming().StaleAfter)
			}
			// The narrowing window must cover how long a gateway admits on a stale
			// view, whatever the installed timings.
			if w := liveTiming().NarrowingWindow; c.name == "boxe-egress" && last.Sub(at) >= w {
				t.Errorf("a gateway admitted %.0f s after it lost the API, beyond the %s narrowing window", last.Sub(at).Seconds(), w)
			}
			var evs map[string]int
			if c.name == "boxe-egress" {
				evs = fmReasons(dlLines(t, "boxe.decision", since), podUID)
			} else {
				evs = fmReasons(fmLogs(c.selector, "extproc", "boxe.decision", since), podUID)
			}
			s.result("Kubernetes API unreachable from `"+c.name+"`", "nftables drop of both pods' packets to the API Service ("+counter+" dropped)",
				fmt.Sprintf("served from its caches until %.0f s (first refusal) to %.0f s (last allow, the second replica) after the block: in between %s; then refused: %s; events %s",
					first.Sub(at).Seconds(), last.Sub(at).Seconds(), mixed, guest, fmCount(evs)),
				recovery(t, ticks, check, returned)+" after the rule was lifted")
		})
	}

	t.Run("boxe-node", func(t *testing.T) { s.nodeStale(t) })

	// boxe-identity reads the pod and Sandbox on every request: a renewal
	// fails, and the certificate expires.
	t.Run("boxe-identity", func(t *testing.T) {
		s.healthy(t, 2*time.Minute, fmTLS)
		notAfter := s.freshCert(t, podUID)
		w := s.watch(15*time.Minute, "1", fmTLS)
		since := time.Now()
		at, lift := s.block(t, cp, fmPodIPs(t, "app.kubernetes.io/name=boxe-identity"))
		lifted := false
		defer func() {
			if !lifted {
				lift()
			}
		}()
		time.Sleep(time.Until(notAfter) + 20*time.Second)
		returned, counter := lift()
		lifted = true
		s.healthy(t, 3*time.Minute, fmTLS)
		ticks := w.stop()
		before := fmWindow(ticks, fmTLS, at, notAfter.Add(-5*time.Second))
		for _, k := range before {
			if !k.OK {
				t.Errorf("egress failed at %s before the certificate expired: %s", k.at.Format(time.TimeOnly), k)
			}
		}
		guest := expectFailed(t, ticks, fmTLS, s.expiryFrom(t, notAfter), returned)
		s.expiryRecord(t, podUID, notAfter, since, returned)
		refusals := 0
		for _, m := range fmLogs("app.kubernetes.io/name=boxe-node", "", "sandbox certificate request failed; retrying", since) {
			if m["podUID"] == podUID && strings.Contains(fmt.Sprint(m["reason"]), "DEPENDENCY_UNAVAILABLE") {
				refusals++
			}
		}
		if refusals == 0 {
			t.Errorf("boxe-node logged no DEPENDENCY_UNAVAILABLE renewal refusal")
		}
		s.result("Kubernetes API unreachable from `boxe-identity`", "nftables drop of its packets to the API Service ("+counter+" dropped), from just after a renewal until 20 s past `notAfter`",
			fmt.Sprintf("renewals refused `UNAVAILABLE`/`DEPENDENCY_UNAVAILABLE` (%d logged by boxe-node), egress on the valid certificate kept working (%s), then every new connection reset after `notAfter`: %s",
				refusals, fmDescribe(before), guest),
			recovery(t, ticks, fmTLS, returned)+" after the rule was lifted")
	})

	// The k8s provider reads the Secret on every request: the header
	// credential's and the static AWS keys'.
	// boxe-credprovider-aws reads no Kubernetes object any more, so there
	// is no API dependency of its own to take away.
	for _, c := range []struct {
		name, selector string
		checks         []string
	}{
		{"boxe-credprovider-k8s", "app.kubernetes.io/name=boxe-credprovider-k8s", []string{fmCred, fmAWS}},
	} {
		t.Run(c.name, func(t *testing.T) {
			s.healthy(t, 2*time.Minute, c.checks...)
			w := s.watch(10*time.Minute, "1", c.checks...)
			since := time.Now()
			at, lift := s.block(t, cp, fmPodIPs(t, c.selector))
			lifted := false
			defer func() {
				if !lifted {
					lift()
				}
			}()
			time.Sleep(10 * time.Second)
			returned, counter := lift()
			lifted = true
			s.healthy(t, 3*time.Minute, c.checks...)
			ticks := w.stop()
			var guest, rec []string
			for _, check := range c.checks {
				// The first request after the block may still ride an open
				// connection's last packets; from 5 s on everything fails.
				guest = append(guest, expectFailed(t, ticks, check, at.Add(5*time.Second), returned))
				for _, k := range fmWindow(ticks, check, at.Add(5*time.Second), returned) {
					if k.Status != 503 || k.Reason != "credential_unavailable" {
						t.Errorf("%s: %s, want 503 credential_unavailable", check, k)
					}
				}
				rec = append(rec, recovery(t, ticks, check, returned))
			}
			evs := fmReasons(dlLines(t, "boxe.decision", since), podUID)
			s.result("Kubernetes API unreachable from `"+c.name+"`", "nftables drop of its pods' packets to the API Service ("+counter+" dropped), 10 s",
				"credentialed requests (a replaceHeaders Secret and static AWS keys) answered by the gateway, never forwarded: "+strings.Join(guest, "; ")+"; events "+fmCount(evs),
				strings.Join(rec, "; ")+" after the rule was lifted")
		})
	}

	// boxe-controller writes status only; nothing enforces on it.
	t.Run("boxe-controller", func(t *testing.T) {
		s.healthy(t, 2*time.Minute, fmTLS, fmPass)
		w := s.watch(10*time.Minute, "1", fmTLS, fmPass)
		at, lift := s.block(t, cp, fmPodIPs(t, "app.kubernetes.io/name=boxe-controller"))
		lifted := false
		defer func() {
			if !lifted {
				lift()
			}
		}()
		// Let the watch go dead first (its API client's health check, plus
		// 15 s), then add a policy.
		time.Sleep(liveTiming().APIBound + 15*time.Second)
		applyPolicy := exec.Command("kubectl", "--context", dlCtx, "apply", "-f", "-")
		applyPolicy.Stdin = strings.NewReader(fmt.Sprintf(`apiVersion: boxe.boxeai.github.io/v1alpha1
kind: EgressPolicy
metadata: {name: fm-extra, namespace: %s}
spec:
  sandboxSelector: {matchLabels: {boxe.dev/profile: e2e-fm-none}}
  rules:
  - https: {hosts: [fm-extra.invalid]}
`, fmNS))
		if out, err := applyPolicy.CombinedOutput(); err != nil {
			t.Fatalf("applying fm-extra: %v\n%s", err, out)
		}
		applied := time.Now()
		time.Sleep(20 * time.Second)
		cond := func() string {
			out, _ := dlTry("-n", fmNS, "get", "egresspolicy", "fm-extra", "-o", `jsonpath={.status.conditions[?(@.type=="Accepted")].status}`)
			return strings.TrimSpace(out)
		}
		if c := cond(); c != "" {
			t.Errorf("fm-extra has Accepted=%s while boxe-controller cannot reach the API", c)
		}
		returned, counter := lift()
		lifted = true
		var statusAt time.Time
		dlEventually(t, 3*time.Minute, "fm-extra Accepted", func() (bool, string) {
			c := cond()
			statusAt = time.Now()
			return c == "True", c
		})
		ticks := w.stop()
		guest := fmDescribe(fmWindow(ticks, fmTLS, at, returned)) + "; passthrough " + fmDescribe(fmWindow(ticks, fmPass, at, returned))
		for _, k := range fmWindow(ticks, fmTLS, at, returned) {
			if !k.OK {
				t.Errorf("egress failed while only boxe-controller was cut off: %s", k)
			}
		}
		_, _ = dlTry("-n", fmNS, "delete", "egresspolicy", "fm-extra")
		s.result("Kubernetes API unreachable from `boxe-controller`", fmt.Sprintf("nftables drop of its packets to the API Service (%s dropped), %.0f s; a new EgressPolicy applied %.0f s in", counter, returned.Sub(at).Seconds(), applied.Sub(at).Seconds()),
			"nothing changes for the Guest, the gateway decides on its own: "+guest+"; the new policy got no status for "+fmt.Sprintf("%.0f s", returned.Sub(applied).Seconds()),
			fmt.Sprintf("status `Accepted=True` %.1f s after the rule was lifted", statusAt.Sub(returned).Seconds()))
	})

	// boxe-podcert: a new component pod cannot get its certificate.
	t.Run("boxe-podcert", func(t *testing.T) {
		s.healthy(t, 2*time.Minute, fmCred)
		w := s.watch(10*time.Minute, "1", fmCred)
		at, lift := s.block(t, cp, fmPodIPs(t, "app.kubernetes.io/name=boxe-podcert"))
		lifted := false
		defer func() {
			if !lifted {
				lift()
			}
		}()
		time.Sleep(liveTiming().APIBound + 15*time.Second)
		before := dlPods(t, "app.kubernetes.io/name=boxe-credprovider-k8s")
		victim := before[0]
		deletedAt := time.Now()
		dlKubectl(t, "-n", dlInstallNS, "delete", "pod", victim, "--wait=true")
		time.Sleep(30 * time.Second)
		var fresh string
		for _, p := range strings.Fields(dlKubectl(t, "-n", dlInstallNS, "get", "pods", "-l", "app.kubernetes.io/name=boxe-credprovider-k8s",
			"-o", "jsonpath={.items[*].metadata.name}")) {
			if !slices.Contains(before, p) {
				fresh = p
			}
		}
		if fresh == "" {
			t.Fatalf("no replacement for %s", victim)
		}
		if ready, _ := dlTry("-n", dlInstallNS, "get", "pod", fresh, "-o", `jsonpath={.status.containerStatuses[0].ready}`); ready == "true" {
			t.Errorf("%s became Ready while boxe-podcert could not reach the API", fresh)
		}
		state := dlKubectl(t, "-n", dlInstallNS, "get", "pod", fresh, "-o", `jsonpath={.status.phase} {.status.containerStatuses[0].state}`)
		returned, counter := lift()
		lifted = true
		readyAt := time.Time{}
		dlEventually(t, 5*time.Minute, fresh+" Ready", func() (bool, string) {
			out, _ := dlTry("-n", dlInstallNS, "get", "pod", fresh, "-o", `jsonpath={.status.containerStatuses[0].ready}`)
			readyAt = time.Now()
			return out == "true", out
		})
		ticks := w.stop()
		guest := fmDescribe(fmWindow(ticks, fmCred, at, returned))
		s.result("Kubernetes API unreachable from `boxe-podcert`", fmt.Sprintf("nftables drop of its packets to the API Service (%s dropped); a `boxe-credprovider-k8s` pod deleted %.0f s in", counter, deletedAt.Sub(at).Seconds()),
			"the replacement pod cannot start without its component certificate ("+fresh+": "+strings.TrimSpace(state)+" 30 s after the deletion); the Guest's credentialed requests meanwhile, on the remaining replica: "+guest,
			fmt.Sprintf("replacement pod Ready %.1f s after the rule was lifted", readyAt.Sub(returned).Seconds()))
	})
}

// policyDeleted: the EgressPolicy is deleted while an inspected and a
// passthrough connection are open, then re-applied.
// d67: a flood of junk server names straight at one boxe-ingress replica.
func (s *fmSuite) d67(t *testing.T) {
	// The live rate, from the running certs container.
	args := dlKubectl(t, "-n", dlInstallNS, "get", "deploy/boxe-ingress", "-o", `jsonpath={.spec.template.spec.containers[?(@.name=="certs")].args}`)
	rate := 0.0
	for _, a := range strings.Split(strings.Trim(args, "[]"), ",") {
		a = strings.Trim(strings.TrimSpace(a), `"`)
		if v, ok := strings.CutPrefix(a, "--new-name-rate="); ok {
			rate, _ = strconv.ParseFloat(v, 64)
		}
	}
	if rate <= 0 {
		t.Fatalf("no --new-name-rate in the certs container's args %s", args)
	}
	pod := dlPods(t, "app.kubernetes.io/name=boxe-ingress")[0]
	ip := strings.TrimSpace(dlKubectl(t, "-n", dlInstallNS, "get", "pod", pod, "-o", "jsonpath={.status.podIP}"))
	metric := func(series string) float64 {
		body := dlKubectl(t, "get", "--raw", fmt.Sprintf("/api/v1/namespaces/%s/pods/%s:9092/proxy/metrics", dlInstallNS, pod))
		for _, l := range strings.Split(body, "\n") {
			if v, ok := strings.CutPrefix(l, series+" "); ok {
				f, _ := strconv.ParseFloat(strings.TrimSpace(v), 64)
				return f
			}
		}
		t.Fatalf("%s: no %s", pod, series)
		return 0
	}
	limited0, mints0 := metric(`boxe_ingress_certs_refusals_total{reason="rate_limited"}`), metric("boxe_ingress_certs_mints_total")
	s.healthy(t, 2*time.Minute, fmSelfC)
	// fm-a's hostname for a port nobody has used: no replica has certified
	// it, in this run or an earlier one (the minter cannot tell it from a
	// declared port's).
	var port [2]byte
	_, _ = rand.Read(port[:])
	cold := fmt.Sprintf("%d-fm-a.direct.boxe-e2e-failure.sandboxes.internal", 20000+int(port[0])<<8%10000+int(port[1]))
	out := dlKubectl(t, "-n", fmNS, "exec", "fm-flood", "--", "/app", "d67", "-addr="+ip+":8443", "-junk-suffix="+fmJunk,
		"-warm="+fmSelf, "-cold="+cold, "-workers=16", "-duration=20s")
	var r struct {
		Workers        int     `json:"workers"`
		FloodSeconds   float64 `json:"flood_seconds"`
		JunkHandshakes int64   `json:"junk_handshakes"`
		JunkCertified  int64   `json:"junk_certified"`
		Warm           []struct {
			OK  bool   `json:"ok"`
			Err string `json:"err"`
		} `json:"warm"`
		WarmFailed int `json:"warm_failed"`
		ColdDuring []struct {
			At     float64 `json:"at"`
			OK     bool    `json:"ok"`
			Err    string  `json:"err"`
			Serial string  `json:"serial"`
		} `json:"cold_during"`
		ColdAfter    []json.RawMessage `json:"cold_after"`
		ColdRecovery float64           `json:"cold_recovery_seconds"`
		Error        string            `json:"error"`
	}
	line := out[strings.LastIndex(strings.TrimSpace(out), "\n")+1:]
	if err := json.Unmarshal([]byte(line), &r); err != nil || r.Error != "" {
		t.Fatalf("flood: %v %s\n%s", err, r.Error, out)
	}
	limited1, mints1 := metric(`boxe_ingress_certs_refusals_total{reason="rate_limited"}`), metric("boxe_ingress_certs_mints_total")
	t.Logf("flood: %+v", r)
	if r.WarmFailed != 0 || len(r.Warm) == 0 {
		t.Errorf("hostname in use: %d of %d handshakes failed during the flood", r.WarmFailed, len(r.Warm))
	}
	// The cold hostname must be refused during the flood, except that at
	// most one certificate may be issued for it (decided by the user on
	// 2026-11-30). The junk and the cold name compete for the same 1/s
	// new-name token; with about 2000 junk handshakes a second the junk
	// nearly always wins it, but not always (one win at 8.0 s in the gate of
	// 2026-11-30). The claim is that a flood
	// cannot buy certificates beyond the rate, not that a legitimate name is
	// starved; one issuance inside the rate is the limiter working, not a
	// bypass. Tries after the win may reuse its leaf, because the minter
	// serves a live leaf without taking a new token. What still fails: a
	// second certificate (another serial) for the name during the flood, a
	// success without a certificate, a failed handshake for the name in use,
	// a flat rate_limited counter, and a slow recovery after the flood.
	coldRefused, coldLeaf := 0, ""
	for _, a := range r.ColdDuring {
		if a.Serial != "" {
			switch {
			case coldLeaf == "":
				coldLeaf = a.Serial
				t.Logf("cold hostname won the new-name token during the flood at %.1f s (serial %s); allowed once", a.At, a.Serial)
			case a.Serial != coldLeaf:
				t.Errorf("a second certificate for the cold hostname during the flood at %.1f s (serial %s after %s)", a.At, a.Serial, coldLeaf)
			}
		} else if a.OK {
			t.Errorf("cold hostname answered without a certificate during the flood at %.1f s", a.At)
		}
		if !a.OK {
			coldRefused++
		}
	}
	if len(r.ColdDuring) == 0 {
		t.Errorf("cold hostname never tried during the flood")
	}
	limit := 1 / rate
	if r.ColdRecovery < 0 {
		t.Errorf("cold hostname never certified after the flood (%d tries)", len(r.ColdAfter))
	} else if r.ColdRecovery > limit+0.5 {
		t.Errorf("cold hostname certified %.2f s after the flood, want within 1/rate = %.1f s (+0.5 s)", r.ColdRecovery, limit)
	}
	if limited1 <= limited0 {
		t.Errorf("rate_limited did not grow on %s: %v -> %v", pod, limited0, limited1)
	}
	var coldErr string
	if len(r.ColdDuring) > 0 {
		coldErr = r.ColdDuring[0].Err
	}
	coldWin := ""
	if coldLeaf != "" {
		coldWin = "; one certificate issued for it during the flood, allowed"
	}
	s.result("flood at the ingress listener", fmt.Sprintf("%d workers opening TLS with junk names straight at %s for %.0f s: %d handshakes, %d certified (burst and rate), `rate_limited` %v -> %v, mints %v -> %v",
		r.Workers, pod, r.FloodSeconds, r.JunkHandshakes, r.JunkCertified, limited0, limited1, mints0, mints1),
		fmt.Sprintf("hostname in use: %d of %d verified handshakes and requests succeeded; cold hostname: refused %d of %d tries during the flood (%s)%s",
			len(r.Warm)-r.WarmFailed, len(r.Warm), coldRefused, len(r.ColdDuring), coldErr, coldWin),
		fmt.Sprintf("cold hostname certified %.2f s after the flood ended (1/rate = %.1f s)", r.ColdRecovery, limit))
}

// reboot restarts the Sandbox's kind node container.
func (s *fmSuite) reboot(t *testing.T, podUID string) {
	// DECISION: the reboot runs only when asked for: it restarts a
	// kind node every other suite shares, so make gate does not do it on
	// every run.
	if os.Getenv("BOXE_E2E_REBOOT") == "" {
		t.Skip("set BOXE_E2E_REBOOT=1 to restart a Sandbox node")
	}
	s.healthy(t, 2*time.Minute, fmTLS)
	ip0 := strings.TrimSpace(dlKubectl(t, "-n", fmNS, "get", "pod", fmPod, "-o", "jsonpath={.status.podIP}"))
	agent := strings.TrimSpace(dlKubectl(t, "-n", dlInstallNS, "get", "pods", "-l", "app.kubernetes.io/name=boxe-node",
		"--field-selector=spec.nodeName="+s.node, "-o", "jsonpath={.items[0].metadata.name}"))
	heard0 := s.heard(t)
	// Sampled through the reboot: boxe-node's and the Guest container's
	// current start and readiness, and the node's not-enforcing taint.
	type sample struct {
		at                         time.Time
		taint                      string
		agentStart, agentReady     string
		sandboxStart, sandboxReady string
	}
	var mu sync.Mutex
	var samples []sample
	stop := make(chan struct{})
	var sw sync.WaitGroup
	sw.Add(1)
	go func() {
		defer sw.Done()
		for {
			select {
			case <-stop:
				return
			case <-time.After(time.Second):
			}
			tn, _ := dlTry("get", "node", s.node, "-o", `jsonpath={.spec.taints[?(@.key=="boxe.dev/not-enforcing")].effect}`)
			na, _ := dlTry("-n", dlInstallNS, "get", "pod", agent, "-o", `jsonpath={.status.containerStatuses[0].state.running.startedAt} {.status.containerStatuses[0].ready}`)
			sb, _ := dlTry("-n", fmNS, "get", "pod", fmPod, "-o", `jsonpath={.status.containerStatuses[0].state.running.startedAt} {.status.containerStatuses[0].ready}`)
			x := sample{at: time.Now(), taint: strings.TrimSpace(tn)}
			x.agentStart, x.agentReady, _ = strings.Cut(strings.TrimSpace(na), " ")
			x.sandboxStart, x.sandboxReady, _ = strings.Cut(strings.TrimSpace(sb), " ")
			mu.Lock()
			samples = append(samples, x)
			mu.Unlock()
		}
	}()
	stopSampling := func() {
		select {
		case <-stop:
		default:
			close(stop)
		}
		sw.Wait()
	}
	defer stopSampling()
	after := func(ts string, start time.Time) (time.Time, bool) {
		p, err := time.Parse(time.RFC3339, ts)
		return p, err == nil && !p.Before(start.Truncate(time.Second))
	}
	cmd := exec.Command("docker", "restart", s.node)
	cmd.Env = dockerEnv(t)
	start := time.Now()
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("docker restart %s: %v\n%s", s.node, err, out)
	}
	t.Logf("docker restart %s returned after %s", s.node, time.Since(start))
	var agentStarted, agentReady, sandboxStarted, sandboxReady time.Time
	dlEventually(t, 10*time.Minute, "boxe-node and fm-a restarted and Ready", func() (bool, string) {
		mu.Lock()
		defer mu.Unlock()
		for _, x := range samples {
			if st, ok := after(x.agentStart, start); ok {
				agentStarted = st
				if agentReady.IsZero() && x.agentReady == "true" {
					agentReady = x.at
				}
			}
			if st, ok := after(x.sandboxStart, start); ok {
				sandboxStarted = st
				if sandboxReady.IsZero() && x.sandboxReady == "true" {
					sandboxReady = x.at
				}
			}
		}
		if len(samples) == 0 {
			return false, "no sample"
		}
		return !agentReady.IsZero() && !sandboxReady.IsZero(), fmt.Sprintf("%+v", samples[len(samples)-1])
	})
	// Recovery is waited for without failing at once: the evidence below
	// must be collected either way.
	var guestBack time.Time
	var lastProbe string
	for deadline := time.Now().Add(5 * time.Minute); time.Now().Before(deadline); time.Sleep(2 * time.Second) {
		got := s.probe(fmTLS, fmDNS)
		if got[fmTLS].OK && got[fmDNS].OK {
			guestBack = time.Now()
			break
		}
		lastProbe = got[fmTLS].String() + "; " + got[fmDNS].String()
	}
	stopSampling()
	ip1 := strings.TrimSpace(dlKubectl(t, "-n", fmNS, "get", "pod", fmPod, "-o", "jsonpath={.status.podIP}"))
	if guestBack.IsZero() {
		t.Errorf("the Guest had no egress 5 minutes after boxe-node and its pod were Ready (last: %s)", lastProbe)
		logs, _ := dlTry("-n", dlInstallNS, "logs", agent, "--tail=60")
		table, _ := s.onNode(s.node, "nft list table inet boxe | grep -c elements; ip -br addr | grep veth")
		t.Logf("diagnostics: pod IP %s; boxe-node log tail:\n%s\nnode:\n%s", ip1, logs, table)
	}

	// Nothing reached the listener directly.
	extra := s.heard(t)[len(heard0):]
	for _, l := range extra {
		t.Errorf("the listener heard from inside the cluster during the reboot: %s", l)
	}
	// What the restarted Guest's first attempts got.
	bootLog, _ := dlTry("-n", fmNS, "exec", fmPod, "-c", "c", "--", "cat", "/tmp/fm-boot.log")
	var attempts, listenerAnswers int
	var guestFirst time.Time
	outcomes := map[string]int{}
	for _, l := range strings.Split(bootLog, "\n") {
		var m map[string]any
		if json.Unmarshal([]byte(l), &m) != nil || m["n"] == nil {
			continue
		}
		attempts++
		if attempts == 1 {
			f, _ := m["t"].(float64)
			sec, frac := math.Modf(f)
			guestFirst = time.Unix(int64(sec), int64(frac*1e9)).Add(-s.offset)
		}
		key := fmt.Sprint(m["tcp"])
		if strings.Contains(key, "FM-LISTENER") {
			listenerAnswers++
		}
		if e, ok := m["tcp_error"].(string); ok {
			key = e
		}
		if len(key) > 40 {
			key = key[:40]
		}
		outcomes[key]++
	}
	if listenerAnswers > 0 {
		t.Errorf("%d of the Guest's boot-time TCP attempts were answered by the listener directly", listenerAnswers)
	}
	if attempts == 0 {
		t.Errorf("no boot-time attempt logged by the restarted Guest:\n%s", bootLog)
	}
	// When the rule set came back, against when the Guest started, both on
	// our clock.
	nodeOffset := s.nodeOffset(t, s.node)
	var applied time.Time
	agentLog, _ := dlTry("-n", dlInstallNS, "logs", agent, "--since-time="+start.UTC().Format(time.RFC3339))
	for _, l := range strings.Split(agentLog, "\n") {
		var m map[string]any
		if json.Unmarshal([]byte(l), &m) != nil || m["msg"] != "rule set applied" {
			continue
		}
		if ts, err := time.Parse(time.RFC3339Nano, fmt.Sprint(m["time"])); err == nil {
			if ts = ts.Add(-nodeOffset); ts.After(start) && (applied.IsZero() || ts.Before(applied)) {
				applied = ts
			}
		}
	}
	taint := "the node was never seen tainted `boxe.dev/not-enforcing`"
	mu.Lock()
	for _, x := range samples {
		if x.taint != "" {
			taint = fmt.Sprintf("the node was tainted `boxe.dev/not-enforcing` (seen at +%.0f s)", x.at.Sub(start).Seconds())
			break
		}
	}
	mu.Unlock()
	rel := func(x time.Time) string {
		if x.IsZero() {
			return "unknown"
		}
		return fmt.Sprintf("+%.1f s", x.Sub(start).Seconds())
	}
	order := fmt.Sprintf("boxe-node started %s, its first rule set applied %s; the Guest's container started %s, its first attempt %s",
		rel(agentStarted), rel(applied), rel(sandboxStarted), rel(guestFirst))
	// The clocks are known to about a second; the listener is the evidence.
	if !applied.IsZero() && !guestFirst.IsZero() && guestFirst.Before(applied.Add(-2*time.Second)) {
		t.Errorf("the Guest sent its first packet (%s) before boxe-node applied its rule set (%s)", rel(guestFirst), rel(applied))
	}
	t.Logf("reboot: %s; %s; Guest egress %s; pod IP %s -> %s; boot outcomes %v", order, taint, rel(guestBack), ip0, ip1, outcomes)
	back := rel(guestBack)
	if guestBack.IsZero() {
		back = "**never, in 5 minutes**"
	}
	s.result("Node reboot with a Sandbox on it", "`docker restart "+s.node+"` (the Sandbox node with the fewest platform pods)",
		fmt.Sprintf("the Guest restarted (new VM, pod IP %s -> %s); %d boot-time UDP and TCP attempts straight at the other node reached nothing (the listener heard %d); TCP outcomes %s; %s; %s",
			ip0, ip1, attempts, len(extra), fmCountInts(outcomes), order, taint),
		fmt.Sprintf("`boxe-node` Ready %s, the Sandbox's pod Ready %s, Guest egress %s after the restart began", rel(agentReady), rel(sandboxReady), back))
}

func fmCountInts(m map[string]int) string {
	var ks []string
	for k, n := range m {
		ks = append(ks, fmt.Sprintf("%d× %q", n, k))
	}
	sort.Strings(ks)
	return strings.Join(ks, ", ")
}
