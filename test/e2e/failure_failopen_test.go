//go:build e2e

// The fail-open fixes (docs/dev/design-decisions.md,
// "Narrowing a policy resets the Sandbox's tunnels; stale nodes fail closed"),
// as cases of TestFailureModes:
//
//   - policy-deleted-with-open-connections: held inspected, passthrough
//     and WebSocket streams are reset within 5 s of their policy's deletion.
//   - policy-host-added-keeps-held-streams: an additive change resets
//     nothing.
//   - policy-narrowed-window-through-a-stale-gateway: a tunnel opened
//     inside the narrowing window (90 s; on the test install's short
//     timings 60 s), admitted by gateways whose API access is dropped, is
//     reset at the window's end.
//   - policy-selector-misspelled-with-open-connections: a policy
//     re-applied with matchLabels misspelled is Invalid at boxe-node as at
//     the gateway: the held passthrough stream it allowed is reset, and its
//     host does not resolve, for the Sandbox it named or any other.
//   - api-unreachable/boxe-node: boxe-node's API partitioned; DNS
//     answers SERVFAIL and delivery is refused within its stale-after
//     deadline plus 15 s (45 s on production timings), held and new tunnels
//     keep working, boxe_node_api_stale is 1, and both recover within 15 s of
//     the lift.
//
// The windows are the installed ones (liveTiming), so the cases pass on the
// test install's short timings and on production's.
package e2e

import (
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The narrowing and staleness numbers, as the e2e checks them.
const (
	fmNarrowWithin = 5 * time.Second // a narrowing resets held streams
	fmDebounce     = time.Second
	fmFreshWithin  = 15 * time.Second // a stale node's recovery after the lift
	fmNodeMetrics  = "http://127.0.0.1:9465/metrics"
	fmWS           = "ws"
	fmKeepTLS      = "keep:tls"
	fmKeepPass     = "keep:pass"
	fmKeepWS       = "keep:ws"
)

// fmNarrowingWindow is the narrowing window as installed (90 s by default).
func fmNarrowingWindow() time.Duration { return liveTiming().NarrowingWindow }

// fmStaleWithin is a stale node's bound on SERVFAIL and refusal: the installed
// stale-after deadline plus 15 s (45 s by default).
func fmStaleWithin() time.Duration { return liveTiming().StaleAfter + 15*time.Second }

// fmKeep is one probe.py keep running in the Guest.
type fmKeep struct {
	s    *fmSuite
	out  string
	done chan struct{}
}

// keep starts probe.py keep KIND in the Guest: one connection, used every
// `every` until it fails or secs pass.
func (s *fmSuite) keep(kind string, every time.Duration, secs int) *fmKeep {
	sni, path := "example.com", "/fm"
	switch kind {
	case "pass":
		sni, path = "www.example.org", "/"
	case fmWS:
		sni, path = fmSelf, "/ws"
	}
	k := &fmKeep{s: s, done: make(chan struct{})}
	go func() {
		defer close(k.done)
		k.out, _ = fmExec("keep", kind, sni, path, strconv.FormatFloat(every.Seconds(), 'f', -1, 64), strconv.Itoa(secs))
	}()
	return k
}

// wait waits for the probe to end and returns its ticks.
func (k *fmKeep) wait(t *testing.T, timeout time.Duration) []fmTick {
	t.Helper()
	select {
	case <-k.done:
	case <-time.After(timeout):
		t.Fatalf("keep probe still running after %s", timeout)
	}
	return k.s.parse(k.out)
}

// lastOK is the last passing tick of ticks before the first failing one;
// failed is that failing tick.
func fmBroke(ticks []fmTick) (lastOK, failed fmTick, broke bool) {
	for _, k := range ticks {
		if !k.OK {
			return lastOK, k, true
		}
		lastOK = k
	}
	return lastOK, fmTick{}, false
}

// applyManifests applies m as boxe-controller, since the suite's manifests
// hold fm-a's template, warm pool and claim.
func (s *fmSuite) applyManifests(t *testing.T, m string) {
	t.Helper()
	cmd := exec.Command("kubectl", append([]string{"--context", dlCtx}, append(asBoxeController, "apply", "-f", "-")...)...)
	cmd.Stdin = strings.NewReader(m)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Errorf("kubectl apply: %v\n%s", err, out)
	}
}

// nodeAgentLog is boxe-node's log on the Sandbox's node since a time.
func (s *fmSuite) nodeAgentLog(t *testing.T, since time.Time) string {
	agent := strings.TrimSpace(dlKubectl(t, "-n", dlInstallNS, "get", "pods", "-l", "app.kubernetes.io/name=boxe-node",
		"--field-selector=spec.nodeName="+s.node, "-o", "jsonpath={.items[0].metadata.name}"))
	logs, _ := dlTry("-n", dlInstallNS, "logs", agent, "--since-time="+since.UTC().Format(time.RFC3339))
	return logs
}

// nodeMetric is the value of a boxe-node metric on the Sandbox's node.
func (s *fmSuite) nodeMetric(name string) (float64, bool) {
	out, err := s.onNode(s.node, "curl -s "+fmNodeMetrics)
	if err != nil {
		return 0, false
	}
	for _, l := range strings.Split(out, "\n") {
		if f := strings.Fields(l); len(f) == 2 && f[0] == name {
			v, err := strconv.ParseFloat(f[1], 64)
			return v, err == nil
		}
	}
	return 0, false
}

// keeps are the held streams of the narrowing cases: inspected and passthrough,
// and a WebSocket through both gateways.
func (s *fmSuite) keeps(every time.Duration, secs int) map[string]*fmKeep {
	return map[string]*fmKeep{fmKeepTLS: s.keep("tls", every, secs), fmKeepPass: s.keep("pass", every, secs), fmKeepWS: s.keep(fmWS, every, secs)}
}

// policyDeleted: the policy of held streams is deleted; every held
// stream is reset within fmNarrowWithin, new connections and DNS are
// refused, and all recover once it is re-applied.
func (s *fmSuite) policyDeleted(t *testing.T, podUID string) {
	s.healthy(t, 2*time.Minute, fmTLS, fmPass, fmDNS)
	restored := false
	defer func() {
		if !restored {
			s.applyManifests(t, s.manifests)
		}
	}()
	ks := s.keeps(time.Second, 60)
	time.Sleep(6 * time.Second)
	w := s.watch(10*time.Minute, "0.5", fmTLS, fmPass, fmDNS)
	since := time.Now()
	dlKubectl(t, "-n", fmNS, "delete", "egresspolicy", "fm")
	deleted := time.Now()
	held := map[string]string{}
	for name, k := range ks {
		ticks := k.wait(t, 3*time.Minute)
		lastOK, failed, broke := fmBroke(fmOf(ticks, name))
		switch {
		case len(ticks) == 0 || !ticks[0].OK:
			t.Errorf("%s: the held stream never worked: %s", name, fmDescribe(ticks))
		case !broke:
			t.Errorf("%s: the held stream outlived its policy's deletion (fail open): %s", name, fmDescribe(ticks))
		case failed.at.After(deleted.Add(fmNarrowWithin + time.Second)):
			t.Errorf("%s: reset %.1f s after the deletion, want within %s", name, failed.at.Sub(deleted).Seconds(), fmNarrowWithin)
		case lastOK.at.After(deleted.Add(fmDebounce + time.Second)):
			t.Errorf("%s: carried data %.1f s after the deletion", name, lastOK.at.Sub(deleted).Seconds())
		}
		held[name] = fmt.Sprintf("%s after %.1f s", failed, failed.at.Sub(deleted).Seconds())
	}
	// The window that must fail closed is at least 5 s of probes: the held
	// streams can be reset 1 s after the deletion.
	time.Sleep(max(3*time.Second, time.Until(deleted.Add(10*time.Second))))
	// Taken before the apply: the policy is back partway through it. A probe
	// is stamped when it starts and takes up to about 2 s, so one started
	// later may run after the policy is back: the window ends 2 s earlier.
	reapplied := time.Now()
	s.applyManifests(t, s.manifests)
	restored = true
	s.healthy(t, 2*time.Minute, fmTLS, fmPass, fmDNS)
	ticks := w.stop()
	closedTo := reapplied.Add(-2 * time.Second)
	newTLS := expectFailed(t, ticks, fmTLS, deleted.Add(3*time.Second), closedTo)
	newPass := expectFailed(t, ticks, fmPass, deleted.Add(3*time.Second), closedTo)
	dns := expectFailed(t, ticks, fmDNS, deleted.Add(3*time.Second), closedTo)
	evs := fmReasons(dlLines(t, "boxe.decision", since), podUID)
	logs := s.nodeAgentLog(t, since)
	if !strings.Contains(logs, "egress policy narrowed") {
		t.Errorf("boxe-node logged no narrowing")
	}
	s.result("Policy deleted while connections are open", "EgressPolicy `fm` deleted while an inspected (example.com), a passthrough (www.example.org) and a WebSocket (own port 8080, both gateways) connection were held, re-applied 10 s after the deletion (at least 3 s after they ended)",
		fmt.Sprintf("held streams reset: %v; new connections: inspected %s, passthrough %s; DNS %s; events %s", held, newTLS, newPass, dns, fmCount(evs)),
		recovery(t, ticks, fmTLS, reapplied)+" after re-applying (passthrough "+recovery(t, ticks, fmPass, reapplied)+", DNS "+recovery(t, ticks, fmDNS, reapplied)+")")
	// The window: tunnels opened from now are reset at its end. Let it pass,
	// so that it does not reset a later case's connections.
	time.Sleep(time.Until(deleted.Add(fmDebounce + fmNarrowingWindow() + 5*time.Second)))
}

// fmAdded is an additive EgressPolicy for e2e-fm: a passthrough host no
// existing rule covers.
const fmAdded = `apiVersion: boxe.boxeai.github.io/v1alpha1
kind: EgressPolicy
metadata: {name: fm-added, namespace: boxe-e2e-failure}
spec:
  sandboxSelector: {matchLabels: {boxe.dev/profile: e2e-fm}}
  rules:
  - tlsPassthrough: {hosts: [www.example.net], ports: [443]}
`

// policyAdded: a second policy adds a host; every held stream keeps
// working. Removing it again is a narrowing, so the case waits out its
// window.
func (s *fmSuite) policyAdded(t *testing.T) {
	s.healthy(t, 2*time.Minute, fmTLS, fmPass)
	since := time.Now()
	ks := s.keeps(time.Second, 20)
	time.Sleep(5 * time.Second)
	s.applyManifests(t, fmAdded)
	added := time.Now()
	defer func() {
		_, _ = dlTry("-n", fmNS, "delete", "egresspolicy", "fm-added", "--ignore-not-found")
		removed := time.Now()
		time.Sleep(time.Until(removed.Add(fmDebounce + fmNarrowingWindow() + 5*time.Second)))
	}()
	held := map[string]string{}
	for name, k := range ks {
		ticks := fmOf(k.wait(t, 2*time.Minute), name)
		if _, failed, broke := fmBroke(ticks); broke {
			t.Errorf("%s: a held stream was cut by an additive change: %s at %.1f s after it", name, failed, failed.at.Sub(added).Seconds())
		}
		after := fmWindow(ticks, name, added.Add(fmDebounce+time.Second), time.Now())
		if len(after) < 5 {
			t.Errorf("%s: only %d uses after the change", name, len(after))
		}
		held[name] = fmDescribe(after)
	}
	if strings.Contains(s.nodeAgentLog(t, since), "egress policy narrowed") {
		t.Errorf("boxe-node logged a narrowing for an additive change")
	}
	s.result("Policy widened while connections are open", "EgressPolicy `fm-added` (a passthrough host) applied for the same Sandbox while three streams were held",
		fmt.Sprintf("no stream reset (additive): after the change %v", held), "nothing to recover")
}

// narrowWindow: both boxe-egress replicas lose the API, so they admit
// on their last view; the policy is deleted, and a passthrough tunnel opened
// inside the window, which the stale gateways admit, is reset by the Tunnel
// at the window's end. The tunnel is opened 3 s after the block, before the
// gateways can judge their view stale (stale-after less one heartbeat
// interval: 7 s at the earliest on the test install's timings).
func (s *fmSuite) narrowWindow(t *testing.T, podUID string) {
	s.healthy(t, 2*time.Minute, fmTLS, fmPass)
	restored := false
	defer func() {
		if !restored {
			s.applyManifests(t, s.manifests)
		}
	}()
	since := time.Now()
	blocked, lift := s.blockBoth(t, "boxe-control-plane", fmPodIPs(t, "app.kubernetes.io/name=boxe-egress"))
	lifted := false
	defer func() {
		if !lifted {
			lift()
		}
	}()
	time.Sleep(time.Second)
	dlKubectl(t, "-n", fmNS, "delete", "egresspolicy", "fm")
	deleted := time.Now()
	time.Sleep(fmDebounce + time.Second)
	window := fmNarrowingWindow()
	k := s.keep("pass", 5*time.Second, int((window + time.Minute).Seconds()))
	ticks := fmOf(k.wait(t, 4*time.Minute), fmKeepPass)
	returned, counter := lift()
	lifted = true
	s.applyManifests(t, s.manifests)
	restored = true
	s.healthy(t, 3*time.Minute, fmTLS, fmPass)
	lastOK, failed, broke := fmBroke(ticks)
	t0 := deleted.Add(fmDebounce)
	switch {
	case len(ticks) == 0 || !ticks[0].OK:
		t.Fatalf("the stale gateways did not admit the tunnel opened in the window (%.0f s after the block): %s; gateway events since the deletion %s",
			deleted.Sub(blocked).Seconds()+(fmDebounce+time.Second).Seconds(), fmDescribe(ticks), fmCount(fmReasons(dlLines(t, "boxe.decision", deleted), podUID)))
	case !broke:
		t.Errorf("the tunnel opened in the window was never reset (fail open): %s", fmDescribe(ticks))
	case lastOK.at.Before(t0.Add(window - 10*time.Second)):
		t.Errorf("the tunnel opened in the window broke early, %.1f s after t0 (%s), want at t0 + %s", failed.at.Sub(t0).Seconds(), failed, window)
	case failed.at.After(t0.Add(window + 10*time.Second)):
		t.Errorf("the tunnel opened in the window was reset %.1f s after t0, want at %s", failed.at.Sub(t0).Seconds(), window)
	}
	logs := s.nodeAgentLog(t, since)
	if !strings.Contains(logs, "narrowing window ended") {
		t.Errorf("boxe-node logged no end of the narrowing window")
	}
	s.result("Policy deleted while the gateways' view is stale", fmt.Sprintf("both `boxe-egress` pods' API dropped (%s), EgressPolicy `fm` deleted 1 s later; a passthrough tunnel opened 2 s after the deletion", counter),
		fmt.Sprintf("the stale gateways admitted it; last use %.1f s and reset seen %.1f s after t0 (%s), the narrowing window is %s; %s",
			lastOK.at.Sub(t0).Seconds(), failed.at.Sub(t0).Seconds(), failed, window, fmDescribe(ticks)),
		fmt.Sprintf("block lifted %.0f s after it was made", returned.Sub(blocked).Seconds()))
}

// nodeStale: every packet boxe-node's node sends to the API Service
// dropped. Within fmStaleWithin DNS answers SERVFAIL and delivery is
// refused, boxe_node_api_stale is 1, a held tunnel and new tunnels keep
// working; within fmFreshWithin of the lift both recover. The partition is
// held 30 s past the node going stale.
func (s *fmSuite) nodeStale(t *testing.T) {
	checks := []string{fmSelfC, fmDNS, fmTLS}
	s.healthy(t, 2*time.Minute, checks...)
	if v, ok := s.nodeMetric("boxe_node_api_stale"); !ok || v != 0 {
		t.Fatalf("boxe_node_api_stale before the partition = %v (found %v), want 0", v, ok)
	}
	held := s.keep("pass", 5*time.Second, int((fmStaleWithin() + 2*time.Minute).Seconds()))
	time.Sleep(3 * time.Second)
	w := s.watch(15*time.Minute, "0.5", checks...)
	at, lift := s.block(t, s.node, nil)
	lifted := false
	defer func() {
		if !lifted {
			lift()
		}
	}()
	var stale time.Time
	dlEventually(t, 2*time.Minute, "boxe_node_api_stale = 1", func() (bool, string) {
		v, ok := s.nodeMetric("boxe_node_api_stale")
		if ok && v == 1 && stale.IsZero() {
			stale = time.Now()
		}
		return !stale.IsZero(), fmt.Sprintf("%v %v", v, ok)
	})
	// Hold the partition well past detection.
	time.Sleep(time.Until(stale.Add(30 * time.Second)))
	returned, counter := lift()
	lifted = true
	var fresh time.Time
	dlEventually(t, 2*time.Minute, "boxe_node_api_stale = 0", func() (bool, string) {
		v, ok := s.nodeMetric("boxe_node_api_stale")
		if ok && v == 0 {
			fresh = time.Now()
		}
		return !fresh.IsZero(), fmt.Sprintf("%v %v", v, ok)
	})
	s.healthy(t, 3*time.Minute, checks...)
	ticks := w.stop()
	heldTicks := fmOf(held.wait(t, 5*time.Minute), fmKeepPass)

	fs, okS := fmFirstFail(ticks, fmSelfC, at)
	fd, okD := fmFirstFail(ticks, fmDNS, at)
	if !okS || fs.After(at.Add(fmStaleWithin())) {
		t.Errorf("delivery refused at %v (%.1f s after the block), want within %s", okS, fs.Sub(at).Seconds(), fmStaleWithin())
	}
	if !okD || fd.After(at.Add(fmStaleWithin())) {
		t.Errorf("DNS failed at %v (%.1f s after the block), want within %s", okD, fd.Sub(at).Seconds(), fmStaleWithin())
	}
	self := expectFailed(t, ticks, fmSelfC, fs, returned)
	dns := expectFailed(t, ticks, fmDNS, fd, returned)
	for _, k := range fmWindow(ticks, fmDNS, fd, returned) {
		if k.Rcode == nil || *k.Rcode != 2 {
			t.Errorf("DNS while stale at %s: %s, want SERVFAIL (rcode 2)", k.at.Format("15:04:05.000"), k)
			break
		}
	}
	// The Tunnel needs no API: new tunnels are the gateway's to decide.
	tls := fmWindow(ticks, fmTLS, at, returned)
	for _, k := range tls {
		if !k.OK {
			t.Errorf("a new tunnel failed while boxe-node was stale: %s at %s", k, k.at.Format("15:04:05.000"))
			break
		}
	}
	if _, failed, broke := fmBroke(heldTicks); broke && failed.at.Before(returned) {
		t.Errorf("the held tunnel broke while boxe-node was stale: %s at %.1f s", failed, failed.at.Sub(at).Seconds())
	}
	// The rest of the stale node's diagnosis: which of the
	// old error signals fired, and when, beside the new one.
	logs := s.nodeAgentLog(t, at)
	count := func(msg string) int { return strings.Count(logs, msg) }
	t.Logf("boxe-node log during the partition: %d stale, %d fresh again, %d heartbeat failures, %d \"watch ended with error\", %d \"EgressPolicy watch failing\", %d i/o timeouts",
		count("view of the API is stale"), count("fresh again"), count("API heartbeat failed"), count("watch ended with error"),
		count("EgressPolicy watch failing"), count("i/o timeout"))
	if count("view of the API is stale") == 0 {
		t.Errorf("boxe-node logged no stale transition")
	}
	recS, recD := recovery(t, ticks, fmSelfC, returned), recovery(t, ticks, fmDNS, returned)
	for check, rec := range map[string]string{fmSelfC: recS, fmDNS: recD} {
		if ok, found := fmFirstOK(ticks, check, returned); found && ok.After(returned.Add(fmFreshWithin)) {
			t.Errorf("%s recovered %s after the lift, want within %s", check, rec, fmFreshWithin)
		}
	}
	s.result("Kubernetes API unreachable from `boxe-node`",
		fmt.Sprintf("nftables drop of every packet %s sends to the API Service (%s dropped; kindnet's too, meanwhile), %.0f s", s.node, counter, returned.Sub(at).Seconds()),
		fmt.Sprintf("stale after %.1f s (`boxe_node_api_stale` 1); ingress delivery refused after %.1f s (%s); DNS SERVFAIL after %.1f s (%s); new tunnels meanwhile %s; the held tunnel %s",
			stale.Sub(at).Seconds(), fs.Sub(at).Seconds(), self, fd.Sub(at).Seconds(), dns, fmDescribe(tls), fmDescribe(fmWindow(heldTicks, fmKeepPass, at, returned))),
		fmt.Sprintf("fresh %.1f s after the lift; delivery %s, DNS %s", fresh.Sub(returned).Seconds(), recS, recD))
}

// fmTypo is EgressPolicy fm-typo, allowing passthrough to www.example.net
// for the Sandboxes of profile selector, under the key selectorKey:
// matchLabels, or a misspelling the API server keeps (the schema does not prune).
func fmTypo(selectorKey, profile string) string {
	return `apiVersion: boxe.boxeai.github.io/v1alpha1
kind: EgressPolicy
metadata: {name: fm-typo, namespace: boxe-e2e-failure}
spec:
  sandboxSelector: {` + selectorKey + `: {boxe.dev/profile: ` + profile + `}}
  rules:
  - tlsPassthrough: {hosts: [www.example.net], ports: [443]}
`
}

const (
	fmTypoPass = "pass:www.example.net"
	fmTypoDNS  = "dns:www.example.net"
)

// policyMisspelled: EgressPolicy fm-typo, holding the only rule for
// www.example.net, re-applied with its sandboxSelector's matchLabels
// misspelled matchLabel. The API server keeps the unknown field; the
// gateway rejects the policy as Invalid, and so must boxe-node, which read
// it before through a typed client as an empty selector, selecting every
// Sandbox. A held passthrough stream it allowed is reset within
// fmNarrowWithin (valid to Invalid narrows), and www.example.net does
// not resolve for fm-a, neither while the misspelled selector names fm-a's
// profile nor while it names another (fm-a outside the intended selection);
// boxe-controller reports the policy Invalid.
func (s *fmSuite) policyMisspelled(t *testing.T, podUID string) {
	s.healthy(t, 2*time.Minute, fmTLS)
	defer func() {
		_, _ = dlTry("-n", fmNS, "delete", "egresspolicy", "fm-typo", "--ignore-not-found")
		removed := time.Now()
		time.Sleep(time.Until(removed.Add(fmDebounce + fmNarrowingWindow() + 5*time.Second)))
	}()
	s.applyManifests(t, fmTypo("matchLabels", "e2e-fm"))
	s.healthy(t, 2*time.Minute, fmTypoPass, fmTypoDNS)
	// The window of fm-typo's creation (additive, nothing to reset) is
	// over before the stream is opened.
	time.Sleep(fmDebounce + 2*time.Second)
	since := time.Now()
	k := &fmKeep{s: s, done: make(chan struct{})}
	go func() {
		defer close(k.done)
		k.out, _ = fmExec("keep", "pass", "www.example.net", "/", "1", "60")
	}()
	time.Sleep(6 * time.Second)
	w := s.watch(10*time.Minute, "0.5", fmTypoDNS, fmTypoPass, fmTLS)
	s.applyManifests(t, fmTypo("matchLabel", "e2e-fm"))
	misspelled := time.Now()

	ticks := fmOf(k.wait(t, 3*time.Minute), fmKeepPass)
	lastOK, failed, broke := fmBroke(ticks)
	switch {
	case len(ticks) == 0 || !ticks[0].OK:
		t.Errorf("the held passthrough stream never worked: %s", fmDescribe(ticks))
	case !broke:
		t.Errorf("the held passthrough stream outlived its policy turning Invalid (fail open): %s", fmDescribe(ticks))
	case failed.at.After(misspelled.Add(fmNarrowWithin + time.Second)):
		t.Errorf("held stream reset %.1f s after the misspelling, want within %s", failed.at.Sub(misspelled).Seconds(), fmNarrowWithin)
	case lastOK.at.After(misspelled.Add(fmDebounce + time.Second)):
		t.Errorf("held stream carried data %.1f s after the misspelling", lastOK.at.Sub(misspelled).Seconds())
	}
	dlEventually(t, time.Minute, "boxe-controller reports fm-typo Invalid", func() (bool, string) {
		out, _ := dlTry("-n", fmNS, "get", "egresspolicy", "fm-typo", "-o",
			`jsonpath={.status.conditions[?(@.type=="Accepted")].status} {.status.conditions[?(@.type=="Accepted")].reason} {.status.conditions[?(@.type=="Accepted")].message}`)
		return strings.HasPrefix(out, "False Invalid ") && strings.Contains(out, "matchLabel"), out
	})
	time.Sleep(10 * time.Second)
	// fm-a outside the intended selection: the misspelled selector names
	// another profile.
	s.applyManifests(t, fmTypo("matchLabel", "e2e-fm-nobody"))
	elsewhere := time.Now()
	time.Sleep(10 * time.Second)
	end := time.Now()
	ticks = w.stop()
	dnsOwn := expectFailed(t, ticks, fmTypoDNS, misspelled.Add(3*time.Second), elsewhere)
	dnsOther := expectFailed(t, ticks, fmTypoDNS, elsewhere, end)
	pass := expectFailed(t, ticks, fmTypoPass, misspelled.Add(3*time.Second), end)
	other := fmDescribe(fmWindow(ticks, fmTLS, misspelled, end))
	logs := s.nodeAgentLog(t, since)
	if !strings.Contains(logs, "egress policy narrowed") {
		t.Errorf("boxe-node logged no narrowing")
	}
	if !strings.Contains(logs, "EgressPolicy rejected") {
		t.Errorf("boxe-node logged no rejection of fm-typo")
	}
	evs := fmReasons(dlLines(t, "boxe.decision", since), podUID)
	s.result("Policy selector misspelled while a connection is open", "EgressPolicy `fm-typo` (the only rule for www.example.net) re-applied with `matchLabel` for `matchLabels` while a passthrough connection to it was held, then with the misspelled selector naming another profile",
		fmt.Sprintf("Invalid at boxe-controller; held stream reset %.1f s after; DNS for www.example.net %s, outside the intended selection %s; new passthrough %s; example.com %s; events %s",
			failed.at.Sub(misspelled).Seconds(), dnsOwn, dnsOther, pass, other, fmCount(evs)), "nothing to recover")
}
