//go:build e2e

// P4.6 end-to-end: Sandbox to Sandbox through both gateways, on kind.
//
// Sandbox A (claim s2s-a, boxe-worker) calls Sandbox B (claim s2s-b,
// boxe-worker2) at https://8080-s2s-b.boxe-e2e-s2s.sandboxes.internal: A's
// DNS relay answers because A's EgressPolicy has a sandboxToken rule for
// the name; A's Tunnel carries the connection to boxe-egress, which applies
// the rule, removes any boxe-sandbox-token the Guest sent, attaches a
// Sandbox Token for A minted by the real boxe-identity (audience
// boxe-ingress) and sends the request to boxe-ingress, which verifies the
// token, checks B's IngressPolicy and delivers through boxe-node to B's
// port. Both Guests run test/e2e/s2s/agent.py (python:3.13-alpine, an image
// the cluster already holds).
//
// Covered (P4.6 "Done when", the P4.G sandbox-to-sandbox lines, D59, D61,
// D63, D67): B sees A as the verified Caller; with B's rule removed the call
// is denied; with A's egress rule removed the name does not resolve; a
// Guest-supplied token never reaches boxe-ingress; the token is attached
// only on requests the rule allows and never returned to the Guest; SSE
// streams for BOXE_E2E_S2S_SSE_SECONDS (default 630, at least ten minutes
// with a 330 s silence longer than Envoy's 5-minute default idle timeout)
// through both gateways without buffering; a WebSocket passes when its
// handshake is allowed and is refused when not (at either gateway); a
// two-agent A2A exchange with a streamed response; a Guest cycling new
// ingress hostnames is refused at the Egress Gateway (D67).
//
// It changes, and restores at the end: CoreDNS's Corefile (a zone for
// sandboxes.internal answering the boxe-ingress Service address; the
// install's business per the ingress gateway contract). Needs the stack
// deployed from this tree (CRD schema revision 5, images rebuilt).
// BOXE_E2E_KEEP=1 keeps the namespace.
//
//	go test -tags e2e ./test/e2e/ -run TestSandboxToSandbox -count=1 -v -timeout 60m
//	BOXE_E2E_S2S_SSE_SECONDS=60 go test -tags e2e ./test/e2e/ -run TestSandboxToSandbox -count=1 -v
package e2e

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	s2sNS     = "boxe-e2e-s2s"
	s2sDomain = "sandboxes.internal"
	s2sHostB  = "8080-s2s-b." + s2sNS + "." + s2sDomain
	s2sURL    = "https://" + s2sHostB
	s2sSPIFFE = "spiffe://boxe.local/ns/" + s2sNS + "/sandbox/s2s-a"
)

// s2sRun runs agent.py in pod with args and returns its JSON output.
func s2sRun(t *testing.T, pod string, args ...string) map[string]any {
	t.Helper()
	out, err := s2sTry(pod, args...)
	m, perr := s2sParse(out)
	if perr != nil {
		t.Fatalf("agent.py %v in %s: %v %v\n%s", args, pod, err, perr, out)
	}
	return m
}

func s2sTry(pod string, args ...string) (string, error) {
	return dlTry(append([]string{"-n", s2sNS, "exec", pod, "-c", "agent", "--", "python3", "/s2s/agent.py"}, args...)...)
}

// s2sParse is the last JSON object line of agent.py's output.
func s2sParse(out string) (map[string]any, error) {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		l := strings.TrimSpace(lines[i])
		if strings.HasPrefix(l, "{") {
			var m map[string]any
			err := json.Unmarshal([]byte(l), &m)
			return m, err
		}
	}
	return nil, fmt.Errorf("no JSON in output")
}

func s2sNum(m map[string]any, path string) float64 {
	f, _ := dlField(m, path).(float64)
	return f
}

// s2sHeaders reads agent.py's [[name, value], ...] lists.
func s2sHeaders(v any, name string) []string {
	var out []string
	l, _ := v.([]any)
	for _, h := range l {
		p, _ := h.([]any)
		if len(p) == 2 && p[0] == name {
			out = append(out, fmt.Sprint(p[1]))
		}
	}
	return out
}

// s2sIngressEvents are boxe-ingress's decision events since t0.
func s2sIngressEvents(t *testing.T, since time.Time) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, p := range dlPods(t, "app.kubernetes.io/name=boxe-ingress") {
		logs, err := dlTry("-n", dlInstallNS, "logs", p, "-c", "extproc", "--since-time="+since.UTC().Format(time.RFC3339))
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(strings.NewReader(logs))
		sc.Buffer(make([]byte, 1<<20), 1<<20)
		for sc.Scan() {
			var m map[string]any
			if json.Unmarshal(sc.Bytes(), &m) == nil && m["msg"] == "boxe.decision" {
				out = append(out, m)
			}
		}
	}
	return out
}

// s2sEgressEvents are boxe-egress's request events for host since t0 whose
// path starts with prefix.
func s2sEgressEvents(t *testing.T, since time.Time, host, prefix string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, ev := range dlLines(t, "boxe.decision", since) {
		if dlStr(ev, "stage") == "request" && dlStr(ev, "destination.host") == host && strings.HasPrefix(dlStr(ev, "request.path"), prefix) {
			out = append(out, ev)
		}
	}
	return out
}

// s2sWait polls fetch until cond holds, for up to 30 s.
func s2sWait(t *testing.T, what string, fetch func() []map[string]any, cond func([]map[string]any) bool) []map[string]any {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		evs := fetch()
		if cond(evs) {
			t.Logf("ok: %s (%d events)", what, len(evs))
			return evs
		}
		if time.Now().After(deadline) {
			b, _ := json.Marshal(evs)
			t.Fatalf("%s: events %s", what, b)
		}
		time.Sleep(time.Second)
	}
}

func s2sMatch(ev map[string]any, want map[string]string) bool {
	for k, v := range want {
		if dlStr(ev, k) != v {
			return false
		}
	}
	return true
}

func s2sAny(evs []map[string]any, want map[string]string) bool {
	for _, ev := range evs {
		if s2sMatch(ev, want) {
			return true
		}
	}
	return false
}

// s2sClaimPod is the running pod (and Sandbox) a claim is bound to.
func s2sClaimPod(t *testing.T, claim string) string {
	t.Helper()
	var pod string
	dlEventually(t, 5*time.Minute, "claim "+claim+" bound to a running pod", func() (bool, string) {
		uid := strings.TrimSpace(dlKubectl(t, "-n", s2sNS, "get", "sandboxclaim", claim, "-o", "jsonpath={.metadata.uid}"))
		out, err := dlTry("-n", s2sNS, "get", "pods", "-l", "agents.x-k8s.io/claim-uid="+uid, "--field-selector=status.phase=Running",
			"-o", "jsonpath={.items[*].metadata.name}")
		pod = strings.TrimSpace(out)
		return err == nil && uid != "" && pod != "" && !strings.Contains(pod, " "), out
	})
	dlKubectl(t, "-n", s2sNS, "wait", "pod/"+pod, "--for=condition=Ready", "--timeout=300s")
	return pod
}

// s2sSSESchedule is the stream the test asks B for: an event every 5 s for
// seconds, and from 120 s a silence of 330 s (both scaled down for short
// runs), so the stream is quiet for longer than Envoy's 5-minute default.
func s2sSSESchedule() (seconds, gapAt, gap float64) {
	seconds = 630
	if v, err := strconv.Atoi(os.Getenv("BOXE_E2E_S2S_SSE_SECONDS")); err == nil && v >= 20 {
		seconds = float64(v)
	}
	gapAt, gap = 120, 330
	if seconds < 600 {
		gapAt, gap = seconds/4, seconds/2
	}
	return seconds, gapAt, gap
}

// s2sExpectedSchedule mirrors agent.py's loop: the scheduled offsets.
func s2sExpectedSchedule(seconds, every, gapAt, gap float64) []float64 {
	var out []float64
	for sched := 0.0; sched <= seconds; sched += every {
		if sched >= gapAt && gap > 0 {
			sched += gap
			gap = 0
		}
		if sched > seconds {
			break
		}
		out = append(out, sched)
	}
	return out
}

// Isolated: its own namespace; it adds a zone to CoreDNS and restores it, which no other isolated suite touches.
func TestSandboxToSandbox(t *testing.T) {
	parallelSuite(t, guestMiB(4, 256), s2sNS)
	if got := strings.TrimSpace(dlKubectl(t, "get", "crd", "egresspolicies.boxe.samueltorres.github.io",
		"-o", `jsonpath={.metadata.annotations.boxe\.samueltorres\.github\.io/schema-revision}`)); got != "7" {
		t.Fatalf("EgressPolicy CRD schema revision %q, want 7: apply this tree's CRDs (make deploy)", got)
	}

	// Cluster DNS: the ingress domain is the boxe-ingress Service, for the
	// Guests (through the DNS relay). boxe-egress never resolves it: it
	// sends ingress requests to the Service by name.
	ingressIP := strings.TrimSpace(dlKubectl(t, "-n", dlInstallNS, "get", "service", "boxe-ingress", "-o", "jsonpath={.spec.clusterIP}"))
	corefile := dlKubectl(t, "-n", "kube-system", "get", "configmap", "coredns", "-o", "jsonpath={.data.Corefile}")
	if strings.Contains(corefile, s2sDomain+":53") {
		t.Fatalf("CoreDNS already serves %s (a previous run not cleaned up?):\n%s", s2sDomain, corefile)
	}
	t.Cleanup(func() {
		svSetCorefile(t, corefile)
		if os.Getenv("BOXE_E2E_KEEP") == "" {
			_, _ = dlTry("delete", "namespace", s2sNS, "--ignore-not-found", "--wait=false")
		}
	})
	svSetCorefile(t, corefile+fmt.Sprintf(`
%s:53 {
    errors
    template IN A {
        answer "{{ .Name }} 30 IN A %s"
    }
    template IN AAAA {
        rcode NOERROR
    }
}
`, s2sDomain, ingressIP))

	dlKubectl(t, "delete", "namespace", s2sNS, "--ignore-not-found", "--wait=true", "--timeout=180s")
	dlKubectl(t, "create", "namespace", s2sNS)
	dlKubectl(t, "-n", s2sNS, "create", "configmap", "s2s-agent", "--from-file=agent.py="+filepath.Join(dlRoot, "test/e2e/s2s/agent.py"))
	dlKubectl(t, "apply", "-f", "test/e2e/s2s/manifests.yaml")
	if got := dlKubectl(t, "-n", s2sNS, "get", "egresspolicy", "s2s-a", "-o", "jsonpath={.spec.rules[0].https.effects.sandboxToken.audience}"); got != "boxe-ingress" {
		t.Fatalf("sandboxToken not stored as written (%q): is the CRD current?", got)
	}
	podA, podB := s2sClaimPod(t, "s2s-a"), s2sClaimPod(t, "s2s-b")
	uidA := strings.TrimSpace(dlKubectl(t, "-n", s2sNS, "get", "sandboxes.agents.x-k8s.io", podA, "-o", "jsonpath={.metadata.uid}"))
	t.Logf("A is Sandbox %s (%s), B is %s", podA, uidA, podB)
	dlEventually(t, 2*time.Minute, "EgressPolicy s2s-a accepted", func() (bool, string) {
		out, _ := dlTry("-n", s2sNS, "get", "egresspolicy", "s2s-a", "-o", `jsonpath={.status.conditions[?(@.type=="Accepted")].status}`)
		return strings.TrimSpace(out) == "True", out
	})
	wantCaller := fmt.Sprintf(`kind=sandbox, spiffe-id="%s", sandbox-uid="%s"`, s2sSPIFFE, uidA)

	// The first call waits for DNS, the policy caches and both Guests'
	// servers.
	dlEventually(t, 3*time.Minute, "A reaches B through both gateways", func() (bool, string) {
		out, _ := s2sTry(podA, "get", s2sURL+"/echo")
		m, err := s2sParse(out)
		return err == nil && s2sNum(m, "status") == 200, out
	})

	t.Run("B sees A as the verified Caller; a Guest-supplied token never reaches boxe-ingress", func(t *testing.T) {
		since := time.Now().Add(-time.Second)
		// Two forged tokens and a forged Caller header: had either token
		// reached boxe-ingress beside the real one, it would refuse the
		// request (one token exactly; a forged one does not verify).
		r := s2sRun(t, podA, "get", s2sURL+"/echo", "boxe-sandbox-token:forged-1", "boxe-sandbox-token:eyJmb3JnZWQiOjF9.x.y", "boxe-caller:kind=service")
		if s2sNum(r, "status") != 200 {
			t.Fatalf("response %v", r)
		}
		var echo map[string]any
		if err := json.Unmarshal([]byte(dlStr(r, "body")), &echo); err != nil {
			t.Fatalf("not B's echo: %v", r)
		}
		if got := s2sHeaders(echo["headers"], "boxe-caller"); len(got) != 1 || got[0] != wantCaller {
			t.Fatalf("B saw boxe-caller %q, want exactly %q", got, wantCaller)
		}
		if got := s2sHeaders(echo["headers"], "boxe-sandbox-token"); len(got) != 0 {
			t.Fatalf("a Sandbox Token reached B's Guest: %q", got)
		}
		// Never returned to A's Guest: not in the response's headers or
		// body (a JWT starts with eyJ; neither forged one reached B to be
		// echoed).
		raw, _ := json.Marshal(r)
		if len(s2sHeaders(r["headers"], "boxe-sandbox-token")) != 0 || strings.Contains(string(raw), "eyJ") || strings.Contains(string(raw), "forged-1") {
			t.Fatalf("a token in the response to A: %s", raw)
		}
		reqID := ""
		if ids := s2sHeaders(r["headers"], "x-request-id"); len(ids) == 1 {
			reqID = ids[0]
		}
		s2sWait(t, "boxe-ingress verified A's token and admitted it", func() []map[string]any { return s2sIngressEvents(t, since) },
			func(evs []map[string]any) bool {
				for _, ev := range evs {
					if dlStr(ev, "request_id") == reqID && reqID != "" {
						return s2sMatch(ev, map[string]string{"decision": "allow", "caller.kind": "sandbox", "caller.spiffe_id": s2sSPIFFE,
							"caller.sandbox_uid": uidA, "destination.host": s2sHostB})
					}
				}
				return false
			})
		s2sWait(t, "boxe-egress attached the token", func() []map[string]any { return s2sEgressEvents(t, since, s2sHostB, "/echo") },
			func(evs []map[string]any) bool {
				return s2sAny(evs, map[string]string{"decision": "allow", "credential.type": "sandboxToken", "credential.injected": "true",
					"credential.audience": "boxe-ingress", "credential.header": "boxe-sandbox-token", "sandbox.spiffe_id": s2sSPIFFE})
			})
		evs := append(dlLines(t, "boxe.decision", since), s2sIngressEvents(t, since)...)
		if b, _ := json.Marshal(evs); strings.Contains(string(b), "eyJ") {
			t.Fatalf("a token in a decision event")
		}
	})

	// SSE for at least ten minutes, while the other cases run.
	seconds, gapAt, gap := s2sSSESchedule()
	sseSince := time.Now().Add(-time.Second)
	type sseResult struct {
		out string
		err error
	}
	sseDone := make(chan sseResult, 1)
	go func() {
		out, err := s2sTry(podA, "sse", fmt.Sprintf("%s/sse?seconds=%g&every=5&gap_at=%g&gap=%g", s2sURL, seconds, gapAt, gap))
		sseDone <- sseResult{out, err}
	}()

	t.Run("a WebSocket passes both gateways when its handshake is allowed", func(t *testing.T) {
		since := time.Now().Add(-time.Second)
		r := s2sRun(t, podA, "ws", "wss://"+s2sHostB+"/ws", "3")
		recv, _ := r["received"].([]any)
		want := []string{"hello " + wantCaller, "echo:message 0", "echo:message 1", "echo:message 2"}
		if s2sNum(r, "status") != 101 || r["accept_ok"] != true || len(recv) != len(want) || r["closed"] != true {
			t.Fatalf("websocket %v", r)
		}
		for i, w := range want {
			if recv[i] != w {
				t.Fatalf("frame %d %q, want %q", i, recv[i], w)
			}
		}
		s2sWait(t, "the handshake decided at boxe-egress", func() []map[string]any { return s2sEgressEvents(t, since, s2sHostB, "/ws") },
			func(evs []map[string]any) bool {
				return s2sAny(evs, map[string]string{"decision": "allow", "request.upgrade": "websocket", "credential.injected": "true"})
			})
		s2sWait(t, "and at boxe-ingress", func() []map[string]any { return s2sIngressEvents(t, since) },
			func(evs []map[string]any) bool {
				return s2sAny(evs, map[string]string{"decision": "allow", "request.path": "/ws", "caller.spiffe_id": s2sSPIFFE})
			})
	})

	t.Run("a WebSocket whose handshake no rule allows is refused at boxe-egress, without a token", func(t *testing.T) {
		since := time.Now().Add(-time.Second)
		r := s2sRun(t, podA, "ws", "wss://"+s2sHostB+"/ws-denied", "1")
		if s2sNum(r, "status") != 403 || dlStr(r, "headers.boxe-deny-reason") != "route_not_matched" {
			t.Fatalf("websocket %v", r)
		}
		s2sWait(t, "refused by route, no credential", func() []map[string]any { return s2sEgressEvents(t, since, s2sHostB, "/ws-denied") },
			func(evs []map[string]any) bool {
				return len(evs) == 1 && s2sMatch(evs[0], map[string]string{"decision": "deny", "reason": "route_not_matched", "request.upgrade": "websocket"}) &&
					dlField(evs[0], "credential") == nil
			})
		for _, ev := range s2sIngressEvents(t, since) {
			if dlStr(ev, "request.path") == "/ws-denied" {
				t.Fatalf("a refused request reached boxe-ingress: %v", ev)
			}
		}
	})

	t.Run("a two-agent A2A exchange with a streamed response", func(t *testing.T) {
		since := time.Now().Add(-time.Second)
		r := s2sRun(t, podA, "a2a", s2sURL)
		if dlStr(r, "err") != "" || s2sNum(r, "card_status") != 200 || s2sNum(r, "stream_status") != 200 ||
			!strings.HasPrefix(dlStr(r, "content_type"), "text/event-stream") {
			t.Fatalf("a2a %v", r)
		}
		evs, _ := r["events"].([]any)
		if len(evs) < 5 {
			t.Fatalf("%d streamed events: %v", len(evs), r)
		}
		var text strings.Builder
		var ats []float64
		for _, e := range evs {
			m := e.(map[string]any)
			ats = append(ats, s2sNum(m, "at"))
			if dlStr(m, "result.kind") == "artifact-update" {
				parts, _ := dlField(m, "result.artifact.parts").([]any)
				for _, p := range parts {
					text.WriteString(dlStr(p.(map[string]any), "text"))
				}
			}
		}
		last := evs[len(evs)-1].(map[string]any)
		if dlStr(last, "result.status.state") != "completed" || dlStr(last, "result.final") != "true" {
			t.Fatalf("last event %v", last)
		}
		if !strings.Contains(text.String(), s2sSPIFFE) || !strings.Contains(text.String(), "hello from "+podA) {
			t.Fatalf("B's reply %q does not name A as the Caller, or its message", text.String())
		}
		// Streamed: B writes one event a second, and A reads them as they
		// come, not at the end.
		if spread := ats[len(ats)-1] - ats[0]; spread < float64(len(ats)-2)*0.8 {
			t.Fatalf("events arrived together (spread %.1fs over %d events): buffered", spread, len(ats))
		}
		if dlStr(r, "send.result.kind") != "message" || !strings.Contains(dlStr(r, "send"), "you said thanks") {
			t.Fatalf("second turn %v", r["send"])
		}
		s2sWait(t, "the A2A requests decided at boxe-ingress for A", func() []map[string]any { return s2sIngressEvents(t, since) },
			func(evs []map[string]any) bool {
				return s2sAny(evs, map[string]string{"decision": "allow", "request.path": "/a2a", "request.method": "POST", "caller.spiffe_id": s2sSPIFFE}) &&
					s2sAny(evs, map[string]string{"decision": "allow", "request.path": "/.well-known/agent.json"})
			})
	})

	t.Run("the token is attached only on requests the rule allows (routes, D59)", func(t *testing.T) {
		since := time.Now().Add(-time.Second)
		for _, path := range []string{"/not-a-route", "/echo/other"} {
			r := s2sRun(t, podA, "get", s2sURL+path)
			if s2sNum(r, "status") != 403 || len(s2sHeaders(r["headers"], "boxe-deny-reason")) != 1 || s2sHeaders(r["headers"], "boxe-deny-reason")[0] != "route_not_matched" {
				t.Fatalf("%s: %v", path, r)
			}
		}
		s2sWait(t, "refused at boxe-egress with no credential", func() []map[string]any { return s2sEgressEvents(t, since, s2sHostB, "/") },
			func(evs []map[string]any) bool {
				n := 0
				for _, ev := range evs {
					if dlStr(ev, "reason") == "route_not_matched" && dlField(ev, "credential") == nil {
						n++
					}
				}
				return n == 2
			})
		for _, ev := range s2sIngressEvents(t, since) {
			if p := dlStr(ev, "request.path"); p == "/not-a-route" || p == "/echo/other" {
				t.Fatalf("a refused request reached boxe-ingress: %v", ev)
			}
		}
	})

	t.Run(fmt.Sprintf("SSE streams through both gateways for %.0f s without buffering", seconds), func(t *testing.T) {
		var res sseResult
		select {
		case res = <-sseDone:
		case <-time.After(time.Duration(seconds+120) * time.Second):
			t.Fatal("the SSE client did not finish")
		}
		m, err := s2sParse(res.out)
		if err != nil {
			t.Fatalf("sse: %v %v\n%s", res.err, err, res.out)
		}
		evs, _ := m["events"].([]any)
		want := s2sExpectedSchedule(seconds, 5, gapAt, gap)
		if s2sNum(m, "status") != 200 || m["ended"] != true || dlStr(m, "err") != "" || len(evs) != len(want) {
			t.Fatalf("sse: status %v ended %v err %q, %d events (want %d)", m["status"], m["ended"], dlStr(m, "err"), len(evs), len(want))
		}
		// Each Guest keeps its own clock: allow a second of drift between
		// B's schedule and A's measurement.
		if s2sNum(m, "elapsed") < want[len(want)-1]-1 {
			t.Fatalf("stream lasted %.1f s, want %.0f", s2sNum(m, "elapsed"), want[len(want)-1])
		}
		if h := s2sNum(m, "headers_at"); h < 0 || h > 5 {
			t.Fatalf("response headers after %.1f s: held back", h)
		}
		at0, sched0 := s2sNum(evs[0].(map[string]any), "at"), s2sNum(evs[0].(map[string]any), "sched")
		if at0 > 5 {
			t.Fatalf("first event after %.1f s", at0)
		}
		worst := 0.0
		for i, e := range evs {
			ev := e.(map[string]any)
			if s2sNum(ev, "sched") != want[i] || dlStr(ev, "caller") != wantCaller {
				t.Fatalf("event %d: %v, want sched %v and caller %q", i, ev, want[i], wantCaller)
			}
			// Each event arrives when it is sent, not with the next one.
			late := (s2sNum(ev, "at") - at0) - (s2sNum(ev, "sched") - sched0)
			if late < -1 || late > 3 {
				t.Fatalf("event %d (scheduled at %.0f s) arrived %.1f s off schedule: buffered", i, want[i], late)
			}
			worst = max(worst, late)
		}
		t.Logf("%d events over %.0f s (silent for %.0f s from %.0f s), worst lateness %.2f s", len(evs), s2sNum(m, "elapsed"), gap, gapAt, worst)
		s2sWait(t, "one decision at each gateway for the stream", func() []map[string]any { return s2sIngressEvents(t, sseSince) },
			func(evs []map[string]any) bool {
				n := 0
				for _, ev := range evs {
					if dlStr(ev, "request.path") == "/sse" && dlStr(ev, "decision") == "allow" {
						n++
					}
				}
				return n == 1
			})
	})

	t.Run("with B's ingress rule removed the call is denied, the WebSocket too", func(t *testing.T) {
		dlKubectl(t, "-n", s2sNS, "delete", "ingresspolicy", "s2s-b")
		defer func() {
			dlKubectl(t, "apply", "-f", "test/e2e/s2s/manifests.yaml")
			dlEventually(t, time.Minute, "B reachable again", func() (bool, string) {
				m, _ := s2sParse(func() string { o, _ := s2sTry(podA, "get", s2sURL+"/echo"); return o }())
				return s2sNum(m, "status") == 200, fmt.Sprint(m)
			})
		}()
		dlEventually(t, time.Minute, "the call is refused at boxe-ingress", func() (bool, string) {
			m, _ := s2sParse(func() string { o, _ := s2sTry(podA, "get", s2sURL+"/echo"); return o }())
			return s2sNum(m, "status") == 403 && strings.Contains(fmt.Sprint(m["headers"]), "not_allowed"), fmt.Sprint(m)
		})
		since := time.Now().Add(-time.Second)
		r := s2sRun(t, podA, "ws", "wss://"+s2sHostB+"/ws", "1")
		if s2sNum(r, "status") != 403 || dlStr(r, "headers.boxe-deny-reason") != "not_allowed" {
			t.Fatalf("websocket %v", r)
		}
		s2sWait(t, "refused for A: no IngressPolicy", func() []map[string]any { return s2sIngressEvents(t, since) },
			func(evs []map[string]any) bool {
				return s2sAny(evs, map[string]string{"decision": "deny", "reason": "no_ingress_policy", "caller.spiffe_id": s2sSPIFFE, "request.path": "/ws"})
			})
	})

	t.Run("with A's egress rule removed the name does not resolve", func(t *testing.T) {
		if r := s2sRun(t, podA, "resolve", s2sHostB); r["ok"] != true {
			t.Fatalf("does not resolve with the rule: %v", r)
		}
		dlKubectl(t, "-n", s2sNS, "delete", "egresspolicy", "s2s-a")
		defer dlKubectl(t, "apply", "-f", "test/e2e/s2s/manifests.yaml")
		dlEventually(t, time.Minute, "the name no longer resolves in A", func() (bool, string) {
			m, _ := s2sParse(func() string { o, _ := s2sTry(podA, "resolve", s2sHostB); return o }())
			return m != nil && m["ok"] == false, fmt.Sprint(m)
		})
		if r := s2sRun(t, podA, "get", s2sURL+"/echo"); s2sNum(r, "status") != 0 {
			t.Fatalf("a call without the rule: %v", r)
		}
	})

	t.Run("a Guest cycling new ingress hostnames is refused at boxe-egress (D67)", func(t *testing.T) {
		since := time.Now().Add(-time.Second)
		svApplyStdin(t, `apiVersion: boxe.samueltorres.github.io/v1alpha1
kind: EgressPolicy
metadata: {name: s2s-a-any, namespace: `+s2sNS+`}
spec:
  sandboxSelector: {matchLabels: {boxe.dev/profile: e2e-s2s-caller}}
  rules:
  - https:
      hosts: ["*.`+s2sNS+`.`+s2sDomain+`"]
      effects: {sandboxToken: {audience: boxe-ingress}}
`)
		defer func() { _, _ = dlTry("-n", s2sNS, "delete", "egresspolicy", "s2s-a-any", "--ignore-not-found") }()
		dlEventually(t, time.Minute, "the wildcard name resolves in A", func() (bool, string) {
			m, _ := s2sParse(func() string { o, _ := s2sTry(podA, "resolve", "8080-warmup."+s2sNS+"."+s2sDomain); return o }())
			return m != nil && m["ok"] == true, fmt.Sprint(m)
		})
		out, err := s2sTry(podA, "cycle", "https://8080-s2s-nx%d."+s2sNS+"."+s2sDomain+"/", "48")
		var res []map[string]any
		if jerr := json.Unmarshal([]byte(strings.TrimSpace(out)), &res); jerr != nil {
			t.Fatalf("cycle: %v %v\n%s", err, jerr, out)
		}
		limited, through := 0, 0
		for _, r := range res {
			switch {
			case s2sNum(r, "status") == 429 && dlStr(r, "reason") == "ingress_rate_limited":
				limited++
			case s2sNum(r, "status") != 0:
				through++
			}
		}
		// Per replica: 16 at once plus one per 10 s; two replicas.
		if limited == 0 || through > 2*16+4 {
			t.Fatalf("%d refused, %d through: %v", limited, through, res)
		}
		t.Logf("%d of %d new hostnames refused at boxe-egress, %d went through", limited, len(res), through)
		s2sWait(t, "refusals are decision events naming A", func() []map[string]any { return dlLines(t, "boxe.decision", since) },
			func(evs []map[string]any) bool {
				return s2sAny(evs, map[string]string{"stage": "request", "decision": "deny", "reason": "ingress_rate_limited",
					"sandbox.spiffe_id": s2sSPIFFE, "sandbox.sandbox_uid": uidA})
			})
		// B, a hostname A opened before, is not limited on a replica that
		// saw it (and within one refill, 10 s, on one that did not).
		dlEventually(t, 30*time.Second, "B still reachable", func() (bool, string) {
			m, _ := s2sParse(func() string { o, _ := s2sTry(podA, "get", s2sURL+"/echo"); return o }())
			return s2sNum(m, "status") == 200, fmt.Sprint(m)
		})
	})
}
