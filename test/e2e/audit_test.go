//go:build e2e

// P2.5 end-to-end: Audit mode and rejected-policy status, from inside a Kata
// Guest through boxe-node's Tunnel and boxe-egress (testdata/audit.yaml,
// with the P2.2 probe testdata/routes_probe.py). The test shows:
//
//   - an Audit policy allows what its routes allow, and also what they do
//     not: such a request reaches the origin, and its decision event is
//     decision allow, mode Audit, would_deny true, with the deny reason
//     (route_not_matched, path_not_canonical);
//   - an Enforce policy on the same host takes precedence: the Audit
//     policy's routes add nothing there and its misses are 403, mode
//     Enforce; the same for an Enforce wildcard over an Audit exact name
//     (the slot rule, D19, applied Enforce first);
//   - a host no policy names stays denied (not_covered);
//   - two conflicting policies, one of them Audit, are both rejected: every
//     host they name is denied (policy_rejected), nothing of them reached
//     the origin, and boxe-controller wrote Accepted=False, reason
//     Conflict, with a message naming the host, port and both rules; the
//     other policies are Accepted, and the Audit policy's message names
//     exactly the rules the Enforce policy decides instead (D41, amended);
//   - metrics: boxe-controller's boxe_egress_policies counts the rejected
//     policies by reason and mode, and boxe-extproc's boxe_decisions_total
//     grew by each of the Guest's decisions, by reason and mode, including
//     the Audit allow series for route_not_matched and path_not_canonical;
//   - the CRD skew guard reported (D25, D81): with the CRD at an older
//     schema revision boxe_egress_policy_crd_schema_outdated is 1, the
//     Audit policy allows nothing from the Guest, and boxe-controller
//     writes no status (every condition is left as it was); restoring the
//     CRD sets the gauge to 0 and Audit allows again.
//
// Needs the stack deployed with this package's CRD, boxe-extproc and
// boxe-controller. BOXE_E2E_KEEP=1 keeps the namespace.
//
//	go test -tags e2e ./test/e2e/ -run Audit -count=1 -v
package e2e

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	auNS       = "boxe-e2e-audit"
	auPod      = "audit-guest"
	auOnly     = "audit-only." + auNS + ".svc.cluster.local"
	auShared   = "shared." + auNS + ".svc.cluster.local"
	auWild     = "wild.sub." + auNS + ".svc.cluster.local"
	auRejEnf   = "rej-enforce." + auNS + ".svc.cluster.local"
	auRejAudit = "rej-audit." + auNS + ".svc.cluster.local"
	auNone     = "nothing." + auNS + ".svc.cluster.local"
)

// auTry is one cleartext request from the Guest: status (0 when the gateway
// gave no answer), deny reason, body.
func auTry(host, method, target string) (string, string, string) {
	out, _ := dlTry("-n", auNS, "exec", auPod, "-c", "c", "--", "python3", "/t/routes_probe.py", "http", host, method, target)
	for _, l := range strings.Split(out, "\n") {
		var m map[string]any
		if strings.HasPrefix(strings.TrimSpace(l), "{") && json.Unmarshal([]byte(l), &m) == nil {
			return fmt.Sprint(m["status"]), fmt.Sprint(m["reason"]), fmt.Sprint(m["body"])
		}
	}
	return "0", "", out
}

// auCondition is a policy's Accepted condition: status, reason, message.
func auCondition(t *testing.T, name string) (string, string, string) {
	t.Helper()
	out, err := dlTry("-n", auNS, "get", "egresspolicy", name, "-o", "json")
	if err != nil {
		return "", "", out
	}
	var p struct {
		Metadata struct {
			Generation int64 `json:"generation"`
		} `json:"metadata"`
		Status struct {
			ObservedGeneration int64 `json:"observedGeneration"`
			Conditions         []struct {
				Type, Status, Reason, Message string
			} `json:"conditions"`
		} `json:"status"`
	}
	if err := json.Unmarshal([]byte(out), &p); err != nil {
		return "", "", out
	}
	for _, c := range p.Status.Conditions {
		if c.Type == "Accepted" && p.Status.ObservedGeneration == p.Metadata.Generation {
			return c.Status, c.Reason, c.Message
		}
	}
	return "", "", "no current Accepted condition"
}

// auControllerMetrics reads boxe-controller's boxe_ series.
func auControllerMetrics(t *testing.T) map[string]float64 {
	t.Helper()
	out := map[string]float64{}
	for _, pod := range dlPods(t, "app.kubernetes.io/name=boxe-controller") {
		body := dlKubectl(t, "get", "--raw", fmt.Sprintf("/api/v1/namespaces/%s/pods/%s:9091/proxy/metrics", dlInstallNS, pod))
		for _, l := range strings.Split(body, "\n") {
			if !strings.HasPrefix(l, "boxe_") {
				continue
			}
			i := strings.LastIndexByte(l, ' ')
			if v, err := strconv.ParseFloat(l[i+1:], 64); err == nil {
				out[l[:i]] += v
			}
		}
	}
	return out
}

type auCase struct {
	host, method, target string
	// status is the answer the Guest must get: "200" from the origin, or
	// "403" with reason.
	status, reason string
	// event is the decision event: decision, reason, mode, would_deny.
	decision, evReason, mode string
	wouldDeny                bool
	policy                   string
}

// Disruptive, runs alone: suspends the CRD revision guard and changes the EgressPolicy CRD.
func TestAudit(t *testing.T) {
	dlKubectl(t, "-n", dlInstallNS, "rollout", "status", "deploy/boxe-egress", "--timeout=120s")
	dlKubectl(t, "-n", dlInstallNS, "rollout", "status", "deploy/boxe-controller", "--timeout=120s")
	t.Cleanup(func() {
		if os.Getenv("BOXE_E2E_KEEP") == "" {
			_, _ = dlTry("delete", "namespace", auNS, "--ignore-not-found", "--wait=false")
		}
	})
	setup := exec.Command("bash", "-c", fmt.Sprintf(`set -e
kubectl --context %[1]s create namespace %[2]s --dry-run=client -o yaml | kubectl --context %[1]s apply -f - >/dev/null
kubectl --context %[1]s -n %[2]s create configmap audit-probe --from-file=routes_probe.py=test/e2e/testdata/routes_probe.py --dry-run=client -o yaml | kubectl --context %[1]s apply -f - >/dev/null
kubectl --context %[1]s apply -f test/e2e/testdata/audit.yaml >/dev/null`, dlCtx, auNS))
	setup.Dir = dlRoot
	if out, err := setup.CombinedOutput(); err != nil {
		t.Fatalf("setup: %v\n%s", err, out)
	}
	if got := strings.TrimSpace(dlKubectl(t, "-n", auNS, "get", "egresspolicy", "audit-a", "-o", "jsonpath={.spec.enforcementMode}")); got != "Audit" {
		t.Fatalf("enforcementMode stored as %q", got)
	}
	dlEventually(t, 5*time.Minute, "Sandbox pod exists", func() (bool, string) {
		out, err := dlTry("-n", auNS, "get", "pod", auPod)
		return err == nil, out
	})
	dlKubectl(t, "-n", auNS, "wait", "pod/"+auPod, "pod/audit-origin", "--for=condition=Ready", "--timeout=300s")
	dlEventually(t, 2*time.Minute, "first request through the gateway", func() (bool, string) {
		st, r, body := auTry(auOnly, "GET", "/ok")
		return st == "200" && strings.Contains(body, "BOXE-AUDIT-ORIGIN"), st + " " + r + " " + body
	})
	dlEventually(t, 2*time.Minute, "wild.sub resolves and answers", func() (bool, string) {
		st, r, body := auTry(auWild, "GET", "/wild")
		return st == "200", st + " " + r + " " + body
	})

	// Status: the conflicting pair rejected, the rest accepted.
	t.Run("status", func(t *testing.T) {
		want := map[string]string{"audit-a": "True/Accepted", "enforce-e": "True/Accepted", "rej-a": "False/Conflict", "rej-b": "False/Conflict"}
		for name, w := range want {
			dlEventually(t, 2*time.Minute, name+" is "+w, func() (bool, string) {
				st, r, m := auCondition(t, name)
				return st+"/"+r == w, st + "/" + r + " " + m
			})
		}
		conflict := "conflict.example.test:443 is named by https (" + auNS + "/rej-a rules[1]), tlsPassthrough (" + auNS + "/rej-b rules[0])"
		for _, name := range []string{"rej-a", "rej-b"} {
			_, _, m := auCondition(t, name)
			if !strings.Contains(m, conflict) || !strings.Contains(m, "keeps denying the hosts it names") {
				t.Errorf("%s: message %q does not say what is wrong", name, m)
			}
		}
		// D41 as amended: the Audit rules the Enforce policy decides instead
		// are named, and only those.
		_, _, m := auCondition(t, "audit-a")
		for _, s := range []string{
			"For 1 Sandbox running now",
			"rules[1].http " + auShared + ":80 is decided by Enforce rule " + auNS + "/enforce-e rules[0].http " + auShared + ":80",
			"rules[2].http " + auWild + ":80 is decided by Enforce rule " + auNS + "/enforce-e rules[1].http *.sub." + auNS + ".svc.cluster.local:80",
		} {
			if !strings.Contains(m, s) {
				t.Errorf("audit-a: message %q lacks %q", m, s)
			}
		}
		if strings.Contains(m, auOnly) {
			t.Errorf("audit-a: an unshadowed rule is reported: %q", m)
		}
	})

	// Logs are read from a whole second on: keep the warm-up requests out.
	time.Sleep(2 * time.Second)
	m0 := dlMetrics(t)
	since := time.Now()
	cases := []auCase{
		// Audit alone: allowed, and recorded.
		{auOnly, "GET", "/ok", "200", "", "allow", "rule_matched", "Audit", false, "audit-a"},
		{auOnly, "POST", "/ok", "200", "", "allow", "route_not_matched", "Audit", true, "audit-a"},
		{auOnly, "GET", "/other", "200", "", "allow", "route_not_matched", "Audit", true, "audit-a"},
		{auOnly, "GET", "/x/../ok", "200", "", "allow", "path_not_canonical", "Audit", true, "audit-a"},
		// An Enforce policy on the same host takes precedence.
		{auShared, "GET", "/enforce", "200", "", "allow", "rule_matched", "Enforce", false, "enforce-e"},
		{auShared, "GET", "/audit", "403", "route_not_matched", "deny", "route_not_matched", "Enforce", false, "enforce-e"},
		{auShared, "POST", "/x", "403", "route_not_matched", "deny", "route_not_matched", "Enforce", false, "enforce-e"},
		{auShared, "GET", "/a/../enforce", "403", "path_not_canonical", "deny", "path_not_canonical", "Enforce", false, "enforce-e"},
		// An Enforce wildcard over an Audit exact name.
		{auWild, "GET", "/exact", "403", "route_not_matched", "deny", "route_not_matched", "Enforce", false, "enforce-e"},
		// Rejected policies deny every host they name, Audit or not.
		{auRejEnf, "GET", "/", "403", "policy_rejected", "deny", "policy_rejected", "Enforce", false, "rej-a"},
		{auRejAudit, "GET", "/", "403", "policy_rejected", "deny", "policy_rejected", "Enforce", false, "rej-b"},
		// A host nothing names.
		{auNone, "GET", "/ok", "403", "not_covered", "deny", "not_covered", "Enforce", false, ""},
	}
	t.Run("responses", func(t *testing.T) {
		for _, c := range cases {
			st, r, body := auTry(c.host, c.method, c.target)
			if st != c.status || r != c.reason || (c.status == "200" && !strings.Contains(body, "BOXE-AUDIT-ORIGIN")) {
				t.Errorf("%s %s %s: got %s %q %q, want %s %q", c.method, c.host, c.target, st, r, body, c.status, c.reason)
			}
		}
	})

	var ours []map[string]any
	t.Run("events", func(t *testing.T) {
		type key struct{ host, method, path string }
		dlEventually(t, time.Minute, "one request event per probe", func() (bool, string) {
			ours = nil
			for _, ev := range dlLines(t, "boxe.decision", since) {
				if dlStr(ev, "stage") == "request" && dlStr(ev, "sandbox.namespace") == auNS {
					ours = append(ours, ev)
				}
			}
			return len(ours) >= len(cases), fmt.Sprintf("%d events", len(ours))
		})
		byKey := map[key][]map[string]any{}
		for _, ev := range ours {
			k := key{dlStr(ev, "destination.host"), dlStr(ev, "request.method"), dlStr(ev, "request.path")}
			byKey[k] = append(byKey[k], ev)
		}
		for _, c := range cases {
			got := byKey[key{c.host, c.method, c.target}]
			if len(got) != 1 {
				t.Errorf("%s %s %s: %d events, want 1", c.method, c.host, c.target, len(got))
				continue
			}
			ev := got[0]
			wd := dlStr(ev, "would_deny")
			if dlStr(ev, "decision") != c.decision || dlStr(ev, "reason") != c.evReason || dlStr(ev, "mode") != c.mode ||
				(c.wouldDeny && wd != "true") || (!c.wouldDeny && wd != "") || dlStr(ev, "policy.name") != c.policy {
				t.Errorf("%s %s %s: event %s/%s mode %s would_deny %q policy %q, want %s/%s %s %v %q", c.method, c.host, c.target,
					dlStr(ev, "decision"), dlStr(ev, "reason"), dlStr(ev, "mode"), wd, dlStr(ev, "policy.name"),
					c.decision, c.evReason, c.mode, c.wouldDeny, c.policy)
			}
			if c.wouldDeny && (dlStr(ev, "verdict") != "Inspect" || dlStr(ev, "rule.index") != "0") {
				t.Errorf("%s %s %s: would-deny event %v", c.method, c.host, c.target, ev)
			}
			if c.evReason == "policy_rejected" && dlStr(ev, "policy.rejected") != "true" {
				t.Errorf("%s: policy.rejected not set: %v", c.host, ev)
			}
		}
	})

	t.Run("origin-saw-only-allowed", func(t *testing.T) {
		want := map[string]bool{}
		for _, c := range cases {
			if c.status == "200" {
				want["REQUEST "+c.host+" "+c.method+" "+c.target+" HTTP/1.1"] = true
			}
		}
		for _, l := range strings.Split(dlKubectl(t, "-n", auNS, "logs", "audit-origin", "--since-time="+since.UTC().Format(time.RFC3339)), "\n") {
			l = strings.TrimSpace(l)
			if l != "" && !want[l] {
				t.Errorf("the origin saw a request the policies deny: %s", l)
			}
			delete(want, l)
		}
		for l := range want {
			t.Errorf("the origin never saw allowed %s", l)
		}
	})

	t.Run("metrics", func(t *testing.T) {
		// boxe-extproc: each of our events counted in its series, by
		// reason and mode, among them the Audit allows of the two route
		// reasons.
		m1 := dlMetrics(t)
		want := map[string]float64{}
		for _, ev := range ours {
			want[dlSeries(ev)]++
		}
		for _, s := range []string{
			`boxe_decisions_total{component="egress-gateway",decision="allow",mode="Audit",reason="route_not_matched",stage="request",verdict="Inspect"}`,
			`boxe_decisions_total{component="egress-gateway",decision="allow",mode="Audit",reason="path_not_canonical",stage="request",verdict="Inspect"}`,
			`boxe_decisions_total{component="egress-gateway",decision="deny",mode="Enforce",reason="route_not_matched",stage="request",verdict="Inspect"}`,
			`boxe_decisions_total{component="egress-gateway",decision="deny",mode="Enforce",reason="policy_rejected",stage="request",verdict="Deny"}`,
		} {
			if want[s] == 0 {
				t.Errorf("no event of ours in %s", s)
			}
		}
		for s, w := range want {
			if d := m1[s] - m0[s]; d < w-0.5 {
				t.Errorf("%s grew by %v, want at least %v", s, d, w)
			} else if math.Abs(d-w) > 0.5 {
				t.Logf("%s grew by %v, %v of them ours", s, d, w)
			}
		}
		// boxe-controller: the rejected policies, by reason and mode. Other
		// suites' policies may be rejected too; at least ours are, and the
		// totals agree with the cluster's conditions.
		cm := auControllerMetrics(t)
		for _, s := range []string{
			`boxe_egress_policies{mode="Enforce",reason="Conflict",state="rejected"}`,
			`boxe_egress_policies{mode="Audit",reason="Conflict",state="rejected"}`,
			`boxe_egress_policies{mode="Audit",reason="Accepted",state="accepted"}`,
		} {
			if cm[s] < 1 {
				t.Errorf("%s = %v, want at least 1", s, cm[s])
			}
		}
		if cm["boxe_egress_policy_crd_schema_outdated"] != 0 {
			t.Errorf("schema reported outdated: %v", cm["boxe_egress_policy_crd_schema_outdated"])
		}
		var rejected float64
		for s, v := range cm {
			if strings.HasPrefix(s, "boxe_egress_policies{") && strings.Contains(s, `state="rejected"`) {
				rejected += v
			}
		}
		out := dlKubectl(t, "get", "egresspolicies", "-A", "-o", `jsonpath={range .items[*]}{.status.conditions[?(@.type=="Accepted")].status}{"\n"}{end}`)
		if n := float64(strings.Count(out, "False")); n != rejected {
			t.Errorf("boxe_egress_policies counts %v rejected, the cluster has %v", rejected, n)
		}
	})

	t.Run("schema-skew-reported", func(t *testing.T) {
		crdFile := crdPath("boxe.samueltorres.github.io_egresspolicies.yaml")
		restore := func() {
			if out, err := dlTry("apply", "--server-side", "--force-conflicts", "--field-manager=boxe-e2e-audit", "-f", crdFile); err != nil {
				t.Errorf("restoring the EgressPolicy CRD: %v\n%s", err, out)
			}
		}
		t.Cleanup(restore)
		names := []string{"audit-a", "enforce-e", "rej-a"}
		before := map[string]string{}
		for _, name := range names {
			st, r, m := auCondition(t, name)
			before[name] = st + "/" + r + " " + m
		}
		writesBefore := auControllerMetrics(t)[`boxe_egress_policy_status_writes_total{result="ok"}`]
		// A downgrade: the CRD revision guard (D82) refuses it, so it is
		// suspended for the window.
		resume := suspendCRDGuard(t)
		dlKubectl(t, "annotate", "crd", "egresspolicies.boxe.samueltorres.github.io", "--overwrite", "boxe.samueltorres.github.io/schema-revision=1")
		dlEventually(t, 2*time.Minute, "boxe_egress_policy_crd_schema_outdated is 1 under skew", func() (bool, string) {
			v := auControllerMetrics(t)["boxe_egress_policy_crd_schema_outdated"]
			return v == 1, fmt.Sprint(v)
		})
		dlEventually(t, 2*time.Minute, "the Audit policy allows nothing under skew", func() (bool, string) {
			st, r, _ := auTry(auOnly, "POST", "/skew")
			return st != "200" && (st == "0" || r == "policy_unknown"), st + " " + r
		})
		// D81: no status is written from an untrusted state.
		time.Sleep(5 * time.Second)
		for _, name := range names {
			st, r, m := auCondition(t, name)
			if got := st + "/" + r + " " + m; got != before[name] {
				t.Errorf("%s: condition written under skew: %s, was %s", name, got, before[name])
			}
		}
		if v := auControllerMetrics(t)[`boxe_egress_policy_status_writes_total{result="ok"}`]; v != writesBefore {
			t.Errorf("status writes under skew: %v, was %v", v, writesBefore)
		}
		restore()
		resume()
		dlEventually(t, 2*time.Minute, "audit-a Accepted again", func() (bool, string) {
			st, r, m := auCondition(t, "audit-a")
			return st == "True" && r == "Accepted", st + "/" + r + " " + m
		})
		dlEventually(t, 2*time.Minute, "boxe_egress_policy_crd_schema_outdated is 0 after restoring", func() (bool, string) {
			v := auControllerMetrics(t)["boxe_egress_policy_crd_schema_outdated"]
			return v == 0, fmt.Sprint(v)
		})
		dlEventually(t, 2*time.Minute, "Audit allows again", func() (bool, string) {
			st, r, _ := auTry(auOnly, "POST", "/after-skew")
			return st == "200", st + " " + r
		})
		if st, r, _ := auCondition(t, "rej-a"); st != "False" || r != "Conflict" {
			t.Errorf("rej-a after restoring: %s/%s", st, r)
		}
	})
}
