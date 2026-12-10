package ctl

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/boxeai/boxe/api/v1alpha1"
	"github.com/boxeai/boxe/internal/policy"
)

func runCmd(t *testing.T, stdin string, args ...string) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := Run(args, Env{Stdin: strings.NewReader(stdin), Stdout: &out, Stderr: &errOut, Version: "test"})
	return code, out.String(), errOut.String()
}

// TestExamples is the CI check that every example policy in the repo
// has a test file next to it (<name>.tests.yaml) that passes, and lints with no
// error or warning.
func TestExamples(t *testing.T) {
	root := "../../examples"
	var policies, tests []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || filepath.Ext(p) != ".yaml" {
			return err
		}
		if strings.HasSuffix(p, ".tests.yaml") {
			tests = append(tests, p)
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if strings.Contains(string(data), "kind: EgressPolicy") {
			policies = append(policies, p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(policies) == 0 {
		t.Fatal("no example policies found")
	}
	for _, p := range policies {
		tf := strings.TrimSuffix(p, ".yaml") + ".tests.yaml"
		if _, err := os.Stat(tf); err != nil {
			t.Errorf("example policy %s has no test file %s", p, tf)
		}
	}
	code, out, errOut := runCmd(t, "", append([]string{"test"}, tests...)...)
	if code != ExitOK {
		t.Errorf("boxectl test examples: exit %d\n%s%s", code, out, errOut)
	}
	code, out, errOut = runCmd(t, "", "lint", "--fail-on", "warning", "-f", root)
	if code != ExitOK {
		t.Errorf("boxectl lint examples: exit %d\n%s%s", code, out, errOut)
	}
}

func writeFile(t *testing.T, dir, name, data string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestTestMismatch(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "p.yaml", `apiVersion: boxe.boxeai.github.io/v1alpha1
kind: EgressPolicy
metadata: {name: p, namespace: ns}
spec:
  sandboxSelector: {matchLabels: {app: a}}
  enforcementMode: Audit
  rules:
  - https:
      hosts: [x.example.com]
      routes: [{methods: [GET]}]
`)
	good := writeFile(t, dir, "good.tests.yaml", `policies: [p.yaml]
tests:
- namespace: ns
  labels: {app: a}
  allow: [GET https://x.example.com/]
  audit: [{request: POST https://x.example.com/, reason: NoMatchingRoute, policy: p, rule: 0, mode: Audit}]
`)
	if code, out, _ := runCmd(t, "", "test", good); code != ExitOK {
		t.Fatalf("good: exit %d\n%s", code, out)
	}
	// The same file as if the policy were Enforce: the audit case fails.
	code, out, _ := runCmd(t, "", "test", "--as-enforce", good)
	if code != ExitFailed || !strings.Contains(out, "want decision audit, got deny") {
		t.Errorf("--as-enforce: exit %d\n%s", code, out)
	}
	bad := writeFile(t, dir, "bad.tests.yaml", `policies: [p.yaml]
tests:
- namespace: ns
  labels: {app: a}
  allow: [{request: GET https://x.example.com/, verdict: Passthrough}]
  deny: [GET https://y.example.com/]
- namespace: ns
  labels: {app: b}
  allow: [GET https://x.example.com/]
`)
	code, out, _ = runCmd(t, "", "test", "-o", "json", bad)
	if code != ExitFailed {
		t.Fatalf("bad: exit %d\n%s", code, out)
	}
	var report testReport
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatal(err)
	}
	if report.Passed != 1 || report.Failed != 2 {
		t.Errorf("passed %d failed %d, want 1 and 2\n%s", report.Passed, report.Failed, out)
	}
	// A test file that makes no sense is a usage error.
	for name, data := range map[string]string{
		"unknown field": "policies: [p.yaml]\ntests: [{labels: {}, alow: [GET https://a.b/]}]\n",
		"bad reason":    "policies: [p.yaml]\ntests: [{labels: {}, deny: [{request: GET https://a.b/, reason: Nope}]}]\n",
		"no labels":     "policies: [p.yaml]\ntests: [{deny: [GET https://a.b/]}]\n",
		"audit on TLS":  "policies: [p.yaml]\ntests: [{labels: {}, audit: [TLS a.b]}]\n",
		"bad request":   "policies: [p.yaml]\ntests: [{labels: {}, deny: [GET a.b]}]\n",
	} {
		f := writeFile(t, dir, "x.tests.yaml", data)
		if code, _, _ := runCmd(t, "", "test", f); code != ExitUsage {
			t.Errorf("%s: exit %d, want %d", name, code, ExitUsage)
		}
	}
	// A policy the API server would refuse fails the file, unrun.
	writeFile(t, dir, "p.yaml", "apiVersion: boxe.boxeai.github.io/v1alpha1\nkind: EgressPolicy\nmetadata: {name: p, namespace: ns}\nspec: {sandboxSelector: {}, rules: [{https: {hosts: [x.example.com], extra: 1}}]}\n")
	code, out, _ = runCmd(t, "", "test", good)
	if code != ExitFailed || !strings.Contains(out, "not run") || !strings.Contains(out, "unknown field") {
		t.Errorf("invalid policy: exit %d\n%s", code, out)
	}
}

func TestExplain(t *testing.T) {
	ex := func(args ...string) string {
		t.Helper()
		code, out, errOut := runCmd(t, "", append([]string{"explain", "-f", "../lint/testdata/mixed.yaml"}, args...)...)
		if code != ExitOK {
			t.Fatalf("explain %v: exit %d\n%s%s", args, code, out, errOut)
		}
		return out
	}
	cases := []struct {
		args []string
		want []string
	}{
		// The deciding pattern, and a less specific one that adds
		// nothing.
		{[]string{"-n", "t", "-l", "app=web", "GET", "https://api.example.com/v1/x"},
			[]string{"decision      allow", "host pattern  api.example.com", "template      /v1/**", "*.example.com:443 also matches api.example.com but adds nothing"}},
		// An Enforce rule decided and an Audit rule was shadowed.
		{[]string{"-n", "t", "-l", "app=web", "GET", "https://www.example.com/static/a"},
			[]string{"host pattern  *.example.com", "mode          Enforce", "Audit rule t/trial rules[0].https www.example.com:443 is shadowed here", "switching its policy to Enforce can change this decision"}},
		// The same request as if Audit were Enforce.
		{[]string{"-n", "t", "-l", "app=web", "--as-enforce", "GET", "https://www.example.com/x"},
			[]string{"every Audit policy as Enforce", "decision      deny", "host pattern  www.example.com"}},
		// An Audit would-deny.
		{[]string{"-n", "t", "-l", "app=web", "GET", "https://anything.org/"},
			[]string{"decision      audit", "mode          Audit", "Enforce would deny it with NoMatchingRoute"}},
		// A method no route allows.
		{[]string{"-n", "t", "-l", "app=x", "TRACE", "https://api.example.com/v1/x"},
			[]string{"decision      deny", `method "TRACE" not supported by routes`}},
		// A credential, with the reminder that a Credential Grant must allow it.
		{[]string{"-n", "u", "-l", "role=human", "GET", "http://c.example.org/"},
			[]string{"credential    authorization=boxe-secret://k8s.boxe.dev/u/c/token (replaces header authorization from boxe-secret://k8s.boxe.dev/u/c/token (each only when the request carries it))",
				"namespace policy must grant"}},
		// TRACE never gets past a credential rule, routes or not.
		{[]string{"-n", "u", "-l", "role=human", "TRACE", "http://c.example.org/"},
			[]string{"decision      deny", "never allowed on a host whose rules carry a credential", "credential    none"}},
		// The query is not matched.
		{[]string{"-n", "t", "-l", "app=web", "GET", "https://api.example.com/v1/x?service=git-receive-pack"},
			[]string{"decision      allow", "query ignored for matching"}},
		// Rejected policies for this Sandbox.
		{[]string{"-n", "u", "-l", "role=bot", "GET", "https://a.example.org/"},
			[]string{"decision      deny", "PolicyRejected", "Rejected for this Sandbox", "u/keyed"}},
		// tlsPassthrough is decided as a connection.
		{[]string{"-n", "t", "-l", "app=web", "TLS", "pinned.other.org:443"},
			[]string{"verdict       Passthrough"}},
		{[]string{"-n", "t", "-l", "app=web", "GET", "https://pinned.other.org/"},
			[]string{"decision      deny", "the host is tlsPassthrough"}},
	}
	for _, c := range cases {
		out := squash(ex(c.args...))
		for _, w := range c.want {
			if !strings.Contains(out, squash(w)) {
				t.Errorf("explain %v: missing %q in\n%s", c.args, w, out)
			}
		}
	}
	// JSON carries the same fields.
	code, out, _ := runCmd(t, "", "explain", "-o", "json", "-f", "../lint/testdata/mixed.yaml", "-n", "u", "-l", "role=human", "GET", "http://c.example.org/")
	var e explanation
	if code != ExitOK || json.Unmarshal([]byte(out), &e) != nil || e.Credential != "authorization=boxe-secret://k8s.boxe.dev/u/c/token" || e.Rule == nil || *e.Rule != 2 || e.decision.Host != "c.example.org" {
		t.Errorf("json: exit %d %+v\n%s", code, e, out)
	}
	// An invalid set is refused.
	if code, _, _ := runCmd(t, "", "explain", "-f", "../lint/testdata/broken.yaml", "GET", "https://a.example.net/"); code != ExitFailed {
		t.Errorf("explain over an invalid set: exit %d", code)
	}
}

func TestLintExit(t *testing.T) {
	if code, out, _ := runCmd(t, "", "lint", "-f", "../lint/testdata/mixed.yaml"); code != ExitFailed || !strings.Contains(out, "BX101") {
		t.Errorf("lint mixed: exit %d\n%s", code, out)
	}
	if code, _, _ := runCmd(t, "", "lint", "--fail-on", "never", "-f", "../lint/testdata/mixed.yaml"); code != ExitOK {
		t.Errorf("--fail-on never: exit %d", code)
	}
	if code, out, _ := runCmd(t, "", "lint", "--list"); code != ExitOK || !strings.Contains(out, "audit-switch-changes") {
		t.Errorf("--list: exit %d\n%s", code, out)
	}
	data, err := os.ReadFile("../../examples/egress-policies/coding-agent.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if code, out, _ := runCmd(t, string(data), "lint", "-f", "-"); code != ExitOK || !strings.Contains(out, "BX302") {
		t.Errorf("lint from stdin: exit %d\n%s", code, out)
	}
	for _, args := range [][]string{{"lint"}, {"nope"}, {"explain", "-f", "x", "GET"}, {"test"}, {"lint", "-o", "yaml", "-f", "x"}} {
		if code, _, _ := runCmd(t, "", args...); code != ExitUsage {
			t.Errorf("%v: exit %d, want %d", args, code, ExitUsage)
		}
	}
}

// squash collapses runs of spaces, so that checks do not depend on column
// widths.
func squash(s string) string {
	return strings.Join(strings.FieldsFunc(s, func(r rune) bool { return r == ' ' }), " ")
}

// TestAmendments covers lint's exit codes and the decider's later rules.
func TestAmendments(t *testing.T) {
	// The Audit discovery recipe: exit 0 by default, 1 with --fail-on
	// warning.
	if code, out, _ := runCmd(t, "", "lint", "-f", "../lint/testdata/discovery.yaml"); code != ExitOK {
		t.Errorf("discovery recipe: exit %d\n%s", code, out)
	}
	if code, out, _ := runCmd(t, "", "lint", "--fail-on", "warning", "-f", "../lint/testdata/discovery.yaml"); code != ExitFailed {
		t.Errorf("discovery recipe, --fail-on warning: exit %d\n%s", code, out)
	}
	// The credential-on-switch case exits non-zero.
	code, out, _ := runCmd(t, "", "lint", "-f", "../lint/testdata/mixed.yaml")
	if code != ExitFailed || !strings.Contains(out, "cred/keyed-trial: spec.rules[0].https: error BX101") {
		t.Errorf("credential on switch: exit %d\n%s", code, out)
	}
	// version names the API version.
	if code, out, _ := runCmd(t, "", "version"); code != ExitOK || !strings.Contains(out, "boxe.boxeai.github.io/v1alpha1") {
		t.Errorf("version: %q", out)
	}
	// -n sets the default namespace of the groups as well as the
	// policies.
	dir := t.TempDir()
	writeFile(t, dir, "p.yaml", "apiVersion: boxe.boxeai.github.io/v1alpha1\nkind: EgressPolicy\nmetadata: {name: p}\nspec: {sandboxSelector: {}, rules: [{https: {hosts: [x.example.com]}}]}\n")
	f := writeFile(t, dir, "t.tests.yaml", "policies: [p.yaml]\nnamespace: one\ntests: [{labels: {}, allow: [{request: GET https://x.example.com/, policy: two/p}]}]\n")
	if code, out, _ := runCmd(t, "", "test", f); code != ExitFailed {
		t.Errorf("without -n the policy is in one, the group too, and policy two/p is not it: exit %d\n%s", code, out)
	}
	if code, out, _ := runCmd(t, "", "test", "-n", "two", f); code != ExitOK {
		t.Errorf("-n two: exit %d\n%s", code, out)
	}
}

func TestExplainLive(t *testing.T) {
	policies := []*v1alpha1.EgressPolicy{
		{
			ObjectMeta: metav1.ObjectMeta{Namespace: "research", Name: "model-api"},
			Spec: v1alpha1.EgressPolicySpec{
				SandboxSelector: metav1.LabelSelector{MatchLabels: map[string]string{"boxe.dev/class": "model-agent"}},
				Rules: []v1alpha1.EgressRule{{
					HTTPS: &v1alpha1.HTTPSRule{
						Hosts: []v1alpha1.HostPattern{"api.anthropic.com"},
						Routes: []v1alpha1.Route{{
							Methods: []v1alpha1.Method{"POST"},
							Paths:   []string{"/v1/messages"},
						}},
					},
				}},
			},
		},
		{
			ObjectMeta: metav1.ObjectMeta{Namespace: "research", Name: "audit-pkg"},
			Spec: v1alpha1.EgressPolicySpec{
				SandboxSelector: metav1.LabelSelector{MatchLabels: map[string]string{"boxe.dev/sandbox": "agent-1"}},
				EnforcementMode: v1alpha1.EnforcementModeAudit,
				Rules: []v1alpha1.EgressRule{{
					HTTPS: &v1alpha1.HTTPSRule{
						Hosts:  []v1alpha1.HostPattern{"registry.npmjs.org"},
						Routes: []v1alpha1.Route{{Methods: []v1alpha1.Method{"GET"}, Paths: []string{"/allowed"}}},
					},
				}},
			},
		},
		{
			ObjectMeta: metav1.ObjectMeta{Namespace: "research", Name: "bad-policy"},
			Spec: v1alpha1.EgressPolicySpec{
				SandboxSelector: metav1.LabelSelector{MatchLabels: map[string]string{"boxe.dev/class": "model-agent"}},
				Rules: []v1alpha1.EgressRule{{
					HTTPS: &v1alpha1.HTTPSRule{Hosts: []v1alpha1.HostPattern{"broken.example.com"}},
				}},
			},
		},
	}

	var gotReq LiveExplainRequest
	calls := 0
	runLive := func(live *LiveSandbox, liveErr error, args ...string) (int, string, string) {
		t.Helper()
		var out, errOut bytes.Buffer
		code := Run(args, Env{
			Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errOut, Version: "test",
			ExplainLive: func(_ context.Context, req LiveExplainRequest) (*LiveSandbox, error) {
				calls++
				gotReq = req
				return live, liveErr
			},
		})
		return code, out.String(), errOut.String()
	}

	live := &LiveSandbox{
		Namespace: "research",
		Labels:    map[string]string{"boxe.dev/class": "model-agent", "boxe.dev/sandbox": "agent-1"},
		Policies:  policies,
		Invalid: map[policy.PolicyRef][]string{
			{Namespace: "research", Name: "bad-policy"}: {"fields this gateway does not know: extra"},
		},
	}

	// Allow case + flag forwarding (--kubeconfig, --context, --namespace).
	code, out, errOut := runLive(live, nil, "explain", "--sandbox", "agent-1", "--namespace", "research", "--kubeconfig", "/tmp/kc", "--context", "ctx", "POST", "https://api.anthropic.com/v1/messages")
	if code != ExitOK || errOut != "" {
		t.Fatalf("live allow: exit %d stderr=%q", code, errOut)
	}
	if gotReq.Sandbox != "agent-1" || gotReq.Namespace != "research" || gotReq.Kubeconfig != "/tmp/kc" || gotReq.Context != "ctx" {
		t.Fatalf("unexpected LiveExplainRequest: %+v", gotReq)
	}
	if !strings.Contains(squash(out), "decision allow") || !strings.Contains(out, "research/model-api") {
		t.Fatalf("live allow output:\n%s", out)
	}

	// Audit would-deny case + JSON output matches offline explanation schema.
	code, out, errOut = runLive(live, nil, "explain", "--sandbox", "agent-1", "-o", "json", "GET", "https://registry.npmjs.org/other")
	if code != ExitOK || errOut != "" {
		t.Fatalf("live audit json: exit %d stderr=%q", code, errOut)
	}
	var ex explanation
	if err := json.Unmarshal([]byte(out), &ex); err != nil {
		t.Fatalf("invalid json: %v\n%s", err, out)
	}
	if ex.Decision != outcomeAudit || !ex.WouldDeny || ex.Policy != "research/audit-pkg" {
		t.Fatalf("unexpected audit explanation: %+v", ex)
	}

	// --as-enforce turns audit into deny.
	code, out, _ = runLive(live, nil, "explain", "--sandbox", "agent-1", "--as-enforce", "GET", "https://registry.npmjs.org/other")
	if code != ExitOK || !strings.Contains(squash(out), "decision deny") {
		t.Fatalf("live --as-enforce:\n%s", out)
	}

	// Cluster policy with unknown field is reported as PolicyRejected, not fatal.
	code, out, _ = runLive(live, nil, "explain", "--sandbox", "agent-1", "GET", "https://broken.example.com/")
	if code != ExitOK || !strings.Contains(out, "PolicyRejected") || !strings.Contains(out, "research/bad-policy") {
		t.Fatalf("live rejected policy:\n%s", out)
	}

	// Cluster lookup error exits 1.
	code, _, errOut = runLive(nil, errors.New(`no Sandbox "missing" in namespace research`), "explain", "--sandbox", "missing", "GET", "https://api.anthropic.com/")
	if code != ExitFailed || !strings.Contains(errOut, `no Sandbox "missing"`) {
		t.Fatalf("live error: exit %d stderr=%q", code, errOut)
	}

	// Usage errors exit 2 and never call ExplainLive.
	callsBefore := calls
	for _, args := range [][]string{
		{"explain", "--sandbox", "agent-1", "-f", "p.yaml", "GET", "https://example.com/"},
		{"explain", "--sandbox", "agent-1", "-l", "boxe.dev/class=x", "GET", "https://example.com/"},
		{"explain", "--sandbox", "agent-1", "-l", "", "GET", "https://example.com/"},
		{"explain", "--kubeconfig", "/tmp/kc", "-f", "p.yaml", "GET", "https://example.com/"},
		{"explain", "--context", "ctx", "-f", "p.yaml", "GET", "https://example.com/"},
		{"explain", "GET", "https://example.com/"},
		{"explain", "--sandbox", "BAD_NAME", "GET", "https://example.com/"},
	} {
		code, _, _ := runLive(live, nil, args...)
		if code != ExitUsage {
			t.Errorf("%v: exit %d, want %d", args, code, ExitUsage)
		}
	}
	if calls != callsBefore {
		t.Errorf("usage errors called ExplainLive %d times", calls-callsBefore)
	}
}
