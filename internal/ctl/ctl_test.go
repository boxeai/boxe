package ctl

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func runCmd(t *testing.T, stdin string, args ...string) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := Run(args, Env{Stdin: strings.NewReader(stdin), Stdout: &out, Stderr: &errOut, Version: "test"})
	return code, out.String(), errOut.String()
}

// TestExamples is the CI check that every example policy in the repo
// (EgressPolicy and IngressPolicy) has a test file next to it (<name>.tests.yaml) that passes, and lints with no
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
		if strings.Contains(string(data), "kind: EgressPolicy") || strings.Contains(string(data), "kind: IngressPolicy") {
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
		// A credential, with the reminder that the grant table must grant it.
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

// TestSentinelIgnored: boxectl drops the schema sentinel, so the
// install manifests lint clean and no decision comes from it.
func TestSentinelIgnored(t *testing.T) {
	sentinel := "../../deploy/charts/boxe/templates/schema-sentinel.yaml"
	ingressSentinel := "../../deploy/charts/boxe/templates/ingress-schema-sentinel.yaml"
	if code, out, errOut := runCmd(t, "", "lint", "--fail-on", "info", "-f", sentinel, "-f", ingressSentinel); code != ExitOK || !strings.Contains(out, "0 policies") {
		t.Errorf("lint of the sentinels: exit %d\n%s%s", code, out, errOut)
	}
	if code, out, errOut := runCmd(t, "", "lint", "--fail-on", "info", "-f", sentinel, "-f", "../../examples/egress-policies/coding-agent.yaml"); code == ExitUsage || strings.Contains(out, "boxe-schema-sentinel") {
		t.Errorf("lint with the sentinel: exit %d\n%s%s", code, out, errOut)
	}
	code, out, errOut := runCmd(t, "", "explain", "-f", sentinel, "-n", "boxe-system", "-l", "boxe.boxeai.github.io/schema-sentinel=never",
		"GET", "http://sentinel.invalid/boxe-schema-sentinel")
	if code != ExitOK || !strings.Contains(out, "NoPolicy") || strings.Contains(out, "boxe-schema-sentinel ") {
		t.Errorf("explain with the sentinel: exit %d\n%s%s", code, out, errOut)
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
	// version names the schema revision.
	if code, out, _ := runCmd(t, "", "version"); code != ExitOK || !strings.Contains(out, "schema revision 7") {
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

// --ingress-domain and --ingress-audience decide with the install's ingress
// domain and audience: a sandboxToken rule for another domain is Invalid
// under the default and valid under its own.
func TestIngressDomainFlag(t *testing.T) {
	pol := `apiVersion: boxe.boxeai.github.io/v1alpha1
kind: EgressPolicy
metadata: {name: a2a, namespace: research}
spec:
  sandboxSelector: {matchLabels: {boxe.dev/profile: a2a}}
  rules:
  - https:
      hosts: ["*.research.agents.example.test"]
      routes: [{methods: [POST], paths: [/a2a]}]
      effects:
        sandboxToken: {audience: agents-ingress}
`
	explain := []string{"explain", "-f", "-", "-n", "research", "-l", "boxe.dev/profile=a2a", "POST", "https://8080-peer.research.agents.example.test/a2a"}
	code, out, errOut := runCmd(t, pol, explain...)
	if code == 0 || !strings.Contains(out+errOut, "ingress domain") {
		t.Fatalf("default install: exit %d, want the policy refused for the ingress domain\n%s%s", code, out, errOut)
	}
	code, out, errOut = runCmd(t, pol, "lint", "-f", "-", "--fail-on", "error")
	if code == 0 {
		t.Fatalf("lint with the default install: exit 0, want an error\n%s%s", out, errOut)
	}
	flags := []string{"--ingress-domain", "agents.example.test", "--ingress-audience", "agents-ingress"}
	code, out, errOut = runCmd(t, pol, append(explain, flags...)...)
	if code != 0 || !strings.Contains(out, "allow") {
		t.Fatalf("own install: exit %d, want an allow\n%s%s", code, out, errOut)
	}
	code, out, errOut = runCmd(t, pol, append([]string{"lint", "-f", "-", "--fail-on", "error"}, flags...)...)
	if code != 0 {
		t.Fatalf("lint with its own install: exit %d\n%s%s", code, out, errOut)
	}
	code, _, errOut = runCmd(t, pol, "lint", "-f", "-", "--ingress-domain", "Not_A_Domain")
	if code == 0 || !strings.Contains(errOut, "ingress domain") {
		t.Fatalf("bad --ingress-domain: exit %d: %s", code, errOut)
	}
}

// IngressPolicy test files: a policy a cluster would not apply fails the
// file without running it; a file mixing tests and ingress, or a case with
// no caller or two, is malformed (exit 2).
func TestIngressTestFileProblems(t *testing.T) {
	dir := t.TempDir()
	good := writeFile(t, dir, "good.yaml", `apiVersion: boxe.boxeai.github.io/v1alpha1
kind: IngressPolicy
metadata: {name: p, namespace: ns}
spec:
  sandboxSelector: {matchLabels: {boxe.dev/app: a}}
  rules: [{ports: [8080], from: [{creator: {}}]}]
`)
	unknown := writeFile(t, dir, "unknown.yaml", `apiVersion: boxe.boxeai.github.io/v1alpha1
kind: IngressPolicy
metadata: {name: p, namespace: ns}
spec:
  sandboxSelector: {matchLabels: {boxe.dev/app: a}}
  rules: [{ports: [8080], from: [{creater: {}}]}]
`)
	cases := `namespace: ns
ingress:
- target: {name: t, labels: {boxe.dev/app: a}, creator: alice}
  allow: [{port: 8080, person: {username: alice}}]
  deny: [{port: 8080, person: {username: bob}}]
`
	tf := writeFile(t, dir, "ok.tests.yaml", "policies: [good.yaml]\n"+cases)
	if code, out, errOut := runCmd(t, "", "test", tf); code != ExitOK {
		t.Fatalf("good file: exit %d\n%s%s", code, out, errOut)
	}
	tf = writeFile(t, dir, "bad.tests.yaml", "policies: [unknown.yaml]\n"+cases)
	code, out, _ := runCmd(t, "", "test", tf)
	if code != ExitFailed || !strings.Contains(out, "not run") || !strings.Contains(out, "creater") {
		t.Fatalf("policy with an unknown field: exit %d, want the file not run\n%s", code, out)
	}
	_, _ = good, unknown
	for name, body := range map[string]string{
		"both kinds":  "policies: [good.yaml]\ntests:\n- labels: {}\n  allow: [GET https://a.example/]\n" + cases[len("namespace: ns\n"):],
		"no caller":   "policies: [good.yaml]\ningress:\n- target: {name: t, labels: {}}\n  deny: [{port: 8080}]\n",
		"two callers": "policies: [good.yaml]\ningress:\n- target: {name: t, labels: {}}\n  deny: [{port: 8080, service: spiffe://x/y, person: {username: a}}]\n",
		"no port":     "policies: [good.yaml]\ningress:\n- target: {name: t, labels: {}}\n  deny: [{service: spiffe://x/y}]\n",
	} {
		tf := writeFile(t, dir, "x.tests.yaml", body)
		if code, out, errOut := runCmd(t, "", "test", tf); code != ExitUsage {
			t.Errorf("%s: exit %d, want %d\n%s%s", name, code, ExitUsage, out, errOut)
		}
	}
	if code, out, errOut := runCmd(t, "", "explain", "-f", "../../examples/egress-policies/coding-agent.yaml", "--person", "a", "INGRESS", "8080"); code != ExitUsage {
		t.Errorf("no IngressPolicy: exit %d\n%s%s", code, out, errOut)
	}
}

// TestExplainIngress: explain decides a call to a Sandbox with the Ingress
// Gateway's code, says which from entry decided and why the others did
// not match, and refuses flags that belong to the other gateway.
func TestExplainIngress(t *testing.T) {
	dir := "../../examples/ingress-policies"
	code, out, errOut := runCmd(t, "", "explain", "-f", dir, "-n", "research", "-l", "boxe.dev/profile=web-app", "--creator", "alice",
		"--person", "bob", "--groups", "research-team", "INGRESS", "8080")
	for _, want := range []string{"decision  allow", "research/web-app rules[0].from[1].groups port 8080",
		`rules[0].from[0].creator: no match: the person's username "bob" is not the creator "alice"`,
		"rules[0].from[2].spiffeIDs: no match: spiffeIDs matches services only; the Caller is a person"} {
		if code != ExitOK || !strings.Contains(out, want) {
			t.Errorf("allowed call: exit %d, want %q\n%s%s", code, want, out, errOut)
		}
	}
	code, out, _ = runCmd(t, "", "explain", "-o", "json", "-f", dir, "-n", "research", "-l", "boxe.dev/profile=reviewer",
		"--sandbox", "elsewhere/c", "--sandbox-labels", "boxe.dev/profile=reviewer-client", "INGRESS", "8080")
	var ex ingressExplanation
	if err := json.Unmarshal([]byte(out), &ex); code != ExitOK || err != nil || ex.Decision != "deny" || ex.Reason != "NoMatchingRule" ||
		len(ex.Entries) != 2 || !strings.Contains(ex.Entries[0].Why, "namespace elsewhere") || ex.CallerKind != "Sandbox" {
		t.Errorf("Sandbox in another namespace: exit %d %+v\n%s", code, ex, out)
	}
	code, out, _ = runCmd(t, "", "explain", "-f", dir, "-n", "research", "-l", "boxe.dev/profile=reviewer", "--service", "spiffe://boxe.local/ns/a/sa/b", "INGRESS", "9090")
	if code != ExitOK || !strings.Contains(out, "no rule of the selected policies names port 9090; they name 8080") {
		t.Errorf("port no rule names: exit %d\n%s", code, out)
	}
	code, out, _ = runCmd(t, "", "explain", "-f", dir, "-n", "research", "-l", "boxe.dev/profile=batch", "--person", "alice", "INGRESS", "8080")
	if code != ExitOK || !strings.Contains(out, "NoPolicy") {
		t.Errorf("no policy: exit %d\n%s", code, out)
	}

	bad := writeFile(t, t.TempDir(), "bad.yaml", `apiVersion: boxe.boxeai.github.io/v1alpha1
kind: IngressPolicy
metadata: {name: p, namespace: ns}
spec:
  sandboxSelector: {}
  rules: [{ports: [8080], from: [{creater: {}}]}]
`)
	if code, _, errOut := runCmd(t, "", "explain", "-f", bad, "-n", "ns", "--person", "a", "INGRESS", "8080"); code != ExitFailed || !strings.Contains(errOut, "creater") {
		t.Errorf("invalid policy: exit %d\n%s", code, errOut)
	}
	for name, args := range map[string][]string{
		"no caller":           {"INGRESS", "8080"},
		"two callers":         {"--person", "a", "--service", "spiffe://boxe.local/ns/a/sa/b", "INGRESS", "8080"},
		"port 0":              {"--person", "a", "INGRESS", "0"},
		"as-enforce":          {"--person", "a", "--as-enforce", "INGRESS", "8080"},
		"caller flag on HTTP": {"--person", "a", "GET", "https://a.example.com/"},
		"labels without name": {"--sandbox-labels", "boxe.dev/a=b", "INGRESS", "8080"},
		"no EgressPolicy":     {"GET", "https://a.example.com/"},
	} {
		if code, out, errOut := runCmd(t, "", append([]string{"explain", "-f", dir, "-n", "research"}, args...)...); code != ExitUsage {
			t.Errorf("%s: exit %d, want %d\n%s%s", name, code, ExitUsage, out, errOut)
		}
	}
	if code, out, errOut := runCmd(t, "", "explain", "-f", "../../examples/egress-policies/coding-agent.yaml", "--person", "a", "INGRESS", "8080"); code != ExitUsage {
		t.Errorf("no IngressPolicy: exit %d\n%s%s", code, out, errOut)
	}
}

// TestLintIngress: lint reads EgressPolicies and IngressPolicies from one
// file, and reports IngressPolicy findings by kind.
func TestLintIngress(t *testing.T) {
	dir := t.TempDir()
	both := writeFile(t, dir, "both.yaml", `apiVersion: boxe.boxeai.github.io/v1alpha1
kind: EgressPolicy
metadata: {name: p, namespace: ns}
spec:
  sandboxSelector: {}
  rules: [{https: {hosts: [a.example.com]}}]
---
apiVersion: boxe.boxeai.github.io/v1alpha1
kind: IngressPolicy
metadata: {name: p, namespace: ns}
spec:
  sandboxSelector: {}
  rules:
  - ports: [8080]
    from: [{groups: [a, b]}, {groups: [a]}]
`)
	code, out, errOut := runCmd(t, "", "lint", "-o", "json", "--fail-on", "warning", "-f", both)
	var r lintReport
	if err := json.Unmarshal([]byte(out), &r); code != ExitFailed || err != nil || len(r.Findings) != 1 ||
		r.Findings[0].Kind != "IngressPolicy" || r.Findings[0].Code != "BX402" || r.Findings[0].Field != "spec.rules[0].from[1]" {
		t.Errorf("lint: exit %d %+v\n%s%s", code, r, out, errOut)
	}
	// An EgressPolicy test file decides with the file's EgressPolicy only.
	tf := writeFile(t, dir, "p.tests.yaml", "policies: [both.yaml]\nnamespace: ns\ntests:\n- labels: {}\n  allow: [GET https://a.example.com/]\n")
	if code, out, errOut := runCmd(t, "", "test", tf); code != ExitOK {
		t.Errorf("egress test over a mixed file: exit %d\n%s%s", code, out, errOut)
	}
}
