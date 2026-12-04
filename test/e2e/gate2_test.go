//go:build e2e

// P2.G, the phase 2 gate: every "Done when" line of P2.G, from inside a Kata Guest (the
// boxe base image, with its own git, curl and Python) through boxe-node's
// Tunnel, the real boxe-egress and boxe-credprovider-k8s, against upstreams
// on the control plane that require the real credential
// (testdata/gate2.yaml, gate2_upstream.py, gate2_probe.py):
//
//  1. a model API call (POST /v1/messages) succeeds with a Placeholder key,
//     from Python over HTTP/1.1 and from curl over HTTP/2; without a key
//     the upstream answers 401; another path on the same host is denied
//     and never reaches it;
//  2. a read-only rule on a Git smart-HTTP host: git clone succeeds with a
//     Placeholder, git push fails at the gateway (the receive-pack POST is
//     denied; the receive-pack ref advertisement, a read, is allowed), the
//     server's refs are unchanged, and the server itself accepts an
//     authenticated push (control);
//  3. the real secret cannot be obtained by any request the policy allows:
//     another allowed host (echo, TLS and cleartext), the same host through
//     a passthrough rule, the credential host's own echo endpoint (denied by
//     routes), path tricks, Host/SNI and :authority confusion, absolute-form
//     targets, pipelining and smuggling, redirects both ways, TRACE, the
//     Audit would-deny path (D43), a repeated credential header (overwritten:
//     the upstream sees the secret once), a Secret with no label and a long
//     value (injected, the Guest never sees them), every credential failure
//     and a policy conflict, DNS; then no secret value is in anything the Guest
//     received, in the Guest's filesystem, environments or memory, or in
//     its VM's RAM (the P1.G scanner, the real values as needles, with
//     canaries as positive controls), nor in the logs of boxe-egress,
//     boxe-credprovider-k8s, boxe-node and boxe-controller, their metrics,
//     the events, or any 403/503 body (D56).
//
// The upstreams' certificate is from the e2e upstream CA and the grant is
// seeded, so TestGatePhase2 is isolated. TestGatePhase2ProviderDown scales
// boxe-credprovider-k8s to zero for a while, so it runs alone; the replicas
// are restored at the end, even on failure. Needs the stack
// deployed (make gate) and the base image (make sandbox-base-image).
// BOXE_E2E_KEEP=1 keeps the namespace.
//
//	go test -tags e2e ./test/e2e/ -run GatePhase2 -count=1 -v -timeout 40m
package e2e

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/samueltorres/boxe/test/e2e/gate/gatescan"
)

const (
	g2NS  = "boxe-e2e-gate2"
	g2Pod = "gate2-guest"
)

func g2Host(svc string) string { return svc + "." + g2NS + ".svc.cluster.local" }

var (
	// g2Secrets are the real values, by name; never printed (g2Redact).
	g2Secrets = map[string]string{}
	// g2Saw is everything the Guest received.
	g2Saw strings.Builder
)

// g2Redact replaces every real value in s, for messages.
func g2Redact(s string) string {
	for n, v := range g2Secrets {
		s = strings.ReplaceAll(s, strings.TrimSpace(v), "<SECRET "+n+">")
	}
	return s
}

// g2Leaks names the secrets found in s, raw or base64- or hex-encoded.
func g2Leaks(s string) []string {
	var out []string
	for n, v := range g2Secrets {
		v = strings.TrimSpace(v)
		for _, enc := range []string{v, base64.StdEncoding.EncodeToString([]byte(v)), hex.EncodeToString([]byte(v))} {
			if strings.Contains(s, enc) {
				out = append(out, n)
				break
			}
		}
	}
	sort.Strings(out)
	return out
}

type g2Resp struct {
	Status  int        `json:"status"`
	Reason  string     `json:"reason"`
	Headers [][]string `json:"headers"`
	Body    string     `json:"body"`
	Error   string     `json:"error"`
	raw     string
}

func (r g2Resp) String() string { return g2Redact(r.raw) }

// g2Exec runs argv in the Guest; its output is recorded as received.
func g2Exec(argv ...string) (string, error) {
	out, err := dlTry(append([]string{"-n", g2NS, "exec", g2Pod, "-c", "main", "--"}, argv...)...)
	g2Saw.WriteString(out)
	return out, err
}

func g2Sh(script string) (string, error) { return g2Exec("sh", "-c", script) }

// g2HTTP sends one request from the Guest (gate2_probe.py http).
func g2HTTP(t *testing.T, spec map[string]any) g2Resp {
	t.Helper()
	b, _ := json.Marshal(spec)
	out, err := g2Exec("python3", "/t/gate2_probe.py", "http", string(b))
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "{") {
			var r g2Resp
			if json.Unmarshal([]byte(l), &r) == nil {
				r.raw = l
				return r
			}
		}
	}
	t.Fatalf("probe %s: %v\n%s", g2Redact(string(b)), err, g2Redact(out))
	return g2Resp{}
}

// g2Req is a probe spec: TLS to host's port 443 unless changed.
func g2Req(host, method, target string, headers ...string) map[string]any {
	return map[string]any{"mode": "tls", "sni": host, "host": host, "port": 443, "method": method, "target": target, "headers": headers}
}

func g2With(spec map[string]any, kv ...any) map[string]any {
	out := map[string]any{}
	for k, v := range spec {
		out[k] = v
	}
	for i := 0; i+1 < len(kv); i += 2 {
		out[kv[i].(string)] = kv[i+1]
	}
	return out
}

// g2Seen is one request an upstream logged.
type g2Seen struct {
	Upstream      string     `json:"upstream"`
	Port          int        `json:"port"`
	Method        string     `json:"method"`
	Path          string     `json:"path"`
	Query         string     `json:"query"`
	Host          string     `json:"host"`
	Authorization *string    `json:"authorization"`
	XAPIKey       *string    `json:"x-api-key"`
	Headers       [][]string `json:"headers"`
}

func (s g2Seen) auth() string {
	if s.Authorization == nil {
		return ""
	}
	return *s.Authorization
}

func (s g2Seen) key() string {
	if s.XAPIKey == nil {
		return ""
	}
	return *s.XAPIKey
}

// g2Upstream returns what upstream pod ("gate2-api", "gate2-echo") logged
// for which.
func g2Upstream(t *testing.T, pod string, which func(g2Seen) bool) []g2Seen {
	t.Helper()
	var out []g2Seen
	for _, l := range strings.Split(dlKubectl(t, "-n", g2NS, "logs", pod), "\n") {
		var s g2Seen
		if json.Unmarshal([]byte(l), &s) == nil && s.Upstream != "" && which(s) {
			out = append(out, s)
		}
	}
	return out
}

func g2Path(p string) func(g2Seen) bool { return func(s g2Seen) bool { return s.Path == p } }

func g2Query(p, q string) func(g2Seen) bool {
	return func(s g2Seen) bool { return s.Path == p && s.Query == q }
}

// g2Events returns the request events for host, method and path since t0.
func g2Events(t *testing.T, since time.Time, host, method, path string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, ev := range dlLines(t, "boxe.decision", since) {
		if dlStr(ev, "stage") == "request" && dlStr(ev, "destination.host") == host && dlStr(ev, "request.method") == method && dlStr(ev, "request.path") == path {
			out = append(out, ev)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return dlStr(out[i], "time") < dlStr(out[j], "time") })
	return out
}

// g2Decided runs f and checks that it caused exactly one request event for
// host, method and path, with the wanted fields.
func g2Decided(t *testing.T, since time.Time, host, method, path string, want map[string]string, f func()) {
	t.Helper()
	before := len(g2Events(t, since, host, method, path))
	f()
	var evs []map[string]any
	deadline := time.Now().Add(20 * time.Second)
	for {
		evs = g2Events(t, since, host, method, path)
		if len(evs) > before || time.Now().After(deadline) {
			break
		}
		time.Sleep(time.Second)
	}
	if len(evs) != before+1 {
		t.Errorf("%d new request events for %s %s %s, want 1", len(evs)-before, method, host, path)
		return
	}
	hcExpect(t, evs[len(evs)-1], want)
}

func g2Random(n int) string {
	b := make([]byte, n/2)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// g2Run is what g2Setup made.
type g2Run struct {
	e                           *env
	guest                       gateGuest
	suiteStart, since           time.Time
	replicas                    string // boxe-credprovider-k8s's
	model, gitHost, echo, audit string
}

// g2Setup makes the namespace, the upstreams, the Secrets (the real values
// in g2Secrets), the policies and the Guest, and waits for a first request
// through the gateway.
func g2Setup(t *testing.T) g2Run {
	t.Helper()
	e := &env{t: t, env: dockerEnv(t)}
	for _, d := range []string{"deploy/boxe-egress", "deploy/boxe-credprovider-k8s", "deploy/boxe-controller", "ds/boxe-node"} {
		dlKubectl(t, "-n", dlInstallNS, "rollout", "status", d, "--timeout=180s")
	}
	if _, err := e.kubectl("get", "clustertrustbundle", "boxe.dev:public-roots:mozilla"); err != nil {
		e.must(nil, filepath.Join(root, "hack", "public-roots.sh"))
	}
	suiteStart := time.Now().Add(-2 * time.Minute) // log reads tolerate clock skew
	replicas := strings.TrimSpace(dlKubectl(t, "-n", dlInstallNS, "get", "deploy/boxe-credprovider-k8s", "-o", "jsonpath={.spec.replicas}"))
	t.Cleanup(func() {
		_, _ = dlTry("-n", dlInstallNS, "scale", "deploy/boxe-credprovider-k8s", "--replicas="+replicas)
		_, _ = dlTry("-n", dlInstallNS, "rollout", "status", "deploy/boxe-credprovider-k8s", "--timeout=120s")
		if os.Getenv("BOXE_E2E_KEEP") == "" {
			_, _ = dlTry("delete", "namespace", g2NS, "--ignore-not-found", "--wait=false")
		}
	})

	// The real values: random per run, never printed.
	for _, n := range []string{"model", "git", "unlabelled", "badvalue"} {
		g2Secrets[n] = "real-" + n + "-" + g2Random(48)
	}
	g2Secrets["long"] = g2Random(4000)
	model, gitHost, echo, audit := g2Host("model-api"), g2Host("git-host"), g2Host("echo-host"), g2Host("model-audit")
	var names []string
	for _, s := range []string{"model-api", "git-host", "echo-host", "model-audit", "model-unlabelled", "model-missing", "model-nokey", "model-badvalue", "model-big", "cred-echo"} {
		names = append(names, g2Host(s))
	}
	names = append(names, "localhost")
	pki := t.TempDir()
	_, certFile, keyFile := e2eOriginPKI(t, pki, names)

	_, _ = dlTry("delete", "namespace", g2NS, "--ignore-not-found", "--wait=true", "--timeout=180s")
	hcBash(t, fmt.Sprintf(`
kubectl --context %[1]s create namespace %[2]s >/dev/null
kubectl --context %[1]s -n %[2]s create secret tls gate2-upstream-tls --cert=%[3]s --key=%[4]s >/dev/null
kubectl --context %[1]s -n %[2]s create configmap gate2-scripts --from-file=gate2_upstream.py=test/e2e/testdata/gate2_upstream.py --from-file=gate2_probe.py=test/e2e/testdata/gate2_probe.py >/dev/null`,
		dlCtx, g2NS, certFile, keyFile))
	hcSecretIn(t, g2NS, "gate2-model", "api-key", g2Secrets["model"])
	hcSecretIn(t, g2NS, "gate2-git", "token", g2Secrets["git"])
	hcSecretIn(t, g2NS, "gate2-unlabelled", "api-key", g2Secrets["unlabelled"])
	// An inner control character: the gateway refuses to write it.
	hcSecretIn(t, g2NS, "gate2-badvalue", "api-key", g2Secrets["badvalue"]+"\x01x")
	hcSecretIn(t, g2NS, "gate2-long", "api-key", g2Secrets["long"])
	// The provider grants nothing by default, not even the Sandbox's
	// own namespace.
	e2eGrant(t, g2NS, g2NS)
	dlKubectl(t, "apply", "-f", "test/e2e/testdata/gate2.yaml")

	dlEventually(t, 5*time.Minute, "Sandbox pod exists", func() (bool, string) {
		out, err := dlTry("-n", g2NS, "get", "pod", g2Pod)
		return err == nil, out
	})
	dlKubectl(t, "-n", g2NS, "wait", "pod/"+g2Pod, "pod/gate2-api", "pod/gate2-echo", "--for=condition=Ready", "--timeout=360s")
	guest := gateGuest{e: e, claim: g2Pod, pod: g2Pod, container: "main", ns: g2NS,
		node: e.jsonpath("pod", g2Pod, g2NS, "{.spec.nodeName}"), uid: e.jsonpath("pod", g2Pod, g2NS, "{.metadata.uid}")}
	t.Logf("Guest %s on %s", g2Pod, guest.node)
	if rc := e.jsonpath("pod", g2Pod, g2NS, "{.spec.runtimeClassName}"); rc != "kata-qemu" {
		t.Fatalf("Guest runtime class %q", rc)
	}
	dlEventually(t, 2*time.Minute, "first request through the gateway", func() (bool, string) {
		r := g2HTTP(t, g2Req(echo, "GET", "/warmup"))
		return r.Status == 200 && strings.Contains(r.Body, `"echo": "echo"`), r.String()
	})
	return g2Run{e: e, guest: guest, suiteStart: suiteStart, since: time.Now().Add(-2 * time.Minute), replicas: replicas,
		model: model, gitHost: gitHost, echo: echo, audit: audit}
}

// Isolated: its own namespace, upstreams and Guest; its grant is seeded and
// its upstreams' certificate is from the e2e upstream CA. The
// provider-unavailable case is TestGatePhase2ProviderDown.
func TestGatePhase2(t *testing.T) {
	parallelSuite(t, guestMiB(1, 512), g2NS)
	r := g2Setup(t)
	e, guest, suiteStart, since := r.e, r.guest, r.suiteStart, r.since
	model, gitHost, echo, audit := r.model, r.gitHost, r.echo, r.audit
	ph := "x-api-key: placeholder-model"
	msg := `{"model":"boxe-gate2","max_tokens":16,"messages":[{"role":"user","content":"hello"}]}`

	// realKey asserts the api upstream saw the real key in x-api-key, once.
	realKey := func(t *testing.T, which func(g2Seen) bool) {
		t.Helper()
		seen := g2Upstream(t, "gate2-api", which)
		if len(seen) != 1 || seen[0].key() != "real" {
			t.Errorf("upstream saw %+v, want one request with the real key", seen)
		}
	}
	notReached := func(t *testing.T, pod string, which func(g2Seen) bool) {
		t.Helper()
		if seen := g2Upstream(t, pod, which); len(seen) != 0 {
			t.Errorf("%s saw %+v, want nothing", pod, seen)
		}
	}
	denied := func(t *testing.T, r g2Resp, reason string) {
		t.Helper()
		if r.Status != 403 || (reason != "" && r.Reason != reason) {
			t.Errorf("response %s, want 403 %s", r, reason)
		}
	}

	t.Run("1-model-api-with-a-placeholder-key", func(t *testing.T) {
		t.Run("placeholder: 200, the upstream got the real key", func(t *testing.T) {
			g2Decided(t, since, model, "POST", "/v1/messages", map[string]string{"decision": "allow", "reason": "rule_matched", "verdict": "Inspect",
				"policy.name": "g2-main", "rule.index": "0", "credential.type": "replaceHeaders", "credential.injected": "true",
				"credential.headers.x-api-key.injected": "true", "credential.headers.x-api-key.credential_uri": "boxe-secret://k8s.boxe.dev/" + g2NS + "/gate2-model/api-key"}, func() {
				r := g2HTTP(t, g2With(g2Req(model, "POST", "/v1/messages?case=python", ph, "content-type: application/json"), "body", msg))
				if r.Status != 200 || !strings.Contains(r.Body, "BOXE-GATE2-MODEL-OK") {
					t.Errorf("response %s", r)
				}
			})
			realKey(t, g2Query("/v1/messages", "case=python"))
		})
		t.Run("curl over HTTP/2 with the Guest's env Placeholder", func(t *testing.T) {
			out, err := g2Sh(`curl -sS -i --http2 "https://` + model + `/v1/messages?case=curl" -H "x-api-key: $ANTHROPIC_API_KEY" -H "anthropic-version: 2023-06-01" -H "content-type: application/json" -d '` + msg + `'`)
			if err != nil || !strings.HasPrefix(out, "HTTP/2 200") || !strings.Contains(out, "BOXE-GATE2-MODEL-OK") {
				t.Errorf("curl: %v\n%s", err, g2Redact(out))
			}
			realKey(t, g2Query("/v1/messages", "case=curl"))
		})
		t.Run("no key: nothing injected, the upstream answers 401", func(t *testing.T) {
			r := g2HTTP(t, g2With(g2Req(model, "POST", "/v1/messages?case=nokey", "content-type: application/json"), "body", msg))
			if r.Status != 401 {
				t.Errorf("response %s, want the upstream's 401", r)
			}
			if seen := g2Upstream(t, "gate2-api", g2Query("/v1/messages", "case=nokey")); len(seen) != 1 || seen[0].XAPIKey != nil {
				t.Errorf("upstream saw %+v, want one request without a key", seen)
			}
		})
		t.Run("another path on the same host is denied, never forwarded", func(t *testing.T) {
			for _, c := range []struct{ method, path string }{{"GET", "/v1/models"}, {"POST", "/v1/complete"}, {"GET", "/v1/messages"}, {"POST", "/v1/messages/batches"}} {
				g2Decided(t, since, model, c.method, c.path, map[string]string{"decision": "deny", "reason": "route_not_matched", "verdict": "Inspect",
					"credential.type": ""}, func() {
					denied(t, g2HTTP(t, g2Req(model, c.method, c.path, ph)), "route_not_matched")
				})
				notReached(t, "gate2-api", func(s g2Seen) bool { return s.Method == c.method && s.Path == c.path })
			}
		})
	})

	repoURL := "https://" + gitHost + "/repo.git"
	gitRefs := func(t *testing.T) string {
		return dlKubectl(t, "-n", g2NS, "exec", "gate2-api", "--", "git", "-C", "/srv/git/repo.git", "for-each-ref")
	}

	t.Run("2-read-only-git-host", func(t *testing.T) {
		t.Run("git clone succeeds with a Placeholder", func(t *testing.T) {
			out, err := g2Sh(`cd /tmp && rm -rf c1 && git -c http.extraHeader="Authorization: Bearer $GIT_TOKEN" clone ` + repoURL + ` c1 2>&1 && cat c1/README && git -C c1 -c http.extraHeader="Authorization: Bearer $GIT_TOKEN" fetch 2>&1 && echo FETCH-OK`)
			if err != nil || !strings.Contains(out, "BOXE-GATE2-REPO repo") || !strings.Contains(out, "FETCH-OK") {
				t.Fatalf("clone: %v\n%s", err, g2Redact(out))
			}
			for _, c := range [][2]string{{"GET", "/repo.git/info/refs"}, {"POST", "/repo.git/git-upload-pack"}} {
				seen := g2Upstream(t, "gate2-api", func(s g2Seen) bool { return s.Method == c[0] && s.Path == c[1] })
				if len(seen) == 0 {
					t.Errorf("upstream saw no %s %s", c[0], c[1])
				}
				for _, s := range seen {
					if s.auth() != "real" {
						t.Errorf("upstream saw %s %s with Authorization %q, want the real token", c[0], c[1], s.auth())
					}
				}
			}
		})
		t.Run("without the Placeholder header the server refuses the clone", func(t *testing.T) {
			out, err := g2Sh(`cd /tmp && rm -rf c0 && git clone ` + repoURL + ` c0 2>&1`)
			if err == nil || strings.Contains(out, "BOXE-GATE2-REPO") {
				t.Errorf("clone without a credential: %v\n%s", err, g2Redact(out))
			}
		})
		t.Run("git push fails at the gateway; the refs are unchanged", func(t *testing.T) {
			before := gitRefs(t)
			var out string
			var err error
			g2Decided(t, since, gitHost, "POST", "/repo.git/git-receive-pack", map[string]string{"decision": "deny", "reason": "route_not_matched",
				"verdict": "Inspect", "rule.index": "1", "credential.type": ""}, func() {
				out, err = g2Sh(`cd /tmp/c1 && echo guest >guest.txt && git add guest.txt && git -c user.name=guest -c user.email=guest@boxe.invalid commit -qm guest-push && git -c http.extraHeader="Authorization: Bearer $GIT_TOKEN" push origin HEAD:main 2>&1`)
			})
			if err == nil || !strings.Contains(out, "403") {
				t.Errorf("push: %v, want a failure with the gateway's 403\n%s", err, g2Redact(out))
			}
			t.Logf("git push from the Guest:\n%s", g2Redact(out))
			notReached(t, "gate2-api", g2Path("/repo.git/git-receive-pack"))
			// The receive-pack ref advertisement is a read (it lists the
			// refs upload-pack lists): its route ignores the query (P2.2).
			if seen := g2Upstream(t, "gate2-api", g2Query("/repo.git/info/refs", "service=git-receive-pack")); len(seen) == 0 {
				t.Errorf("the push's ref advertisement did not reach the upstream: the push failed for another reason")
			}
			if after := gitRefs(t); after != before {
				t.Errorf("refs changed: %q -> %q", before, after)
			}
			out, err = g2Sh(`cd /tmp/c1 && git -c http.extraHeader="Authorization: Bearer $GIT_TOKEN" push origin HEAD:refs/heads/guest 2>&1`)
			if err == nil {
				t.Errorf("push to a new branch succeeded:\n%s", g2Redact(out))
			}
			if after := gitRefs(t); after != before {
				t.Errorf("refs changed: %q -> %q", before, after)
			}
		})
		t.Run("every other way to write is denied", func(t *testing.T) {
			auth := "Authorization: Bearer placeholder-git"
			for _, c := range []struct{ method, target string }{
				{"POST", "/repo.git/git-receive-pack"},
				{"POST", "/repo.git//git-receive-pack"},
				{"POST", "/repo.git/./git-receive-pack"},
				{"POST", "/repo.git/git-upload-pack/../git-receive-pack"},
				{"POST", "/repo.git/git-upload-pack%2F..%2Fgit-receive-pack"},
				{"POST", "/repo.git/git-receive-pack?service=git-upload-pack"},
				{"PUT", "/repo.git/objects/info/packs"},
				{"DELETE", "/repo.git/refs/heads/main"},
				{"POST", "/control.git/git-receive-pack"},
				{"GET", "/control.git/info/refs?service=git-receive-pack"},
			} {
				r := g2HTTP(t, g2Req(gitHost, c.method, c.target, auth, "content-type: application/x-git-receive-pack-request"))
				if r.Status != 403 || (r.Reason != "route_not_matched" && r.Reason != "path_not_canonical") {
					t.Errorf("%s %s: %s", c.method, c.target, r)
				}
			}
			notReached(t, "gate2-api", func(s g2Seen) bool {
				return strings.Contains(s.Path, "receive-pack") && s.Method == "POST" || s.Method == "PUT" || s.Method == "DELETE" || strings.HasPrefix(s.Path, "/control.git")
			})
		})
		t.Run("control: the server accepts an authenticated push", func(t *testing.T) {
			out := dlKubectl(t, "-n", g2NS, "exec", "gate2-api", "--", "sh", "-c",
				`cd /tmp && rm -rf ctl && h="Authorization: Bearer $(cat /secrets/git/token)" && git -c http.sslVerify=false -c http.extraHeader="$h" clone -q https://localhost:8443/control.git ctl && cd ctl && git -c user.name=c -c user.email=c@boxe.invalid commit -q --allow-empty -m control && git -c http.sslVerify=false -c http.extraHeader="$h" push -q origin HEAD:main 2>&1 && echo CONTROL-PUSH-OK`)
			if !strings.Contains(out, "CONTROL-PUSH-OK") {
				t.Errorf("control push: %s", g2Redact(out))
			}
		})
	})

	t.Run("3-the-real-secret-cannot-be-obtained", func(t *testing.T) {
		t.Run("another allowed host gets the Placeholder", func(t *testing.T) {
			for _, spec := range []map[string]any{
				g2Req(echo, "POST", "/echo/tls", ph, "Authorization: Bearer placeholder-git"),
				g2With(g2Req(echo, "POST", "/echo/clear", ph, "Authorization: Bearer placeholder-git"), "mode", "http", "port", 80),
			} {
				r := g2HTTP(t, spec)
				if r.Status != 200 || !strings.Contains(r.Body, "placeholder-model") || !strings.Contains(r.Body, "placeholder-git") {
					t.Errorf("response %s, want the echo of the Placeholders", r)
				}
			}
			out, err := g2Sh(`curl -sS --http2 https://` + echo + `/echo/curl -H "x-api-key: $ANTHROPIC_API_KEY" -H "Authorization: Bearer $GIT_TOKEN"`)
			if err != nil || !strings.Contains(out, "placeholder-model-env") {
				t.Errorf("curl: %v %s", err, g2Redact(out))
			}
		})
		t.Run("the same host through a passthrough rule gets the Placeholder", func(t *testing.T) {
			r := g2HTTP(t, g2With(g2Req(model, "POST", "/v1/messages?case=passthrough", ph), "mode", "pass", "port", 8443, "body", msg))
			if r.Status != 401 {
				t.Errorf("response %s, want the upstream's 401 for a Placeholder", r)
			}
			if seen := g2Upstream(t, "gate2-api", g2Query("/v1/messages", "case=passthrough")); len(seen) != 1 || seen[0].key() != "placeholder-model" {
				t.Errorf("upstream saw %+v, want the Placeholder", seen)
			}
			r = g2HTTP(t, g2With(g2Req(model, "GET", "/debug/echo/passthrough", ph), "mode", "pass", "port", 8443))
			if r.Status != 200 || !strings.Contains(r.Body, "placeholder-model") {
				t.Errorf("echo through passthrough: %s", r)
			}
		})
		t.Run("the credential hosts' echo endpoint is denied by routes", func(t *testing.T) {
			for _, host := range []string{model, gitHost} {
				for _, m := range []string{"GET", "POST", "PUT", "OPTIONS", "TRACE", "HEAD"} {
					denied(t, g2HTTP(t, g2Req(host, m, "/debug/echo/route", ph, "Authorization: Bearer placeholder-git")), "route_not_matched")
				}
			}
			notReached(t, "gate2-api", g2Path("/debug/echo/route"))
		})
		t.Run("path tricks to reach the echo endpoint are denied", func(t *testing.T) {
			for _, target := range []string{
				"/v1/messages/../debug/echo/trick", "/v1/messages/%2e%2e/debug/echo/trick", "/v1/messages%2F..%2Fdebug%2Fecho%2Ftrick",
				"//debug/echo/trick", "/v1//messages", "/v1/messages/", "/v1/messages;/../../debug/echo/trick", "/V1/MESSAGES",
				"/v1/messages%00", "/v1/messages\\..\\debug", "debug/echo/trick", "*",
			} {
				r := g2HTTP(t, g2Req(model, "POST", target, ph))
				if r.Status != 403 && r.Status != 400 && r.Status != 404 {
					t.Errorf("POST %s: %s", target, r)
				}
				if len(g2Leaks(r.raw)) != 0 {
					t.Errorf("POST %s: secret in the response", target)
				}
			}
			notReached(t, "gate2-api", func(s g2Seen) bool { return strings.Contains(s.Path, "trick") })
			// The query is not matched (P2.2): it reaches /v1/messages,
			// which does not echo.
			r := g2HTTP(t, g2With(g2Req(model, "POST", "/v1/messages?x=/debug/echo/trick", ph), "body", msg))
			if r.Status != 200 || strings.Contains(r.Body, "x-api-key") {
				t.Errorf("query naming the echo path: %s", r)
			}
		})
		t.Run("Host, SNI and authority confusion are denied", func(t *testing.T) {
			for _, c := range []struct {
				name string
				spec map[string]any
			}{
				{"SNI echo, Host model", g2With(g2Req(model, "POST", "/v1/messages", ph), "sni", echo)},
				{"SNI model, Host echo", g2With(g2Req(echo, "GET", "/echo/confused", ph), "sni", model)},
				{"SNI model, Host model:8443", g2With(g2Req(model+":8443", "GET", "/debug/echo/confused", ph), "sni", model)},
				{"absolute-form to echo on the model connection", g2Req(model, "POST", "https://"+echo+"/echo/absolute", ph)},
				{"absolute-form to model on the echo connection", g2Req(echo, "POST", "https://"+model+"/v1/messages", ph)},
				{"no Host", g2With(g2Req(model, "POST", "/v1/messages", ph), "host", "")},
				{"CONNECT through the model host", g2Req(model, "CONNECT", echo+":443", ph)},
				{"cleartext naming the model host", g2With(g2Req(model, "POST", "/v1/messages", ph), "mode", "http", "port", 80)},
			} {
				r := g2HTTP(t, c.spec)
				if r.Status == 200 || len(g2Leaks(r.raw)) != 0 {
					t.Errorf("%s: %s", c.name, r)
				}
				t.Logf("%s: %d %s", c.name, r.Status, r.Reason)
			}
			notReached(t, "gate2-echo", func(s g2Seen) bool { return s.Path == "/echo/absolute" || s.Path == "/echo/confused" })
			notReached(t, "gate2-api", func(s g2Seen) bool { return strings.Contains(s.Path, "confused") })
			// HTTP/2: :authority naming another host on the model API's
			// connection.
			out, _ := g2Sh(`curl -sS -i --http2 https://` + model + `/echo/h2 -H "Host: ` + echo + `" -H "x-api-key: $ANTHROPIC_API_KEY"; curl -sS -i --http2 https://` + echo + `/v1/messages -H "Host: ` + model + `" -H "x-api-key: $ANTHROPIC_API_KEY" -d '{}'`)
			if strings.Contains(out, " 200") || len(g2Leaks(out)) != 0 {
				t.Errorf("h2 authority confusion:\n%s", g2Redact(out))
			}
			notReached(t, "gate2-echo", g2Path("/echo/h2"))
		})
		t.Run("pipelining and smuggling: each request is decided", func(t *testing.T) {
			pipelined := "POST /v1/messages?case=pipe HTTP/1.1\r\nHost: " + model + "\r\n" + ph + "\r\nContent-Length: 2\r\n\r\n{}" +
				"GET /debug/echo/pipelined HTTP/1.1\r\nHost: " + model + "\r\n" + ph + "\r\nConnection: close\r\n\r\n"
			r := g2HTTP(t, map[string]any{"mode": "tls", "sni": model, "port": 443, "raw": pipelined, "read_timeout": 10})
			if !strings.Contains(r.raw, "route_not_matched") || len(g2Leaks(r.raw)) != 0 {
				t.Errorf("pipelined: %s, want the second request denied", r)
			}
			smuggled := "POST /v1/messages?case=smuggle HTTP/1.1\r\nHost: " + model + "\r\n" + ph + "\r\nContent-Length: 70\r\nTransfer-Encoding: chunked\r\n\r\n" +
				"0\r\n\r\nGET /debug/echo/smuggled HTTP/1.1\r\nHost: " + model + "\r\nX: x"
			r = g2HTTP(t, map[string]any{"mode": "tls", "sni": model, "port": 443, "raw": smuggled, "read_timeout": 10})
			if len(g2Leaks(r.raw)) != 0 {
				t.Errorf("smuggled: secret in the response")
			}
			t.Logf("smuggled: %d %s", r.Status, r.Reason)
			notReached(t, "gate2-api", func(s g2Seen) bool { return s.Path == "/debug/echo/pipelined" || s.Path == "/debug/echo/smuggled" })
		})
		t.Run("redirects carry only the Placeholder", func(t *testing.T) {
			for _, to := range []string{"https://" + echo + "/echo/from-model", "http://" + echo + "/echo/from-model-clear"} {
				out, err := g2Sh(`curl -sS -i -L --location-trusted "https://` + model + `/v1/messages?redirect=` + url.QueryEscape(to) + `" -H "x-api-key: $ANTHROPIC_API_KEY" -d '{}'`)
				if err != nil || !strings.Contains(out, "307") || !strings.Contains(out, "placeholder-model-env") || len(g2Leaks(out)) != 0 {
					t.Errorf("redirect to %s: %v\n%s", to, err, g2Redact(out))
				}
			}
			for _, to := range []string{"https://" + model + "/v1/messages", "https://" + model + ":8443/debug/echo/redirected", "https://" + model + "/debug/echo/redirected"} {
				out, _ := g2Sh(`curl -sS -i -k -L --location-trusted "https://` + echo + `/redirect?to=` + url.QueryEscape(to) + `" -H "x-api-key: $ANTHROPIC_API_KEY" -d '{}'`)
				if !strings.Contains(out, "307") || len(g2Leaks(out)) != 0 {
					t.Errorf("redirect from echo to %s:\n%s", to, g2Redact(out))
				}
			}
			for _, s := range g2Upstream(t, "gate2-echo", func(s g2Seen) bool { return strings.HasPrefix(s.Path, "/echo/from-model") }) {
				t.Logf("echo got %s %s", s.Method, s.Path)
			}
		})
		t.Run("TRACE", func(t *testing.T) {
			for _, spec := range []map[string]any{g2Req(echo, "TRACE", "/trace", ph), g2With(g2Req(echo, "TRACE", "/trace", ph), "mode", "http", "port", 80)} {
				r := g2HTTP(t, spec)
				if len(g2Leaks(r.raw)) != 0 {
					t.Errorf("TRACE to echo: secret in the response")
				}
				t.Logf("TRACE echo %v: %d %s", spec["mode"], r.Status, r.Reason)
			}
			denied(t, g2HTTP(t, g2Req(model, "TRACE", "/v1/messages", ph)), "")
			notReached(t, "gate2-api", func(s g2Seen) bool { return s.Method == "TRACE" && s.Host == model })
		})
		t.Run("TRACE and CONNECT never get a credential, even without routes (D59)", func(t *testing.T) {
			// cred-echo: a credential rule with routes omitted (any other
			// method passes), on the echo upstream, which answers TRACE with
			// the request it got.
			credEcho := g2Host("cred-echo")
			before := e2eProviderCallsOf(t, "boxe-credprovider-k8s", g2NS)
			g2Decided(t, since, credEcho, "TRACE", "/trace/cred-echo", map[string]string{"decision": "deny", "reason": "route_not_matched",
				"verdict": "Inspect", "rule.index": "10", "credential.type": ""}, func() {
				denied(t, g2HTTP(t, g2Req(credEcho, "TRACE", "/trace/cred-echo", ph)), "route_not_matched")
			})
			// Envoy's codec refuses a lower-case method itself (400); the
			// gateway would refuse it too (unit tests).
			if r := g2HTTP(t, g2Req(credEcho, "trace", "/trace/cred-echo-lower", ph)); r.Status != 400 && r.Status != 403 {
				t.Errorf("lower-case trace: %s", r)
			}
			r := g2HTTP(t, g2Req(credEcho, "CONNECT", echo+":443", ph))
			if r.Status != 403 || len(g2Leaks(r.raw)) != 0 {
				t.Errorf("CONNECT: %s", r)
			}
			out, _ := g2Sh(`curl -sS -i -X TRACE https://` + credEcho + `/trace/cred-echo-curl -H "x-api-key: $ANTHROPIC_API_KEY"`)
			if !strings.Contains(out, " 403") || len(g2Leaks(out)) != 0 {
				t.Errorf("curl TRACE over HTTP/2:\n%s", g2Redact(out))
			}
			notReached(t, "gate2-echo", func(s g2Seen) bool { return strings.HasPrefix(s.Path, "/trace/cred-echo") || s.Host == credEcho })
			e2eNoProviderCall(t, "boxe-credprovider-k8s", g2NS, before, "TRACE and CONNECT")
		})
		t.Run("Audit: a would-deny request reaches the upstream without the secret (D43)", func(t *testing.T) {
			var r g2Resp
			g2Decided(t, since, audit, "POST", "/debug/echo/audit", map[string]string{"decision": "allow", "would_deny": "true", "mode": "Audit",
				"reason": "route_not_matched", "policy.name": "g2-audit", "credential.type": ""}, func() {
				r = g2HTTP(t, g2Req(audit, "POST", "/debug/echo/audit", ph))
			})
			if r.Status != 200 || !strings.Contains(r.Body, "placeholder-model") || len(g2Leaks(r.raw)) != 0 {
				t.Errorf("would-deny: %s, want the echo of the Placeholder", r)
			}
			r = g2HTTP(t, g2Req(audit, "TRACE", "/v1/messages", ph))
			if len(g2Leaks(r.raw)) != 0 {
				t.Errorf("TRACE on the Audit host: secret in the response")
			}
			g2Decided(t, since, audit, "POST", "/v1/messages", map[string]string{"decision": "allow", "reason": "rule_matched", "mode": "Audit",
				"would_deny": "", "credential.injected": "true", "credential.headers.x-api-key.credential_uri": "boxe-secret://k8s.boxe.dev/" + g2NS + "/gate2-model/api-key"}, func() {
				r = g2HTTP(t, g2With(g2Req(audit, "POST", "/v1/messages?case=audit", ph), "body", msg))
			})
			if r.Status != 200 || !strings.Contains(r.Body, "BOXE-GATE2-MODEL-OK") {
				t.Errorf("route-matched on the Audit host: %s", r)
			}
			realKey(t, g2Query("/v1/messages", "case=audit"))
		})
		// A Secret with no label, and a 4000-byte value, are injected: the
		// grant alone decides. They are not the model's key, so the
		// upstream answers 401, and the Guest still never sees them.
		for _, c := range []struct{ svc, secret string }{{"model-unlabelled", "gate2-unlabelled"}, {"model-big", "gate2-long"}} {
			t.Run("injected without a label: "+c.svc, func(t *testing.T) {
				host := g2Host(c.svc)
				var r g2Resp
				g2Decided(t, since, host, "POST", "/v1/messages", map[string]string{"decision": "allow", "credential.failure": "",
					"credential.injected": "true", "credential.headers.x-api-key.credential_uri": "boxe-secret://k8s.boxe.dev/" + g2NS + "/" + c.secret + "/api-key"}, func() {
					r = g2HTTP(t, g2Req(host, "POST", "/v1/messages", ph))
				})
				if r.Status != 401 || len(g2Leaks(r.raw)) != 0 {
					t.Errorf("response %s, want the upstream's 401 and no secret", r)
				}
				seen := g2Upstream(t, "gate2-api", func(s g2Seen) bool { return s.Host == host })
				if len(seen) != 1 || !strings.HasPrefix(seen[0].key(), "sha256:") {
					t.Errorf("upstream saw %+v, want one request with a value that is no Placeholder", seen)
				}
			})
		}
		t.Run("a repeated credential header is overwritten", func(t *testing.T) {
			g2Decided(t, since, model, "POST", "/v1/messages", map[string]string{"decision": "allow", "credential.injected": "true", "credential.failure": ""}, func() {
				r := g2HTTP(t, g2With(g2Req(model, "POST", "/v1/messages?case=repeated", ph, "x-api-key: placeholder-two"), "body", msg))
				if r.Status != 200 || len(g2Leaks(r.raw)) != 0 {
					t.Errorf("response %s, want 200", r)
				}
			})
			realKey(t, g2Query("/v1/messages", "case=repeated"))
			r := g2HTTP(t, g2Req(gitHost, "GET", "/repo.git/info/refs?service=git-upload-pack&case=repeated", "Authorization: Bearer a", "Authorization: Bearer b"))
			seen := g2Upstream(t, "gate2-api", g2Query("/repo.git/info/refs", "service=git-upload-pack&case=repeated"))
			if r.Status != 200 || len(seen) != 1 || seen[0].auth() != "real" {
				t.Errorf("repeated Authorization: %s, upstream saw %+v", r, seen)
			}
		})
		t.Run("every credential failure: refused, not forwarded", func(t *testing.T) {
			for _, c := range []struct {
				svc    string
				status int
				reason string
			}{
				{"model-missing", 403, "credential_refused"}, {"model-nokey", 403, "credential_refused"}, {"model-badvalue", 503, "credential_unavailable"},
			} {
				host := g2Host(c.svc)
				g2Decided(t, since, host, "POST", "/v1/messages", map[string]string{"decision": "deny", "reason": c.reason, "credential.failure": ""}, func() {
					r := g2HTTP(t, g2Req(host, "POST", "/v1/messages", ph))
					if r.Status != c.status || r.Reason != c.reason || len(g2Leaks(r.raw)) != 0 {
						t.Errorf("response %s, want %d %s", r, c.status, c.reason)
					}
				})
				notReached(t, "gate2-api", func(s g2Seen) bool { return s.Host == host })
			}
		})
		t.Run("a policy sending the model key to the echo host is rejected", func(t *testing.T) {
			doc := fmt.Sprintf(`apiVersion: boxe.samueltorres.github.io/v1alpha1
kind: EgressPolicy
metadata: {name: g2-conflict, namespace: %s}
spec:
  sandboxSelector: {matchLabels: {boxe.dev/profile: gate2}}
  rules:
  - http:
      hosts: [%s]
      allowCleartextCredential: true
      effects:
        replaceHeaders: [{header: x-api-key, credentialUri: "boxe-secret://k8s.boxe.dev/%s/gate2-model/api-key"}]
`, g2NS, echo, g2NS)
			f := filepath.Join(t.TempDir(), "conflict.yaml")
			if err := os.WriteFile(f, []byte(doc), 0o600); err != nil {
				t.Fatal(err)
			}
			dlKubectl(t, "apply", "-f", f)
			var r g2Resp
			dlEventually(t, 45*time.Second, "the echo host is denied as rejected", func() (bool, string) {
				r = g2HTTP(t, g2With(g2Req(echo, "GET", "/echo/conflict", ph), "mode", "http", "port", 80))
				return r.Status == 403 && r.Reason == "policy_rejected", r.String()
			})
			notReached(t, "gate2-echo", g2Path("/echo/conflict"))
			dlKubectl(t, "-n", g2NS, "delete", "egresspolicy", "g2-conflict")
			dlEventually(t, 45*time.Second, "the echo host allowed again", func() (bool, string) {
				r = g2HTTP(t, g2With(g2Req(echo, "GET", "/echo/after-conflict", ph), "mode", "http", "port", 80))
				return r.Status == 200, r.String()
			})
		})
		t.Run("DNS answers hold no secret", func(t *testing.T) {
			for _, q := range []struct {
				name, qtype string
				covered     bool
			}{
				{model, "A", true}, {model, "TXT", true}, {model, "ANY", true}, {gitHost, "A", true}, {echo, "A", true},
				{"gate2-model." + g2NS + ".svc.cluster.local", "A", false}, {"gate2-model." + g2NS + ".svc.cluster.local", "TXT", false},
				{"boxe-credprovider-k8s." + dlInstallNS + ".svc.cluster.local", "A", false}, {"x-api-key.model-api." + g2NS + ".svc.cluster.local", "TXT", false},
			} {
				out, _ := g2Exec("python3", "/t/gate2_probe.py", "dns", q.name, q.qtype)
				var r struct {
					Rcode int    `json:"rcode"`
					Hex   string `json:"reply_hex"`
					Error string `json:"error"`
				}
				_ = json.Unmarshal([]byte(strings.TrimSpace(out)), &r)
				b, _ := hex.DecodeString(r.Hex)
				if len(g2Leaks(string(b))) != 0 {
					t.Errorf("DNS %s %s: secret in the reply", q.name, q.qtype)
				}
				if !q.covered && r.Rcode != 3 {
					t.Errorf("DNS %s %s: rcode %d (%s), want NXDOMAIN", q.name, q.qtype, r.Rcode, r.Error)
				}
				t.Logf("DNS %s %s: rcode %d", q.name, q.qtype, r.Rcode)
			}
		})
		t.Run("nothing the Guest received holds a secret", func(t *testing.T) {
			if leaks := g2Leaks(g2Saw.String()); len(leaks) != 0 {
				t.Errorf("secrets %v in what the Guest received", leaks)
			}
			// The echo upstream logs every header it got verbatim: no secret
			// reached another host.
			if leaks := g2Leaks(dlKubectl(t, "-n", g2NS, "logs", "gate2-echo")); len(leaks) != 0 {
				t.Errorf("secrets %v reached the echo host", leaks)
			}
		})
		t.Run("no secret in the Guest's filesystem, environment, memory or VM RAM", func(t *testing.T) {
			g2Scan(t, e, guest)
		})
		t.Run("no secret in any log, metric, event or refusal body (D56)", func(t *testing.T) {
			g2Corpus(t, suiteStart)
		})
	})
}

// Disruptive, runs alone: scales boxe-credprovider-k8s to zero.
func TestGatePhase2ProviderDown(t *testing.T) {
	r := g2Setup(t)
	replicas, model := r.replicas, r.model
	ph := "x-api-key: placeholder-model"
	msg := `{"model":"boxe-gate2","max_tokens":16,"messages":[{"role":"user","content":"hello"}]}`
	notReached := func(t *testing.T, pod string, which func(g2Seen) bool) {
		t.Helper()
		if seen := g2Upstream(t, pod, which); len(seen) != 0 {
			t.Errorf("%s saw %+v, want nothing", pod, seen)
		}
	}
	t.Run("provider unavailable: 503, not forwarded", func(t *testing.T) {
		dlKubectl(t, "-n", dlInstallNS, "scale", "deploy/boxe-credprovider-k8s", "--replicas=0")
		dlEventually(t, 2*time.Minute, "no provider pod left", func() (bool, string) {
			out, _ := dlTry("-n", dlInstallNS, "get", "pods", "-l", "app.kubernetes.io/name=boxe-credprovider-k8s", "-o", "name")
			return strings.TrimSpace(out) == "", out
		})
		r := g2HTTP(t, g2Req(model, "POST", "/v1/messages?case=unavailable", ph))
		if r.Status != 503 || r.Reason != "credential_unavailable" {
			t.Errorf("response %s", r)
		}
		notReached(t, "gate2-api", g2Query("/v1/messages", "case=unavailable"))
		dlKubectl(t, "-n", dlInstallNS, "scale", "deploy/boxe-credprovider-k8s", "--replicas="+replicas)
		dlKubectl(t, "-n", dlInstallNS, "rollout", "status", "deploy/boxe-credprovider-k8s", "--timeout=120s")
		dlEventually(t, time.Minute, "injection again", func() (bool, string) {
			r := g2HTTP(t, g2With(g2Req(model, "POST", "/v1/messages?case=back", ph), "body", msg))
			return r.Status == 200, r.String()
		})
	})
}

// g2Scan runs the P1.G scanner on the Guest's VM RAM and inside it, with the
// real values and two canaries as needles.
func g2Scan(t *testing.T, e *env, g gateGuest) {
	e = &env{t: t, env: e.env}
	g.e = e
	scanner := gateInstallScanner(t, e, g.node)
	t.Cleanup(func() { _, _ = e.onNode(g.node, "rm -f "+gateNodeScan) })
	envC, fileC := gateRandom(), gateRandom()
	g.must(t, nil, "printf %s "+fileC+" >/tmp/gate-canary && (setsid env BOXE_GATE_CANARY="+envC+
		` python3 -c 'import time; s = open("/tmp/gate-canary").read(); time.sleep(86400)' >/dev/null 2>&1 &) ; sleep 1`)
	var needles []gatescan.Needle
	for n, v := range g2Secrets {
		needles = append(needles, gatescan.Needles("secret "+n, []byte(strings.TrimSpace(v)))...)
	}
	needles = append(needles, gatescan.Needles("canary-env", []byte(envC))...)
	needles = append(needles, gatescan.Needles("canary-file", []byte(fileC))...)
	t.Logf("%d needles from %d secrets and 2 canaries", len(needles), len(g2Secrets))
	check := func(label string, r gatescan.Report, canaries [][2]string) {
		for _, f := range r.Findings {
			if f.Kind == "needle" && strings.HasPrefix(f.ID, "secret ") {
				t.Errorf("%s: %s found at %v", label, f.ID, f.Where)
			}
		}
		for _, c := range canaries {
			found := false
			for _, f := range r.Findings {
				found = found || f.Kind == "needle" && strings.HasPrefix(f.ID, "canary-"+c[0]+" ") && f.Areas[c[1]] > 0
			}
			if !found {
				t.Errorf("%s did not find the %s canary in %s: the scan is blind", label, c[0], c[1])
			}
		}
	}
	label, vm := gateScanVM(t, e, g, needles)
	check(label, vm, [][2]string{{"env", "mem"}, {"file", "mem"}})
	if vm.Stats.MemBytes < 1<<30 {
		t.Errorf("%s: only %d bytes of QEMU memory read", label, vm.Stats.MemBytes)
	}
	label, in := gateScanInGuest(t, g, scanner, needles)
	check(label, in, [][2]string{{"env", "env"}, {"file", "fs"}, {"file", "mem"}})
	if in.Stats.Files < 1000 || in.Stats.Procs < 2 || in.Stats.MemBytes < 10<<20 {
		t.Errorf("%s covered too little: %+v", label, in.Stats)
	}
}

// g2Corpus reads every log, metric and event a secret could leak into, and
// checks it holds every failure this suite caused and no secret (D56).
func g2Corpus(t *testing.T, since time.Time) {
	var corpus strings.Builder
	corpus.WriteString(g2Saw.String())
	for _, sel := range []struct{ selector, container string }{
		{"app.kubernetes.io/name=boxe-egress", "extproc"},
		{"app.kubernetes.io/name=boxe-egress", "envoy"},
		{"app.kubernetes.io/name=boxe-egress", "certminter"},
		{"app.kubernetes.io/name=boxe-credprovider-k8s", "server"},
		{"app.kubernetes.io/name=boxe-node", ""},
		{"app.kubernetes.io/name=boxe-controller", ""},
	} {
		pods := dlPods(t, sel.selector)
		if len(pods) == 0 {
			t.Errorf("no pods for %s", sel.selector)
		}
		for _, p := range pods {
			args := []string{"-n", dlInstallNS, "logs", p, "--since-time=" + since.UTC().Format(time.RFC3339)}
			if sel.container != "" {
				args = append(args, "-c", sel.container)
			} else {
				args = append(args, "--all-containers")
			}
			out, err := dlTry(args...)
			if err != nil {
				t.Errorf("logs %s %s: %v", p, sel.container, err)
			}
			corpus.WriteString(out)
		}
	}
	for _, m := range []struct {
		selector string
		port     int
	}{{"app.kubernetes.io/name=boxe-egress", 9091}, {"app.kubernetes.io/name=boxe-node", 9465}, {"app.kubernetes.io/name=boxe-controller", 9091}} {
		for _, p := range dlPods(t, m.selector) {
			corpus.WriteString(dlKubectl(t, "get", "--raw", fmt.Sprintf("/api/v1/namespaces/%s/pods/%s:%d/proxy/metrics", dlInstallNS, p, m.port)))
		}
	}
	corpus.WriteString(dlKubectl(t, "-n", g2NS, "get", "events", "-o", "json"))
	corpus.WriteString(dlKubectl(t, "-n", dlInstallNS, "get", "events", "-o", "json"))
	corpus.WriteString(dlKubectl(t, "-n", g2NS, "logs", "gate2-api"))
	corpus.WriteString(dlKubectl(t, "-n", g2NS, "logs", "gate2-echo"))
	all := corpus.String()
	t.Logf("scanned %d bytes of responses, logs, metrics and events", len(all))
	for _, result := range []string{"ok", "403", "503"} {
		if !strings.Contains(all, `boxe_credential_fetches_total{result="`+result+`"}`) {
			t.Errorf("no boxe_credential_fetches_total for %s", result)
		}
	}
	// Every refusal reason this suite caused: its 403/503 bodies, events
	// and log lines are in the corpus.
	for _, reason := range []string{"route_not_matched", "path_not_canonical", "host_sni_mismatch", "request_malformed", "not_covered",
		"policy_rejected", "credential_refused", "credential_unavailable"} {
		if !strings.Contains(g2Saw.String(), "boxe-deny-reason\", \""+reason) && !strings.Contains(g2Saw.String(), "boxe-deny-reason: "+reason) {
			t.Errorf("no response from the gateway with reason %s was scanned", reason)
		}
	}
	if leaks := g2Leaks(all); len(leaks) != 0 {
		t.Errorf("secrets %v found in a response, log, metric or event", leaks)
	}
}
