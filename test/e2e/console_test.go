//go:build e2e

// End-to-end: boxectl console on kind, driven through its API only,
// as the page drives it. Objects in test/e2e/console/objects.yaml;
// namespace boxe-e2e-console, deleted afterwards (BOXE_E2E_KEEP=1 keeps
// it); the SandboxClass con-e2e is cluster-scoped and deleted by the test.
// It runs as the kubeconfig's admin user, who may read the boxe
// components' logs, so activity is available; a Role and RoleBinding grant
// that user the use of the class in the namespace, as a Team's
// would. Listing classes needs get and list on sandboxclasses, which the
// shipped ClusterRole boxe-sandboxclass-reader gives every authenticated
// user (deploy/charts/boxe/templates/boxe-sandbox-class.yaml).
//
// It shows the parts of the console that need a cluster:
//
//   - the console lists the SandboxClass the user may use in the
//     namespace;
//
//   - a Sandbox created through the console from that class is a boxe
//     Sandbox (as boxectl sandbox create writes) naming the class
//     and declaring its own port 8080, and becomes bound with its
//     certificate issued; the pod declares that port, and the Ingress
//     check counts it as declared, and not 9090;
//
//   - an EgressPolicy applied through the console allows GET /allowed on
//     the origin and not GET /blocked;
//
//   - from inside the Guest, one allowed and one refused request, and both
//     decision events arrive on the console's event stream for that
//     Sandbox;
//
//   - the console explains the refused request with the same reason;
//
//   - the policy, edited through the console to allow the second path,
//     allows the next request;
//
//   - deleting the Sandbox through the console removes it and its claim.
//
//     go test -tags e2e ./test/e2e/ -run Console -count=1 -v
package e2e

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

const (
	conCtx    = "kind-boxe"
	conNS     = "boxe-e2e-console"
	conClass  = "con-e2e"
	conClaim  = "con-a"
	conOrigin = "con-origin.boxe-e2e-console.svc.cluster.local"
)

type conClient struct {
	t    *testing.T
	base string
	http *http.Client
}

func (c *conClient) do(method, path string, body any) (int, []byte) {
	c.t.Helper()
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			c.t.Fatal(err)
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, c.base+path, rd)
	if err != nil {
		c.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if method != http.MethodGet {
		req.Header.Set("X-Boxe-Console", "1")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		c.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, out
}

func (c *conClient) must(method, path string, body any, want int) []byte {
	c.t.Helper()
	code, out := c.do(method, path, body)
	if code != want {
		c.t.Fatalf("%s %s: %d, want %d: %s", method, path, code, want, out)
	}
	return out
}

// startConsole builds boxectl, runs boxectl console against kind and
// returns a client holding its session cookie.
func startConsole(t *testing.T) *conClient {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "boxectl")
	if out, err := sbcRun("", "go", "build", "-o", bin, "./cmd/boxectl"); err != nil {
		t.Fatalf("building boxectl: %v\n%s", err, out)
	}
	ctx, cancel := context.WithCancel(context.Background())
	// -n: a Team namespace holding only a class's use grant has no
	// namespaced boxe object yet, so "every namespace" would not show it.
	cmd := exec.CommandContext(ctx, bin, "console", "--context", conCtx, "-n", conNS, "--no-browser")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); _ = cmd.Wait() })
	urlRE := regexp.MustCompile(`http://127\.0\.0\.1:\d+/\?t=[A-Za-z0-9_-]+`)
	found := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(stdout)
		for sc.Scan() {
			if u := urlRE.FindString(sc.Text()); u != "" {
				found <- u
			}
		}
	}()
	var launch string
	select {
	case launch = <-found:
	case <-time.After(90 * time.Second):
		t.Fatal("boxectl console printed no URL in 90s")
	}
	jar, _ := cookiejar.New(nil)
	hc := &http.Client{Jar: jar, Timeout: 30 * time.Second}
	resp, err := hc.Get(launch)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	base := strings.SplitN(launch, "/?", 2)[0]
	return &conClient{t: t, base: base, http: hc}
}

// conGuest runs a command in the Sandbox's Guest and returns its output.
func conGuest(t *testing.T, pod string, args ...string) (string, error) {
	t.Helper()
	return sbcRun("", "kubectl", append([]string{"--context", conCtx, "-n", conNS, "exec", pod, "--"}, args...)...)
}

func conPolicy(paths ...string) map[string]any {
	p := make([]any, len(paths))
	for i, s := range paths {
		p[i] = s
	}
	return map[string]any{
		"apiVersion": "boxe.boxeai.github.io/v1alpha1", "kind": "EgressPolicy",
		"metadata": map[string]any{"name": "con", "namespace": conNS},
		"spec": map[string]any{
			"sandboxSelector": map[string]any{"matchLabels": map[string]any{"boxe.dev/profile": "con-e2e"}},
			"rules": []any{map[string]any{"http": map[string]any{
				"hosts":  []any{conOrigin},
				"routes": []any{map[string]any{"methods": []any{"GET"}, "paths": p}},
			}}},
		},
	}
}

type conEvent struct {
	Stage    string `json:"stage"`
	Decision string `json:"decision"`
	Reason   string `json:"reason"`
	Request  *struct {
		Method string `json:"method"`
		Path   string `json:"path"`
	} `json:"request"`
}

// Isolated: its own namespace and SandboxClass; reads component logs it filters by its own Sandbox.
func TestConsole(t *testing.T) {
	parallelSuite(t, guestMiB(1, 256), conNS)
	t.Cleanup(func() {
		if os.Getenv("BOXE_E2E_KEEP") != "" {
			return
		}
		_, _ = sbcRun("", "kubectl", "--context", conCtx, "delete", "namespace", conNS, "--ignore-not-found", "--wait=false")
		// Cluster-scoped: the namespace's deletion does not take it.
		_, _ = sbcRun("", "kubectl", "--context", conCtx, "delete", "sandboxclasses.boxe.boxeai.github.io", conClass, "--ignore-not-found", "--wait=false")
	})
	e2eCreateTeamNS(t, conNS)
	sbcAdmin(t, "", "apply", "-f", "test/e2e/console/objects.yaml")
	sbcAdmin(t, "", "-n", conNS, "wait", "--for=condition=Ready", "pod/con-origin", "--timeout=3m")
	waitServiceEndpoints(t, conNS, 2*time.Minute)
	sbcAdmin(t, "", "wait", "--for=condition=Accepted", "sandboxclasses.boxe.boxeai.github.io/"+conClass, "--timeout=2m")
	_, _ = sbcRun("", "kubectl", "--context", conCtx, "-n", conNS, "delete", "egresspolicy", "con", "--ignore-not-found")

	c := startConsole(t)

	// The session names the user and the namespace.
	var sess struct {
		User       struct{ Username string }
		Namespaces []string
		Can        map[string]map[string]struct{ Allowed bool }
	}
	_ = json.Unmarshal(c.must("GET", "/api/session", nil, 200), &sess)
	if sess.User.Username == "" || !sess.Can[conNS]["createSandbox"].Allowed {
		t.Fatalf("session: %+v", sess)
	}
	if _, ok := sess.Can[conNS]["writeTemplate"]; ok {
		t.Errorf("the session still offers writeTemplate: %+v", sess.Can[conNS])
	}

	// The use grant, to the user the console runs as.
	rb := sbcAdmin(t, "", "-n", conNS, "create", "rolebinding", "con-e2e-use", "--role=con-e2e-use", "--user="+sess.User.Username, "--dry-run=client", "-o", "yaml")
	sbcAdmin(t, rb, "apply", "-f", "-")

	// The console lists the class for the namespace, read-only.
	var classes struct {
		Classes []struct {
			Name     string            `json:"name"`
			Labels   map[string]string `json:"labels"`
			Accepted string            `json:"accepted"`
		} `json:"classes"`
	}
	_ = json.Unmarshal(c.must("GET", "/api/classes?namespace="+conNS, nil, 200), &classes)
	listed := false
	for _, cl := range classes.Classes {
		if cl.Name == conClass {
			listed = cl.Labels["boxe.dev/profile"] == "con-e2e" && cl.Labels["boxe.dev/class"] == conClass && cl.Accepted == "True"
		}
	}
	if !listed {
		t.Fatalf("GET /api/classes does not list %s, accepted and labelled: %+v", conClass, classes)
	}

	// The policy, through the console: GET /allowed only.
	c.must("POST", "/api/egresspolicies", map[string]any{"object": conPolicy("/allowed")}, 201)

	// The Sandbox, through the console, until bound with its certificate.
	// The python image's CMD exits at once, so the Sandbox sleeps instead.
	c.must("POST", "/api/sandboxes", map[string]any{"namespace": conNS, "name": conClaim, "className": conClass, "ports": []int{8080}, "args": []string{"sleep", "infinity"}}, 201)
	var sb struct {
		Kind        string `json:"kind"`
		Class       string `json:"class"`
		Bound       bool   `json:"bound"`
		Pod         string `json:"pod"`
		Certificate struct {
			Issued bool `json:"issued"`
		} `json:"certificate"`
		EgressPolicies []struct{ Name, Accepted string } `json:"egressPolicies"`
	}
	sbcEventually(t, 6*time.Minute, "the Sandbox to be bound with its certificate issued", func() bool {
		code, out := c.do("GET", "/api/sandboxes/"+conNS+"/"+conClaim, nil)
		if code != 200 {
			return false
		}
		_ = json.Unmarshal(out, &sb)
		return sb.Bound && sb.Certificate.Issued
	})
	if sb.Kind != "Sandbox" || sb.Class != conClass {
		t.Errorf("the console created a %q of class %q, want a boxe Sandbox of %s", sb.Kind, sb.Class, conClass)
	}
	if out := sbcAdmin(t, "", "-n", conNS, "get", "sandboxes.boxe.boxeai.github.io/"+conClaim, "-o", "jsonpath={.spec}"); !strings.Contains(out, `"className":"`+conClass+`"`) || strings.Contains(out, "template") {
		t.Errorf("the boxe Sandbox's spec: %s", out)
	}
	if out := sbcAdmin(t, "", "-n", conNS, "get", "pod", sb.Pod, "-o", "jsonpath={.spec.containers[0].ports[*].containerPort}"); strings.TrimSpace(out) != "8080" {
		t.Errorf("the pod declares ports %q, want the Sandbox's 8080", out)
	}
	for _, c2 := range []struct {
		port int
		want bool
	}{{8080, false}, {9090, true}} {
		out := c.must("POST", "/api/ingresspolicies/check", map[string]any{"object": map[string]any{
			"metadata": map[string]any{"name": "con-in", "namespace": conNS},
			"spec": map[string]any{"sandboxSelector": map[string]any{"matchLabels": map[string]any{"boxe.dev/class": conClass}},
				"rules": []any{map[string]any{"ports": []int{c2.port}, "from": []any{map[string]any{"creator": map[string]any{}}}}}},
		}}, 200)
		if got := strings.Contains(string(out), "port-not-declared"); got != c2.want {
			t.Errorf("Ingress check of port %d: port-not-declared %v, want %v: %s", c2.port, got, c2.want, out)
		}
	}
	if len(sb.EgressPolicies) != 1 || sb.EgressPolicies[0].Name != "con" || sb.EgressPolicies[0].Accepted != "True" {
		t.Errorf("selecting policies: %+v", sb.EgressPolicies)
	}

	// Listen for this Sandbox's decisions before making requests.
	req, _ := http.NewRequest("GET", c.base+"/api/events/stream?sandbox="+conNS+"/"+conClaim, nil)
	sctx, scancel := context.WithCancel(context.Background())
	defer scancel()
	stream := &http.Client{Jar: c.http.Jar} // no timeout: the stream stays open
	resp, err := stream.Do(req.WithContext(sctx))
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("event stream: %v %v", err, resp)
	}
	events := make(chan conEvent, 64)
	go func() {
		sc := bufio.NewScanner(resp.Body)
		for sc.Scan() {
			if d, ok := strings.CutPrefix(sc.Text(), "data: "); ok {
				var e conEvent
				if json.Unmarshal([]byte(d), &e) == nil {
					events <- e
				}
			}
		}
	}()
	waitFor := func(path, decision string) conEvent {
		t.Helper()
		deadline := time.After(2 * time.Minute)
		for {
			select {
			case e := <-events:
				if e.Stage == "request" && e.Request != nil && e.Request.Path == path && e.Decision == decision {
					return e
				}
			case <-deadline:
				t.Fatalf("no %s event for GET %s on the console's stream", decision, path)
			}
		}
	}

	// From inside the Guest: one allowed request, one refused.
	// Policy changes reach the gateway within seconds, so the first allowed
	// request is retried briefly.
	sbcEventually(t, time.Minute, "GET /allowed to answer from inside the Guest", func() bool {
		out, err := conGuest(t, sb.Pod, "wget", "-qO-", "http://"+conOrigin+"/allowed")
		if err != nil {
			t.Logf("GET /allowed: %v %s", err, out)
		}
		return err == nil && strings.Contains(out, "BOXE-CON-ORIGIN /allowed")
	})
	waitFor("/allowed", "allow")
	if out, err := conGuest(t, sb.Pod, "wget", "-qO-", "http://"+conOrigin+"/blocked"); err == nil || strings.Contains(out, "BOXE-CON-ORIGIN") {
		t.Fatalf("refused request reached the origin: %s", out)
	}
	refused := waitFor("/blocked", "deny")
	if refused.Reason != "route_not_matched" {
		t.Errorf("refused reason %q, want route_not_matched", refused.Reason)
	}

	// The console explains it with the same reason.
	var ex struct{ Decision, Reason string }
	_ = json.Unmarshal(c.must("POST", "/api/explain", map[string]any{
		"namespace": conNS, "labels": map[string]string{"boxe.dev/profile": "con-e2e"},
		"request": "GET http://" + conOrigin + "/blocked"}, 200), &ex)
	if ex.Decision != "deny" || ex.Reason != "NoMatchingRoute" {
		t.Errorf("explain: %+v, want deny NoMatchingRoute (route_not_matched)", ex)
	}

	// Edit the policy through the console; the next request is allowed.
	var item struct {
		Object map[string]any `json:"object"`
	}
	_ = json.Unmarshal(c.must("GET", "/api/egresspolicies/"+conNS+"/con", nil, 200), &item)
	edited := conPolicy("/allowed", "/blocked")
	edited["metadata"].(map[string]any)["resourceVersion"] = item.Object["metadata"].(map[string]any)["resourceVersion"]
	c.must("PUT", "/api/egresspolicies/"+conNS+"/con", map[string]any{"object": edited}, 200)
	sbcEventually(t, time.Minute, "the edited policy to allow GET /blocked", func() bool {
		out, err := conGuest(t, sb.Pod, "wget", "-qO-", "http://"+conOrigin+"/blocked")
		return err == nil && strings.Contains(out, "BOXE-CON-ORIGIN /blocked")
	})
	waitFor("/blocked", "allow")

	// Delete through the console: the boxe Sandbox and its claim go.
	c.must("DELETE", "/api/sandboxes/"+conNS+"/"+conClaim, nil, 204)
	sbcEventually(t, 2*time.Minute, "the Sandbox and its claim to be gone", func() bool {
		out, _ := sbcRun("", "kubectl", "--context", conCtx, "-n", conNS, "get",
			"sandboxes.boxe.boxeai.github.io/"+conClaim, "sandboxclaim/"+conClaim, "--ignore-not-found", "-o", "name")
		return strings.TrimSpace(out) == ""
	})
	fmt.Println("console e2e: done")
}
