//go:build e2e

// End-to-end: People at the Ingress Gateway, on kind, against the test
// cluster's OIDC provider (hack/oidc-up.sh: deploy/kind/oidc-idp.yaml, the
// provider internal/personauth/oidctest, issuer https://10.96.250.10), which
// kube-apiserver also trusts (deploy/kind/oidc-authentication.yaml: claim
// email, prefix "oidc:"). Run hack/oidc-up.sh once first.
//
// The test runs a copy of the production gateway (pp-gateway: the
// boxe-ingress Deployment with only the People flags added, the same image,
// Envoy configuration, service account and session key) configured with
// that issuer and the API server's claim and prefix. Callers run in pod
// pp-browser (test/e2e/people/oidc): a browser with a cookie jar that
// follows redirects and logs in at the provider, and a CLI that uses
// bearer tokens from the provider's password grant.
//
// It shows:
//
//   - a Person in an allowed group reaches the port (bob, team-b, on pp-b),
//     by bearer token and by browser session;
//
//   - a Person outside it gets 403 (alice on pp-b);
//
//   - an unauthenticated browser is redirected to login (PKCE S256, state,
//     nonce), and a non-browser request gets 401;
//
//   - a cookie issued for pp-a's hostname is not sent to pp-b's (the jar
//     holds it for pp-a's host only, and the next visit to pp-b starts a
//     login) and, copied there by hand, is refused (401 session_invalid);
//
//   - alice, with her own OIDC token and RBAC to create claims, is refused
//     a SandboxClaim by admission (boxe-backend-writer); claim pp-a,
//     written as boxe-controller with her API server username as its
//     creator stamp (as boxe-controller copies a boxe Sandbox's), is
//     reachable by alice under creator: {} and not by bob; mallory, whose
//     token claims alice's email unverified, is refused by the API server
//     and matches no creator at the gateway.
//
//     go test -tags e2e ./test/e2e/ -run People -count=1 -v
package e2e

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/yaml"
)

const (
	ppNS        = "boxe-e2e-people"
	ppIdPNS     = "boxe-test-oidc"
	ppIssuer    = "https://10.96.250.10"
	ppGateway   = "pp-gateway"
	ppAddr      = "pp-gateway.boxe-system.svc:443"
	ppLoginHost = "login.sandboxes.internal"
	ppCookie    = "__Host-boxe-session"
)

var ppHostA = "8080-pp-a." + ppNS + ".sandboxes.internal"
var ppHostB = "8080-pp-b." + ppNS + ".sandboxes.internal"

type ppHop struct {
	URL       string              `json:"url"`
	Status    int                 `json:"status"`
	Location  string              `json:"location"`
	SetCookie []string            `json:"set_cookie"`
	Reason    string              `json:"reason"`
	Headers   map[string][]string `json:"headers"`
	Body      string              `json:"body"`
	Err       string              `json:"err"`
}

type ppBrowse struct {
	Visits [][]ppHop                    `json:"visits"`
	Jar    map[string]map[string]string `json:"jar"`
}

func ppExec(t *testing.T, e *env, args ...string) string {
	t.Helper()
	out, err := e.kubectl(append([]string{"-n", ppNS, "exec", "pp-browser", "--", "/app"}, args...)...)
	if err != nil {
		t.Fatalf("pp-browser %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(out)
}

var ppCAs = []string{"-ca", "/var/run/ingress-ca/ca.pem", "-ca", "/var/run/oidc-ca/ca.pem"}

func ppGet(t *testing.T, e *env, host string, headers ...string) ppHop {
	t.Helper()
	args := append([]string{"get", "-gateway", ppAddr, "-host", host}, ppCAs...)
	for _, h := range headers {
		args = append(args, "-header", h)
	}
	var h ppHop
	out := ppExec(t, e, args...)
	if err := json.Unmarshal([]byte(out), &h); err != nil || h.Err != "" {
		t.Fatalf("get %s: %s %v", host, out, err)
	}
	return h
}

func ppBrowser(t *testing.T, e *env, user string, show []string, urls ...string) ppBrowse {
	t.Helper()
	args := append([]string{"browser", "-gateway", ppAddr, "-user", user}, ppCAs...)
	for _, u := range urls {
		args = append(args, "-url", u)
	}
	for _, h := range show {
		args = append(args, "-show", h)
	}
	var b ppBrowse
	out := ppExec(t, e, args...)
	if err := json.Unmarshal([]byte(out), &b); err != nil {
		t.Fatalf("browser: %s %v", out, err)
	}
	return b
}

func (h ppHop) echo(t *testing.T) igEcho {
	t.Helper()
	if h.Status != 200 {
		t.Fatalf("want the Guest's answer, got %+v", h)
	}
	var e igEcho
	if err := json.Unmarshal([]byte(h.Body), &e); err != nil {
		t.Fatalf("not the echo server's answer: %+v", h)
	}
	return e
}

func (h ppHop) header(name string) string {
	for k, v := range h.Headers {
		if strings.EqualFold(k, name) && len(v) > 0 {
			return v[0]
		}
	}
	return ""
}

func ppTokens(t *testing.T, e *env, user, password string) (id, access string) {
	t.Helper()
	out := ppExec(t, e, append([]string{"token", "-issuer", ppIssuer, "-secret-file", "/var/run/oidc-client/client-secret",
		"-user", user, "-password", password}, ppCAs...)...)
	var r struct {
		ID     string `json:"id_token"`
		Access string `json:"access_token"`
	}
	if err := json.Unmarshal([]byte(out), &r); err != nil || r.ID == "" {
		t.Fatalf("token for %s: %s %v", user, out, err)
	}
	return r.ID, r.Access
}

// ppKubeconfig is a kubeconfig for the kind API server with only a bearer
// token: no client certificate, which would otherwise authenticate first.
func ppKubeconfig(t *testing.T, e *env, token string) string {
	t.Helper()
	server := strings.TrimSpace(e.mustKubectl("config", "view", "--raw", "--minify", "-o", "jsonpath={.clusters[0].cluster.server}"))
	ca := strings.TrimSpace(e.mustKubectl("config", "view", "--raw", "--minify", "-o", "jsonpath={.clusters[0].cluster.certificate-authority-data}"))
	p := filepath.Join(t.TempDir(), "kubeconfig")
	cfg := fmt.Sprintf(`apiVersion: v1
kind: Config
clusters: [{name: kind, cluster: {server: %q, certificate-authority-data: %q}}]
users: [{name: oidc, user: {token: %q}}]
contexts: [{name: oidc, context: {cluster: kind, user: oidc}}]
current-context: oidc
`, server, ca, token)
	if err := os.WriteFile(p, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func ppKubectlAs(e *env, kubeconfig, stdin string, args ...string) (string, error) {
	var in []byte
	if stdin != "" {
		in = []byte(stdin)
	}
	return e.run(in, "kubectl", append([]string{"--kubeconfig", kubeconfig}, args...)...)
}

func ppBuild(t *testing.T, e *env) {
	t.Helper()
	bin := t.TempDir()
	build := exec.Command("go", "build", "-o", filepath.Join(bin, "e2e-oidc"), "./test/e2e/people/oidc")
	build.Dir = root
	build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+runtime.GOARCH)
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building the client: %v\n%s", err, out)
	}
	e.must(nil, "bash", "-c", fmt.Sprintf(`set -e; cd %s
docker build -q --build-arg CMD=e2e-oidc -t boxe/e2e-oidc:dev -f Dockerfile %s >/dev/null
hack/image-push.sh boxe/e2e-oidc:dev`, root, bin))
}

// ppGatewayDeployment is the production Deployment with the People flags.
func ppGatewayDeployment(t *testing.T) []byte {
	t.Helper()
	var dep appsv1.Deployment
	if err := yaml.Unmarshal(igDoc(t, "Deployment"), &dep); err != nil {
		t.Fatal(err)
	}
	dep.Name = ppGateway
	one := int32(1)
	dep.Spec.Replicas = &one
	dep.Spec.Selector.MatchLabels = map[string]string{"app.kubernetes.io/name": ppGateway}
	dep.Spec.Template.Labels = map[string]string{"app.kubernetes.io/name": ppGateway}
	for i, c := range dep.Spec.Template.Spec.Containers {
		switch c.Name {
		case "extproc":
			c.Args = append(c.Args, "--oidc-issuer="+ppIssuer, "--oidc-client-id=boxe",
				"--oidc-client-secret-file=/var/run/pp-oidc/client/client-secret", "--oidc-ca=/var/run/pp-oidc/ca/ca.pem",
				"--oidc-username-claim=email", "--oidc-username-prefix=oidc:", "--oidc-groups-claim=groups",
				"--oidc-audiences=boxe,boxe-cli", "--oidc-scopes=openid,email,groups", "--login-host="+ppLoginHost)
			c.VolumeMounts = append(c.VolumeMounts,
				corev1.VolumeMount{Name: "pp-oidc-ca", MountPath: "/var/run/pp-oidc/ca", ReadOnly: true},
				corev1.VolumeMount{Name: "pp-oidc-client", MountPath: "/var/run/pp-oidc/client", ReadOnly: true})
		case "certs":
			c.Args = append(c.Args, "--login-host="+ppLoginHost)
		}
		dep.Spec.Template.Spec.Containers[i] = c
	}
	dep.Spec.Template.Spec.Volumes = append(dep.Spec.Template.Spec.Volumes,
		corev1.Volume{Name: "pp-oidc-ca", VolumeSource: corev1.VolumeSource{ConfigMap: &corev1.ConfigMapVolumeSource{
			LocalObjectReference: corev1.LocalObjectReference{Name: "pp-oidc-ca"}}}},
		corev1.Volume{Name: "pp-oidc-client", VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: "pp-oidc-client"}}})
	b, _ := yaml.Marshal(dep)
	svc := fmt.Sprintf(`apiVersion: v1
kind: Service
metadata: {name: %s, namespace: %s}
spec:
  selector: {app.kubernetes.io/name: %s}
  ports: [{name: https, port: 443, targetPort: https}]
`, ppGateway, agentNS, ppGateway)
	return append(append(b, []byte("\n---\n")...), []byte(svc)...)
}

func ppEvent(t *testing.T, e *env, requestID string) map[string]any {
	t.Helper()
	if requestID == "" {
		t.Fatal("response carried no x-request-id")
	}
	var found map[string]any
	eventually(t, "ingress event "+requestID, 30*time.Second, func() (bool, string) {
		for _, ev := range igDecisions(t, e, "app.kubernetes.io/name="+ppGateway, "extproc") {
			if ev["request_id"] == requestID {
				found = ev
				return true, ""
			}
		}
		return false, ""
	})
	return found
}

// Isolated: its own namespace and its own copy of the gateway. It rotates
// the People session key Secret, which no other suite uses.
func TestPeople(t *testing.T) {
	parallelSuite(t, guestMiB(2, 256), ppNS)
	e := &env{t: t, env: dockerEnv(t)}
	if out, err := e.kubectl("-n", ppIdPNS, "rollout", "status", "deploy/oidc-idp", "--timeout=60s"); err != nil {
		t.Fatalf("the test OIDC provider is not running (run hack/oidc-up.sh): %v %s", err, out)
	}
	if _, err := e.kubectl("-n", agentNS, "get", "secret", "boxe-ingress-session-key"); err != nil {
		t.Fatalf("Secret boxe-ingress-session-key missing: re-run Job boxe-ingress-init (make deploy): %v", err)
	}
	ppBuild(t, e)

	cleanup := func(wait string) {
		_, _ = e.kubectl("delete", "ns", ppNS, "--wait="+wait, "--timeout=180s")
		_, _ = e.kubectl("-n", agentNS, "delete", "deploy,svc", ppGateway, "--ignore-not-found", "--wait="+wait)
		_, _ = e.kubectl("-n", agentNS, "delete", "configmap", "pp-oidc-ca", "--ignore-not-found")
		_, _ = e.kubectl("-n", agentNS, "delete", "secret", "pp-oidc-client", "--ignore-not-found")
	}
	cleanup("true")
	if os.Getenv("BOXE_E2E_KEEP") == "" {
		t.Cleanup(func() { cleanup("false") })
	}

	// The provider's CA, client secret and users.
	get := func(key string) []byte {
		out := e.mustKubectl("-n", ppIdPNS, "get", "secret", "oidc-idp", "-o", "jsonpath={.data."+strings.ReplaceAll(key, ".", `\.`)+"}")
		b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(out))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	var cfg struct {
		Users map[string]struct {
			Password string `json:"password"`
		} `json:"users"`
	}
	if err := json.Unmarshal(get("config.json"), &cfg); err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	write := func(name string, b []byte) string {
		p := filepath.Join(tmp, name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	caFile, secretFile := write("ca.pem", get("ca.crt")), write("client-secret", get("client-secret"))
	md := filepath.Join(root, "test", "e2e", "people")
	e2eCreateTeamNS(t, ppNS)
	for _, ns := range []string{ppNS, agentNS} {
		e.mustKubectl("-n", ns, "create", "configmap", "pp-oidc-ca", "--from-file=ca.pem="+caFile)
		e.mustKubectl("-n", ns, "create", "secret", "generic", "pp-oidc-client", "--from-file=client-secret="+secretFile)
	}
	e.mustKubectl("-n", ppNS, "create", "configmap", "pp-echo", "--from-file=echo.py="+filepath.Join(root, "test", "e2e", "ingress", "echo.py"))
	e.mustKubectl(append(asBoxeController, "apply", "-f", filepath.Join(md, "manifests.yaml"))...)
	e.must(ppGatewayDeployment(t), "kubectl", "--context", ctx, "apply", "-f", "-")
	e.waitPodReady(ppNS, "pp-browser", 2*time.Minute)

	// Tokens from the provider, and what the API server makes of them.
	aliceID, _ := ppTokens(t, e, "alice", cfg.Users["alice"].Password)
	bobID, bobAccess := ppTokens(t, e, "bob", cfg.Users["bob"].Password)
	malloryID, _ := ppTokens(t, e, "mallory", cfg.Users["mallory"].Password)
	aliceKC := ppKubeconfig(t, e, aliceID)
	out, err := ppKubectlAs(e, aliceKC, "", "auth", "whoami", "-o", "jsonpath={.status.userInfo.username} {.status.userInfo.groups}")
	if err != nil || !strings.HasPrefix(out, "oidc:alice@example.com ") || !strings.Contains(out, "oidc:team-a") {
		t.Fatalf("the API server does not authenticate alice's ID token as oidc:alice@example.com (hack/oidc-up.sh): %v %s", err, out)
	}
	t.Logf("API server: alice's token is %s", out)
	if out, err := ppKubectlAs(e, ppKubeconfig(t, e, malloryID), "", "auth", "whoami"); err == nil {
		t.Fatalf("the API server accepted mallory's unverified email: %s", out)
	}

	// Claim pp-a: refused to alice herself (only boxe-controller writes
	// claims), then written as boxe-controller with her stamp.
	claim, _ := os.ReadFile(filepath.Join(md, "claim.yaml"))
	if out, err := ppKubectlAs(e, aliceKC, string(claim), "create", "-f", "-"); err == nil ||
		!strings.Contains(out, "ValidatingAdmissionPolicy 'boxe-backend-writer'") {
		t.Fatalf("alice creating claim pp-a: %v %s, want refused by boxe-backend-writer", err, out)
	}
	// The stamp is the API server's username for alice's token, as
	// admission would stamp a boxe Sandbox she created.
	if out, err := ppKubectlAs(e, aliceKC, "", "auth", "whoami", "-o", "jsonpath={.status.userInfo.username}"); err != nil || out != "oidc:alice@example.com" {
		t.Fatalf("alice's API server username %q (%v), want oidc:alice@example.com", out, err)
	}
	e.must([]byte(claim), "kubectl", append(append([]string{"--context", ctx}, asBoxeController...), "create", "-f", "-")...)
	stamp := e.jsonpath("sandboxclaim.extensions.agents.x-k8s.io", "pp-a", ppNS, `{.metadata.annotations.boxe\.dev/creator}`)
	if stamp != "oidc:alice@example.com" {
		t.Fatalf("claim pp-a stamped %q", stamp)
	}
	var podA string
	eventually(t, "pod of claim pp-a", 4*time.Minute, func() (bool, string) {
		out, _ := e.kubectl("-n", ppNS, "get", "pods", "-o", "json")
		var l corev1.PodList
		if json.Unmarshal([]byte(out), &l) != nil {
			return false, out
		}
		for _, p := range l.Items {
			if p.Annotations["agents.x-k8s.io/claim-name"] == "pp-a" && p.Labels["agents.x-k8s.io/claim-uid"] != "" {
				podA = p.Name
				return true, ""
			}
		}
		return false, ""
	})
	e.waitPodReady(ppNS, podA, 4*time.Minute)
	if s := e.jsonpath("pod", podA, ppNS, `{.metadata.annotations.boxe\.dev/creator}`); s != "oidc:alice@example.com" {
		t.Fatalf("pod %s stamped %q", podA, s)
	}
	eventually(t, "pod pp-b", 4*time.Minute, func() (bool, string) {
		_, err := e.kubectl("-n", ppNS, "get", "pod", "pp-b")
		return err == nil, ""
	})
	e.waitPodReady(ppNS, "pp-b", 4*time.Minute)
	e.mustKubectl("-n", agentNS, "rollout", "status", "deploy/"+ppGateway, "--timeout=180s")
	eventually(t, "pp-gateway loaded the issuer", time.Minute, func() (bool, string) {
		h := ppGet(t, e, ppHostA, "Authorization:Bearer "+aliceID)
		return h.Status == 200, fmt.Sprintf("%d %s", h.Status, h.Reason)
	})

	bearer := func(tok string) string { return "Authorization:Bearer " + tok }

	t.Run("creator: alice reaches her claim, bob and mallory do not", func(t *testing.T) {
		h := ppGet(t, e, ppHostA, bearer(aliceID))
		echo := h.echo(t)
		caller := echo.header("boxe-caller")
		if len(caller) != 1 || !strings.Contains(caller[0], `kind=person`) || !strings.Contains(caller[0], `username="oidc:alice@example.com"`) {
			t.Fatalf("boxe-caller %v", caller)
		}
		if len(echo.header("authorization")) != 0 {
			t.Fatalf("the Person's bearer token reached the Guest: %v", echo.header("authorization"))
		}
		ev := ppEvent(t, e, h.header("x-request-id"))
		c, _ := ev["caller"].(map[string]any)
		r, _ := ev["rule"].(map[string]any)
		if ev["decision"] != "allow" || c["kind"] != "person" || c["username"] != "oidc:alice@example.com" || r["kind"] != "creator" {
			t.Fatalf("event %v", ev)
		}
		for name, tok := range map[string]string{"bob": bobID, "mallory": malloryID} {
			h := ppGet(t, e, ppHostA, bearer(tok))
			if h.Status != 403 || h.Reason != "not_allowed" {
				t.Fatalf("%s on alice's claim: %d %s", name, h.Status, h.Reason)
			}
			ev := ppEvent(t, e, h.header("x-request-id"))
			if ev["reason"] != "caller_not_allowed" {
				t.Fatalf("%s: event %v", name, ev)
			}
			if c, _ := ev["caller"].(map[string]any); name == "mallory" && c["username"] != nil {
				t.Fatalf("mallory derived a username from an unverified email: %v", ev)
			}
		}
	})

	t.Run("a Person in an allowed group reaches the port, one outside gets 403", func(t *testing.T) {
		// bob is in team-b: an ID token and an access token (audience boxe-cli).
		for _, tok := range []string{bobID, bobAccess} {
			echo := ppGet(t, e, ppHostB, bearer(tok)).echo(t)
			if c := echo.header("boxe-caller"); len(c) != 1 || !strings.Contains(c[0], `groups=("team-b")`) {
				t.Fatalf("boxe-caller %v", c)
			}
		}
		h := ppGet(t, e, ppHostB, bearer(aliceID))
		if h.Status != 403 || h.Reason != "not_allowed" {
			t.Fatalf("alice on pp-b: %d %s", h.Status, h.Reason)
		}
		// By browser session too.
		b := ppBrowser(t, e, "bob", nil, "https://"+ppHostB+"/")
		last := b.Visits[0][len(b.Visits[0])-1]
		if c := last.echo(t).header("boxe-caller"); len(c) != 1 || !strings.Contains(c[0], `subject="bob-id"`) {
			t.Fatalf("bob by browser: %v", c)
		}
		b = ppBrowser(t, e, "alice", nil, "https://"+ppHostB+"/")
		if last := b.Visits[0][len(b.Visits[0])-1]; last.Status != 403 || last.Reason != "not_allowed" {
			t.Fatalf("alice by browser on pp-b: %+v", last)
		}
	})

	t.Run("an unauthenticated browser is redirected to login", func(t *testing.T) {
		h := ppGet(t, e, ppHostA, "Accept:text/html")
		if h.Status != 302 || h.Reason != "login_required" || !strings.HasPrefix(h.Location, ppIssuer+"/authorize?") {
			t.Fatalf("%+v", h)
		}
		for _, p := range []string{"code_challenge_method=S256", "code_challenge=", "nonce=", "state=", "client_id=boxe",
			"redirect_uri=https%3A%2F%2F" + ppLoginHost + "%2Fcallback"} {
			if !strings.Contains(h.Location, p) {
				t.Fatalf("authorization URL lacks %s: %s", p, h.Location)
			}
		}
		if len(h.SetCookie) != 1 || !strings.HasPrefix(h.SetCookie[0], "__Host-boxe-login=") {
			t.Fatalf("set-cookie %v", h.SetCookie)
		}
		if h := ppGet(t, e, ppHostA); h.Status != 401 || h.Reason != "caller_unauthenticated" {
			t.Fatalf("non-browser: %+v", h)
		}
	})

	t.Run("a cookie for A's hostname is not sent to or accepted for B's", func(t *testing.T) {
		// One browser: log in on pp-a, then open pp-b.
		b := ppBrowser(t, e, "alice", []string{ppHostA, ppHostB}, "https://"+ppHostA+"/page", "https://"+ppHostB+"/page")
		a := b.Visits[0]
		if len(a) != 5 || a[0].Reason != "login_required" || !strings.HasPrefix(a[1].URL, ppIssuer+"/authorize") ||
			!strings.HasPrefix(a[2].URL, "https://"+ppLoginHost+"/callback") || !strings.Contains(a[3].URL, "/.boxe/oidc/session") {
			t.Fatalf("login hops %+v", a)
		}
		var set string
		for _, c := range a[3].SetCookie {
			if strings.HasPrefix(c, ppCookie+"=") {
				set = c
			}
		}
		for _, attr := range []string{"; Path=/", "; Secure", "; HttpOnly", "; SameSite=Lax", "; Max-Age="} {
			if !strings.Contains(set, attr) {
				t.Fatalf("session cookie lacks %s: %s", attr, set)
			}
		}
		if strings.Contains(strings.ToLower(set), "domain=") {
			t.Fatalf("session cookie has a Domain: %s", set)
		}
		echo := a[4].echo(t)
		if c := echo.header("boxe-caller"); len(c) != 1 || !strings.Contains(c[0], `username="oidc:alice@example.com"`) {
			t.Fatalf("boxe-caller %v", c)
		}
		for _, c := range echo.header("cookie") {
			if strings.Contains(c, "__Host-boxe") {
				t.Fatalf("a gateway cookie reached the Guest: %s", c)
			}
		}
		// The jar holds A's cookie for A's hostname only: the visit to pp-b
		// then logs in afresh and gets pp-b's own cookie, never A's.
		value := b.Jar[ppHostA][ppCookie]
		if value == "" || b.Jar[ppHostB][ppCookie] == value {
			t.Fatalf("jar %v", b.Jar)
		}
		// Not sent: the visit to pp-b started with no session (a login).
		if bv := b.Visits[1]; bv[0].Reason != "login_required" {
			t.Fatalf("pp-b's first hop %+v", bv[0])
		}
		// Not accepted: copied to pp-b by hand.
		h := ppGet(t, e, ppHostB, "Cookie:"+ppCookie+"="+value)
		if h.Status != 401 || h.Reason != "session_invalid" {
			t.Fatalf("A's cookie on B: %d %s", h.Status, h.Reason)
		}
		// The same cookie still works on pp-a, and an application cookie
		// passes beside it.
		echo = ppGet(t, e, ppHostA, "Cookie:"+ppCookie+"="+value+"; app=1").echo(t)
		if c := echo.header("cookie"); len(c) != 1 || c[0] != "app=1" {
			t.Fatalf("cookie at the Guest %v", c)
		}
	})

	// The session key rotates without logging anyone out: a session sealed
	// before the rotation keeps working through add and activate, and is
	// refused once its key is retired (the negative case); a new login
	// then works with the new key.
	t.Run("the session key rotates without logging anyone out", func(t *testing.T) {
		rotate := func(args ...string) {
			t.Helper()
			cmd := exec.Command("go", append([]string{"run", "./cmd/boxe-ingress-extproc", "session-key"}, append(args, "--context", "kind-boxe")...)...)
			cmd.Dir = root
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("session-key %s: %v\n%s", strings.Join(args, " "), err, out)
			}
		}
		b := ppBrowser(t, e, "alice", []string{ppHostA}, "https://"+ppHostA+"/page")
		old := b.Jar[ppHostA][ppCookie]
		if old == "" {
			t.Fatalf("no session cookie: %v", b.Jar)
		}
		works := func(value string) bool {
			return ppGet(t, e, ppHostA, "Cookie:"+ppCookie+"="+value).Status == 200
		}
		// Every replica answers the same way several times in a row, so a
		// replica that has not reloaded yet cannot pass for one that has.
		consistently := func(what string, cond func() bool) {
			t.Helper()
			deadline := time.Now().Add(4 * time.Minute)
			for run := 0; run < 8; {
				if cond() {
					run++
				} else {
					run = 0
					time.Sleep(3 * time.Second)
				}
				if time.Now().After(deadline) {
					t.Fatalf("timed out waiting for %s", what)
				}
			}
			t.Logf("ok: %s", what)
		}
		rotate("add")
		consistently("the old session works with a next key added", func() bool { return works(old) })
		rotate("activate", "--force") // the waits are shown by internal/personauth's tests
		consistently("the old session works after the new key signs", func() bool { return works(old) })
		// Once every replica seals with the new key, a fresh login opens on
		// all of them.
		time.Sleep(2 * time.Minute)
		fresh := ppBrowser(t, e, "alice", []string{ppHostA}, "https://"+ppHostA+"/page").Jar[ppHostA][ppCookie]
		if fresh == "" || fresh == old {
			t.Fatalf("no new session cookie")
		}
		consistently("a session sealed with the new key works", func() bool { return works(fresh) })
		rotate("retire", "--force")
		consistently("the old session is refused once its key is retired", func() bool {
			h := ppGet(t, e, ppHostA, "Cookie:"+ppCookie+"="+old)
			return h.Status == 401 && h.Reason == "session_invalid"
		})
		consistently("the new session still works", func() bool { return works(fresh) })
	})
}
