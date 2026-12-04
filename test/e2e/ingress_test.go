//go:build e2e

// P4.4 end-to-end: the Ingress Gateway, boxe-ingress, in front of Kata
// Guests on kind. Callers run on the control plane (test/e2e/ingress/client)
// and reach https://<port>-<sandbox>.<namespace>.sandboxes.internal through
// the boxe-ingress Service; each Guest runs an echo server
// (test/e2e/ingress/echo.py) that returns the request it received.
//
// Service Callers present their pods' component certificates. Sandbox
// Callers present Sandbox Tokens; until P4.6 makes the Egress Gateway attach
// tokens, and since boxe-identity mints only for boxe-egress and
// boxe-credprovider-aws (neither may be impersonated here), the test signs
// tokens with its own issuer, served over HTTPS in the test namespace, and
// runs a copy of the gateway (ig-gateway, same image, Envoy config and
// service account, only --token-issuer and its CA changed) that trusts it.
// The production boxe-ingress is shown to have loaded the real issuer's
// keys, and to refuse the test issuer's tokens.
package e2e

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/yaml"

	"github.com/samueltorres/boxe/internal/ingress"
	"github.com/samueltorres/boxe/internal/sandboxtoken"
)

const (
	igNS       = "boxe-e2e-ingress"
	igDomain   = "sandboxes.internal"
	igIssuer   = "https://ig-issuer.boxe-e2e-ingress.svc"
	igGateway  = "ig-gateway"
	igProdAddr = "boxe-ingress.boxe-system.svc:443"
	igTestAddr = "ig-gateway.boxe-system.svc:443"
	igService  = "spiffe://boxe.local/ns/boxe-e2e-ingress/sa/ig-service"
)

type igResult struct {
	Status   int               `json:"status"`
	Reason   string            `json:"reason"`
	Proto    string            `json:"proto"`
	Headers  map[string]string `json:"headers"`
	Body     string            `json:"body"`
	PeerCert string            `json:"peer_cert"`
	Err      string            `json:"err"`
}

type igEcho struct {
	Path     string      `json:"path"`
	Hostname string      `json:"hostname"`
	Peer     string      `json:"peer"`
	Headers  [][2]string `json:"headers"`
}

func (r igResult) echo(t *testing.T) igEcho {
	t.Helper()
	var e igEcho
	if err := json.Unmarshal([]byte(r.Body), &e); err != nil {
		t.Fatalf("not the echo server's answer: %+v", r)
	}
	return e
}

func (e igEcho) header(name string) []string {
	var out []string
	for _, h := range e.Headers {
		if h[0] == name {
			out = append(out, h[1])
		}
	}
	return out
}

func igHost(port int, name string, direct bool) string {
	if direct {
		return fmt.Sprintf("%d-%s.direct.%s.%s", port, name, igNS, igDomain)
	}
	return fmt.Sprintf("%d-%s.%s.%s", port, name, igNS, igDomain)
}

// igGet makes one request from a client pod.
func igGet(t *testing.T, e *env, pod string, args ...string) igResult {
	t.Helper()
	full := append([]string{"-n", igNS, "exec", pod, "--", "/app", "get"}, args...)
	if pod == "ig-service" || pod == "ig-other" {
		if !slices.Contains(args, "-cert") && !slices.Contains(args, "-certdata") {
			full = append(full, "-cert", "/var/run/boxe-id/credentialbundle.pem")
		}
	}
	out, err := e.kubectl(full...)
	var r igResult
	if jerr := json.Unmarshal([]byte(strings.TrimSpace(out)), &r); jerr != nil {
		t.Fatalf("client output %q: %v %v", out, err, jerr)
	}
	return r
}

func igBuildClient(t *testing.T, e *env) {
	t.Helper()
	bin := t.TempDir()
	build := exec.Command("go", "build", "-o", filepath.Join(bin, "e2e-ingress-client"), "./test/e2e/ingress/client")
	build.Dir = root
	build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+runtime.GOARCH)
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building the client: %v\n%s", err, out)
	}
	e.must(nil, "bash", "-c", fmt.Sprintf(`set -e; cd %s
docker build -q --build-arg CMD=e2e-ingress-client -t boxe/e2e-ingress-client:dev -f Dockerfile %s >/dev/null
hack/image-push.sh boxe/e2e-ingress-client:dev`, root, bin))
}

func igPods(e *env, namespace, selector string) []string {
	out, _ := e.kubectl("-n", namespace, "get", "pods", "-l", selector, "--field-selector=status.phase=Running",
		"-o", "jsonpath={.items[*].metadata.name}")
	return strings.Fields(out)
}

// igDecisions reads the decision events of a container of every pod
// matching selector in boxe-system.
func igDecisions(t *testing.T, e *env, selector, container string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, p := range igPods(e, agentNS, selector) {
		args := []string{"-n", agentNS, "logs", p, "--since=30m"}
		if container != "" {
			args = append(args, "-c", container)
		}
		logs, _ := e.kubectl(args...)
		for _, l := range strings.Split(logs, "\n") {
			if !strings.Contains(l, `"boxe.decision"`) {
				continue
			}
			var m map[string]any
			if json.Unmarshal([]byte(l), &m) == nil && m["msg"] == "boxe.decision" {
				out = append(out, m)
			}
		}
	}
	return out
}

func igGatewayEvents(t *testing.T, e *env) []map[string]any {
	t.Helper()
	evs := igDecisions(t, e, "app.kubernetes.io/name=boxe-ingress", "extproc")
	return append(evs, igDecisions(t, e, "app.kubernetes.io/name="+igGateway, "extproc")...)
}

// igIngressEvent is the one ingress event with this request ID.
func igIngressEvent(t *testing.T, e *env, requestID string) map[string]any {
	t.Helper()
	if requestID == "" {
		t.Fatal("response carried no x-request-id")
	}
	var found []map[string]any
	eventually(t, "ingress event "+requestID, 30*time.Second, func() (bool, string) {
		found = nil
		for _, ev := range igGatewayEvents(t, e) {
			if ev["request_id"] == requestID {
				found = append(found, ev)
			}
		}
		return len(found) > 0, ""
	})
	time.Sleep(500 * time.Millisecond)
	if len(found) != 1 {
		t.Fatalf("%d ingress events for %s, want exactly one: %v", len(found), requestID, found)
	}
	ev := found[0]
	if ev["stage"] != "ingress" || ev["component"] != "ingress-gateway" {
		t.Fatalf("event %v", ev)
	}
	return ev
}

// igDeliveryEvents are boxe-node's delivery events about this namespace.
func igDeliveryEvents(t *testing.T, e *env) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, ev := range igDecisions(t, e, "app.kubernetes.io/name=boxe-node", "") {
		if ev["stage"] != "delivery" {
			continue
		}
		ns := ""
		if s, ok := ev["sandbox"].(map[string]any); ok {
			ns, _ = s["namespace"].(string)
		}
		if tg, ok := ev["target"].(map[string]any); ok && ns == "" {
			ns, _ = tg["namespace"].(string)
		}
		if ns == igNS {
			out = append(out, ev)
		}
	}
	return out
}

func igDeliveryEvent(t *testing.T, e *env, id string) map[string]any {
	t.Helper()
	var found []map[string]any
	eventually(t, "delivery event "+id, 30*time.Second, func() (bool, string) {
		found = nil
		for _, ev := range igDeliveryEvents(t, e) {
			if ev["delivery_id"] == id {
				found = append(found, ev)
			}
		}
		return len(found) > 0, ""
	})
	if len(found) != 1 {
		t.Fatalf("%d delivery events for %s", len(found), id)
	}
	return found[0]
}

func igMetric(t *testing.T, e *env, pod string, port int, name string) float64 {
	t.Helper()
	body, _ := e.kubectl("get", "--raw", fmt.Sprintf("/api/v1/namespaces/%s/pods/%s:%d/proxy/metrics", agentNS, pod, port))
	sum := 0.0
	for _, l := range strings.Split(body, "\n") {
		if !strings.HasPrefix(l, name) {
			continue
		}
		i := strings.LastIndexByte(l, ' ')
		if v, err := strconv.ParseFloat(l[i+1:], 64); err == nil {
			sum += v
		}
	}
	return sum
}

// igDoc returns one document of the installed boxe-ingress.yaml template by kind.
func igDoc(t *testing.T, kind string) []byte {
	t.Helper()
	b, err := os.ReadFile(installManifest("boxe-ingress.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range strings.Split(string(b), "\n---\n") {
		var m struct {
			Kind string `json:"kind"`
		}
		if yaml.Unmarshal([]byte(d), &m) == nil && m.Kind == kind {
			return []byte(d)
		}
	}
	t.Fatalf("no %s in boxe-ingress.yaml", kind)
	return nil
}

// igTestIssuer makes the test issuer's material: a CA, its serving leaf for
// ig-issuer.<ns>.svc, and a token signing key.
func igTestIssuer(t *testing.T) (caPEM, certPEM, keyPEM []byte, pool *sandboxtoken.Pool) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "boxe e2e test issuer CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		DNSNames: []string{"ig-issuer." + igNS + ".svc"}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca, key.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	kd, _ := x509.MarshalECPrivateKey(key)
	k, err := sandboxtoken.GenerateKey(2048, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	pool, err = sandboxtoken.NewPool(k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd}), pool
}

// igForeignCert is a self-signed client certificate with a SPIFFE URI SAN,
// as a base64 credential bundle.
func igForeignCert(t *testing.T, uri string) string {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	u, _ := url.Parse(uri)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(3), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		URIs: []*url.URL{u}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	kd, _ := x509.MarshalECPrivateKey(key)
	b := append(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	return base64.StdEncoding.EncodeToString(b)
}

// igSandbox is what a token names, read from the live objects.
type igSandbox struct {
	spiffeID string
	claim    sandboxtoken.SandboxClaim
	labels   map[string]string
}

func igSign(t *testing.T, pool *sandboxtoken.Pool, s igSandbox, aud string, iat time.Time) string {
	t.Helper()
	c, err := sandboxtoken.NewClaims(igIssuer, s.spiffeID, aud, s.claim, iat, 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := pool.Sign(c)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

// igClaimPod waits for the running pod adopted by claim and returns its name.
func igClaimPod(t *testing.T, e *env, claim string) string {
	t.Helper()
	var name string
	eventually(t, "pod of claim "+claim, 4*time.Minute, func() (bool, string) {
		out, _ := e.kubectl("-n", igNS, "get", "pods", "-o", "json")
		var l corev1.PodList
		if json.Unmarshal([]byte(out), &l) != nil {
			return false, out
		}
		for _, p := range l.Items {
			if p.Annotations["agents.x-k8s.io/claim-name"] == claim && p.Labels["agents.x-k8s.io/claim-uid"] != "" {
				name = p.Name
				return true, ""
			}
		}
		return false, ""
	})
	e.waitPodReady(igNS, name, 4*time.Minute)
	return name
}

func igIdentity(t *testing.T, e *env, pod, claim string) igSandbox {
	t.Helper()
	out := e.mustKubectl("-n", igNS, "get", "pod", pod, "-o", "json")
	var p corev1.Pod
	if err := json.Unmarshal([]byte(out), &p); err != nil {
		t.Fatal(err)
	}
	sbxUID := strings.TrimSpace(e.mustKubectl("-n", igNS, "get", "sandboxes.agents.x-k8s.io", pod, "-o", "jsonpath={.metadata.uid}"))
	s := igSandbox{labels: p.Labels, claim: sandboxtoken.SandboxClaim{Namespace: igNS, SandboxName: pod, SandboxUID: sbxUID}}
	if claim != "" {
		s.claim.ClaimName, s.claim.ClaimUID = claim, p.Labels["agents.x-k8s.io/claim-uid"]
		s.spiffeID = "spiffe://boxe.local/ns/" + igNS + "/sandbox/" + claim
	} else {
		s.spiffeID = "spiffe://boxe.local/ns/" + igNS + "/direct/" + pod
	}
	return s
}

// Disruptive, runs alone: re-renders boxe-ingress and changes its ClusterRole.
func TestIngressGateway(t *testing.T) {
	e := &env{t: t, env: dockerEnv(t)}
	e.mustKubectl("-n", agentNS, "rollout", "status", "ds/"+agentDS, "--timeout=120s")
	e.mustKubectl("-n", agentNS, "rollout", "status", "deploy/boxe-ingress", "--timeout=180s")
	igBuildClient(t, e)

	_, _ = e.kubectl("delete", "ns", igNS, "--wait=true", "--timeout=180s")
	_, _ = e.kubectl("-n", agentNS, "delete", "deploy,svc", igGateway, "--ignore-not-found", "--wait=true")
	_, _ = e.kubectl("-n", agentNS, "delete", "configmap", "ig-e2e-issuer-ca", "--ignore-not-found")
	md := filepath.Join(root, "test", "e2e", "ingress")
	restoreRBAC := func() {
		_, _ = e.run(igDoc(t, "ClusterRole"), "kubectl", "--context", ctx, "apply", "-f", "-")
	}
	if os.Getenv("BOXE_E2E_KEEP") == "" {
		t.Cleanup(func() {
			restoreRBAC()
			_, _ = e.kubectl("delete", "ns", igNS, "--wait=false")
			_, _ = e.kubectl("-n", agentNS, "delete", "deploy,svc", igGateway, "--ignore-not-found", "--wait=false")
			_, _ = e.kubectl("-n", agentNS, "delete", "configmap", "ig-e2e-issuer-ca", "--ignore-not-found")
		})
	}

	// The namespace, the Guests' echo server and the test issuer.
	caPEM, certPEM, keyPEM, pool := igTestIssuer(t)
	jwks, err := pool.JWKS()
	if err != nil {
		t.Fatal(err)
	}
	disc, err := sandboxtoken.Discovery(igIssuer)
	if err != nil {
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
	e.mustKubectl("create", "ns", igNS)
	e.mustKubectl("-n", igNS, "create", "configmap", "ig-echo", "--from-file=echo.py="+filepath.Join(md, "echo.py"))
	e.mustKubectl("-n", igNS, "create", "secret", "generic", "ig-issuer",
		"--from-file=tls.crt="+write("tls.crt", certPEM), "--from-file=tls.key="+write("tls.key", keyPEM),
		"--from-file=openid-configuration="+write("disc", disc), "--from-file=jwks.json="+write("jwks", jwks))
	e.mustKubectl("-n", agentNS, "create", "configmap", "ig-e2e-issuer-ca", "--from-file=ca.pem="+write("ca.pem", caPEM))
	e.mustKubectl("apply", "-f", filepath.Join(md, "manifests.yaml"))

	// The test copy of the gateway: the production Deployment with only the
	// token issuer and its CA changed, one replica, its own Service.
	var dep appsv1.Deployment
	if err := yaml.Unmarshal(igDoc(t, "Deployment"), &dep); err != nil {
		t.Fatal(err)
	}
	dep.Name = igGateway
	one := int32(1)
	dep.Spec.Replicas = &one
	dep.Spec.Selector.MatchLabels = map[string]string{"app.kubernetes.io/name": igGateway}
	dep.Spec.Template.Labels = map[string]string{"app.kubernetes.io/name": igGateway}
	for i, c := range dep.Spec.Template.Spec.Containers {
		if c.Name != "extproc" {
			continue
		}
		for j, a := range c.Args {
			switch {
			case strings.HasPrefix(a, "--token-issuer="):
				c.Args[j] = "--token-issuer=" + igIssuer
			case strings.HasPrefix(a, "--token-issuer-ca="):
				c.Args[j] = "--token-issuer-ca=/var/run/boxe-ingress/test-issuer-ca/ca.pem"
			}
		}
		c.VolumeMounts = append(c.VolumeMounts, corev1.VolumeMount{Name: "test-issuer-ca", MountPath: "/var/run/boxe-ingress/test-issuer-ca", ReadOnly: true})
		dep.Spec.Template.Spec.Containers[i] = c
	}
	dep.Spec.Template.Spec.Volumes = append(dep.Spec.Template.Spec.Volumes, corev1.Volume{Name: "test-issuer-ca",
		VolumeSource: corev1.VolumeSource{ConfigMap: &corev1.ConfigMapVolumeSource{LocalObjectReference: corev1.LocalObjectReference{Name: "ig-e2e-issuer-ca"}}}})
	depYAML, _ := yaml.Marshal(dep)
	svc := fmt.Sprintf(`apiVersion: v1
kind: Service
metadata: {name: %s, namespace: %s}
spec:
  selector: {app.kubernetes.io/name: %s}
  ports: [{name: https, port: 443, targetPort: https}]
`, igGateway, agentNS, igGateway)
	e.must(append(append(depYAML, []byte("\n---\n")...), []byte(svc)...), "kubectl", "--context", ctx, "apply", "-f", "-")

	e.mustKubectl("apply", "-f", filepath.Join(md, "claims.yaml"))
	target := igClaimPod(t, e, "ig-target")
	caller := igClaimPod(t, e, "ig-caller")
	for _, p := range []string{"ig-direct", "ig-service", "ig-other", "ig-anon", "ig-issuer"} {
		eventually(t, "pod "+p, 2*time.Minute, func() (bool, string) {
			_, err := e.kubectl("-n", igNS, "get", "pod", p)
			return err == nil, ""
		})
		e.waitPodReady(igNS, p, 4*time.Minute)
	}
	var warm string
	eventually(t, "unclaimed warm-pool Sandbox", 3*time.Minute, func() (bool, string) {
		out, _ := e.kubectl("-n", igNS, "get", "pod", "-l", "agents.x-k8s.io/warm-pool-sandbox", "-o", "jsonpath={.items[0].metadata.name}")
		warm = strings.TrimSpace(out)
		return warm != "", out
	})
	e.mustKubectl("-n", agentNS, "rollout", "status", "deploy/"+igGateway, "--timeout=180s")
	t.Logf("target %s, caller %s, warm %s", target, caller, warm)

	svcGet := func(host string, extra ...string) igResult {
		return igGet(t, e, "ig-service", append([]string{"-addr", igProdAddr, "-host", host}, extra...)...)
	}
	allowedReq := 0

	t.Run("production-gateway-loaded-the-issuer-keys", func(t *testing.T) {
		for _, p := range igPods(e, agentNS, "app.kubernetes.io/name=boxe-ingress") {
			if n := igMetric(t, e, p, 9091, "boxe_ingress_token_keys"); n < 1 {
				t.Fatalf("%s: %v keys from the boxe-identity issuer", p, n)
			}
		}
	})

	t.Run("service-allowed-identity-headers-replaced", func(t *testing.T) {
		for _, h2 := range []bool{false, true} {
			args := []string{"-path", "/headers",
				"-header", `boxe-caller:kind=service, spiffe-id="spiffe://boxe.local/ns/boxe-system/sa/boxe-egress"`,
				"-header", "x-forwarded-user:admin", "-header", "x-forwarded-client-cert:By=spiffe://x",
				"-header", "x-remote-user:root", "-header", "boxe-anything:x", "-header", "x-request-id:caller-chosen",
				"-header", "authorization:Bearer app-token"}
			if h2 {
				args = append(args, "-h2")
			}
			r := svcGet(igHost(8080, "ig-target", false), args...)
			if r.Status != 200 {
				t.Fatalf("h2=%v: %+v", h2, r)
			}
			allowedReq++
			echo := r.echo(t)
			if echo.Hostname != target {
				t.Fatalf("reached %q, want %q", echo.Hostname, target)
			}
			if got := echo.header("boxe-caller"); len(got) != 1 || got[0] != `kind=service, spiffe-id="`+igService+`"` {
				t.Fatalf("boxe-caller %q", got)
			}
			for _, h := range []string{"x-forwarded-user", "x-forwarded-client-cert", "x-remote-user", "boxe-anything", "boxe-sandbox-token"} {
				if got := echo.header(h); len(got) != 0 {
					t.Fatalf("%s reached the Guest: %q", h, got)
				}
			}
			if got := echo.header("authorization"); len(got) != 1 || got[0] != "Bearer app-token" {
				t.Fatalf("the application's own header was not passed: %q", got)
			}
			rid := echo.header("x-request-id")
			if len(rid) != 1 || rid[0] == "caller-chosen" || rid[0] != r.Headers["x-request-id"] {
				t.Fatalf("x-request-id %q (response %q)", rid, r.Headers["x-request-id"])
			}
			if r.PeerCert != igHost(8080, "ig-target", false) {
				t.Fatalf("serving certificate names %q", r.PeerCert)
			}
			ev := igIngressEvent(t, e, rid[0])
			c, _ := ev["caller"].(map[string]any)
			sb, _ := ev["sandbox"].(map[string]any)
			did, _ := ev["delivery_id"].(string)
			if ev["decision"] != "allow" || ev["reason"] != "rule_matched" || c["kind"] != "service" || c["spiffe_id"] != igService ||
				sb["spiffe_id"] != "spiffe://boxe.local/ns/"+igNS+"/sandbox/ig-target" || !strings.HasPrefix(did, "d-") ||
				ev["delivery_status"] != float64(200) || ev["node"] != "boxe-worker" {
				t.Fatalf("ingress event %v", ev)
			}
			nev := igDeliveryEvent(t, e, did)
			if nev["reason"] != "delivery_accepted" || nev["node"] != "boxe-worker" {
				t.Fatalf("delivery event %v", nev)
			}
		}
	})

	t.Run("direct-sandbox-on-the-other-node", func(t *testing.T) {
		r := svcGet(igHost(8080, "ig-direct", true))
		if r.Status != 200 || r.echo(t).Hostname != "ig-direct" {
			t.Fatalf("%+v", r)
		}
		allowedReq++
		ev := igIngressEvent(t, e, r.Headers["x-request-id"])
		if ev["node"] != "boxe-worker2" {
			t.Fatalf("event %v", ev)
		}
		if nev := igDeliveryEvent(t, e, ev["delivery_id"].(string)); nev["node"] != "boxe-worker2" {
			t.Fatalf("delivery event %v", nev)
		}
	})

	t.Run("open-delivery-streams-gauge", func(t *testing.T) {
		nodePod := strings.TrimSpace(e.mustKubectl("-n", agentNS, "get", "pod", "-l", "app.kubernetes.io/name=boxe-node",
			"--field-selector", "spec.nodeName=boxe-worker", "-o", "jsonpath={.items[0].metadata.name}"))
		base := igMetric(t, e, nodePod, 9465, "boxe_ingress_delivery_open_streams")
		var wg sync.WaitGroup
		var held igResult
		wg.Add(1)
		go func() {
			defer wg.Done()
			held = svcGet(igHost(8080, "ig-target", false), "-path", "/hold?s=10")
		}()
		eventually(t, "an open delivery stream", 8*time.Second, func() (bool, string) {
			v := igMetric(t, e, nodePod, 9465, "boxe_ingress_delivery_open_streams")
			return v >= base+1, fmt.Sprint(v)
		})
		wg.Wait()
		if held.Status != 200 {
			t.Fatalf("held request %+v", held)
		}
		allowedReq++
		eventually(t, "the stream closed", 10*time.Second, func() (bool, string) {
			v := igMetric(t, e, nodePod, 9465, "boxe_ingress_delivery_open_streams")
			return v == base, fmt.Sprint(v)
		})
	})

	// Every refusal below must leave boxe-node's delivery events silent.
	deliveriesBefore := len(igDeliveryEvents(t, e))
	// reason is the event's; the Caller sees the wire form (D66: not_allowed
	// for every refusal between authentication and admission).
	refused := func(t *testing.T, r igResult, status int, reason string) {
		t.Helper()
		if wire := ingress.WireReason(ingress.Reason(reason)); r.Status != status || r.Reason != wire {
			t.Fatalf("got %d %q (%s), want %d %s (%s)", r.Status, r.Reason, r.Err, status, wire, reason)
		}
		ev := igIngressEvent(t, e, r.Headers["x-request-id"])
		if ev["decision"] != "deny" || ev["reason"] != reason || ev["delivery_id"] != nil {
			t.Fatalf("event %v", ev)
		}
	}

	t.Run("refused-without-contacting-a-node", func(t *testing.T) {
		otherGet := func(host string) igResult {
			return igGet(t, e, "ig-other", "-addr", igProdAddr, "-host", host)
		}
		anonGet := func(host string, extra ...string) igResult {
			return igGet(t, e, "ig-anon", append([]string{"-addr", igProdAddr, "-host", host}, extra...)...)
		}
		refused(t, otherGet(igHost(8080, "ig-target", false)), 403, "caller_not_allowed")
		refused(t, svcGet(igHost(8081, "ig-target", false)), 403, "caller_not_allowed")
		// Unknown port: 9090 is named by a rule but declared by no template.
		refused(t, svcGet(igHost(9090, "ig-target", false)), 403, "port_not_exposed")
		// Unknown Sandbox, the wrong hostname form, an unclaimed one.
		refused(t, svcGet(igHost(8080, "nobody", false)), 403, "sandbox_not_found")
		refused(t, svcGet(igHost(8080, "ig-direct", false)), 403, "sandbox_not_found")
		refused(t, svcGet(igHost(8080, warm, true)), 403, "sandbox_not_claimed")
		// No credential; and the test issuer's token at the production
		// gateway, which trusts only boxe-identity's keys.
		refused(t, anonGet(igHost(8080, "ig-target", false)), 401, "caller_unauthenticated")
		tok := igSign(t, pool, igIdentity(t, e, caller, "ig-caller"), "boxe-ingress", time.Now())
		refused(t, anonGet(igHost(8080, "ig-target", false), "-token", tok), 401, "token_invalid")
		// A certificate of any CA but the component CA, here one shaped
		// like a Sandbox Certificate, fails the TLS handshake: it is never
		// a Service (D5).
		forged := igForeignCert(t, "spiffe://boxe.local/ns/"+igNS+"/sandbox/ig-caller")
		r0 := igGet(t, e, "ig-anon", "-addr", igProdAddr, "-host", igHost(8080, "ig-target", false), "-certdata", forged)
		if r0.Status != 0 || r0.Err == "" {
			t.Fatalf("a foreign client certificate got an HTTP answer: %+v", r0)
		}
		// The Host and the TLS server name must agree.
		r := igGet(t, e, "ig-service", "-addr", igProdAddr, "-host", igHost(8080, "ig-target", false), "-sni", igHost(8080, "nobody", false))
		refused(t, r, 421, "host_sni_mismatch")
	})

	gwPod := func() string {
		p := igPods(e, agentNS, "app.kubernetes.io/name="+igGateway)
		if len(p) != 1 {
			t.Fatalf("ig-gateway pods %v", p)
		}
		return p[0]
	}

	t.Run("policy-unknown", func(t *testing.T) {
		// Take IngressPolicies away from the gateway's service account and
		// restart the test gateway: its policy cache cannot sync. It is
		// then not ready (out of its Service), so the Caller dials the pod.
		e.mustKubectl("patch", "clusterrole", "boxe-ingress", "--type=json",
			`-p=[{"op":"remove","path":"/rules/2"}]`)
		e.mustKubectl("-n", agentNS, "delete", "pod", gwPod(), "--wait=true")
		var ip string
		eventually(t, "restarted ig-gateway", 2*time.Minute, func() (bool, string) {
			out, _ := e.kubectl("-n", agentNS, "get", "pods", "-l", "app.kubernetes.io/name="+igGateway, "-o",
				`jsonpath={range .items[*]}{.metadata.name} {.status.podIP} {.status.containerStatuses[?(@.name=="envoy")].ready}{"\n"}{end}`)
			for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
				f := strings.Fields(l)
				if len(f) == 3 && f[2] == "true" {
					ip = f[1]
					return true, ""
				}
			}
			return false, out
		})
		addr := ip + ":8443"
		var r igResult
		eventually(t, "policy_unknown", time.Minute, func() (bool, string) {
			r = igGet(t, e, "ig-service", "-addr", addr, "-host", igHost(8080, "ig-target", false))
			return r.Reason == "policy_unknown", fmt.Sprintf("%+v", r)
		})
		refused(t, r, 503, "policy_unknown")
		restoreRBAC()
		eventually(t, "the policy cache back", 2*time.Minute, func() (bool, string) {
			r = igGet(t, e, "ig-service", "-addr", addr, "-host", igHost(8080, "ig-target", false))
			return r.Status == 200, fmt.Sprintf("%+v", r)
		})
		allowedReq++
		e.mustKubectl("-n", agentNS, "rollout", "status", "deploy/"+igGateway, "--timeout=120s")
	})

	t.Run("sandbox-callers", func(t *testing.T) {
		bob := igIdentity(t, e, caller, "ig-caller")
		direct := igIdentity(t, e, "ig-direct", "")
		anonGet := func(tok string) igResult {
			return igGet(t, e, "ig-anon", "-addr", igTestAddr, "-host", igHost(8080, "ig-target", false), "-path", "/headers", "-token", tok)
		}
		var r igResult
		eventually(t, "the test gateway loaded the test issuer's keys", time.Minute, func() (bool, string) {
			r = anonGet(igSign(t, pool, bob, "boxe-ingress", time.Now()))
			return r.Status == 200, fmt.Sprintf("%+v", r)
		})
		allowedReq++
		echo := r.echo(t)
		want := fmt.Sprintf(`kind=sandbox, spiffe-id="%s", sandbox-uid="%s"`, bob.spiffeID, bob.claim.SandboxUID)
		if got := echo.header("boxe-caller"); len(got) != 1 || got[0] != want || echo.Hostname != target {
			t.Fatalf("boxe-caller %q at %s, want %q", got, echo.Hostname, want)
		}
		if got := echo.header("boxe-sandbox-token"); len(got) != 0 {
			t.Fatal("the Sandbox Token reached the Guest")
		}
		ev := igIngressEvent(t, e, r.Headers["x-request-id"])
		c, _ := ev["caller"].(map[string]any)
		if ev["decision"] != "allow" || c["kind"] != "sandbox" || c["spiffe_id"] != bob.spiffeID || c["sandbox_uid"] != bob.claim.SandboxUID {
			t.Fatalf("event %v", ev)
		}
		igDeliveryEvent(t, e, ev["delivery_id"].(string))

		deliveriesBefore = len(igDeliveryEvents(t, e))
		refused(t, anonGet(igSign(t, pool, bob, "sts.amazonaws.com", time.Now())), 401, "token_wrong_audience")
		refused(t, anonGet(igSign(t, pool, bob, "boxe-ingress", time.Now().Add(-20*time.Minute))), 401, "token_expired")
		// The rules admit Sandboxes of profile e2e-ingress only.
		refused(t, anonGet(igSign(t, pool, direct, "boxe-ingress", time.Now())), 403, "caller_not_allowed")
		// Two credentials.
		refused(t, igGet(t, e, "ig-service", "-addr", igTestAddr, "-host", igHost(8080, "ig-target", false),
			"-token", igSign(t, pool, bob, "boxe-ingress", time.Now())), 401, "caller_ambiguous")
		// A token for a Sandbox that is then deleted, and one re-created
		// under the same name (new UID).
		tok := igSign(t, pool, direct, "boxe-ingress", time.Now())
		e.mustKubectl("-n", igNS, "delete", "sandboxes.agents.x-k8s.io", "ig-direct", "--wait=true", "--timeout=120s")
		eventually(t, "deleted Sandbox refused", 30*time.Second, func() (bool, string) {
			r = anonGet(tok)
			return r.Reason == "caller_sandbox_not_found", fmt.Sprintf("%+v", r)
		})
		refused(t, r, 403, "caller_sandbox_not_found")
		var manifests []byte
		b, _ := os.ReadFile(filepath.Join(md, "manifests.yaml"))
		for _, d := range strings.Split(string(b), "\n---\n") {
			if strings.Contains(d, "kind: Sandbox\n") && strings.Contains(d, "name: ig-direct") {
				manifests = []byte(d)
			}
		}
		e.must(manifests, "kubectl", "--context", ctx, "apply", "-f", "-")
		eventually(t, "re-created Sandbox refused", 30*time.Second, func() (bool, string) {
			r = anonGet(tok)
			return r.Reason == "caller_sandbox_uid_mismatch", fmt.Sprintf("%+v", r)
		})
		refused(t, r, 403, "caller_sandbox_uid_mismatch")
		if n := len(igDeliveryEvents(t, e)); n != deliveriesBefore {
			t.Fatalf("refused Sandbox Callers made %d delivery events", n-deliveriesBefore)
		}
	})

	t.Run("no-delivery-event-for-any-refusal", func(t *testing.T) {
		// Every delivery event in the namespace is one of an allowed
		// request's (each was matched by delivery_id above).
		time.Sleep(2 * time.Second)
		evs := igDeliveryEvents(t, e)
		allowEvents := map[string]bool{}
		for _, ev := range igGatewayEvents(t, e) {
			if ev["decision"] == "allow" {
				if id, _ := ev["delivery_id"].(string); id != "" {
					allowEvents[id] = true
				}
			}
		}
		for _, ev := range evs {
			id, _ := ev["delivery_id"].(string)
			if !allowEvents[id] {
				t.Errorf("delivery event %s has no allowed ingress request: %v", id, ev)
			}
		}
		if len(evs) < allowedReq {
			t.Fatalf("%d delivery events for %d allowed requests", len(evs), allowedReq)
		}
	})

	t.Run("metrics", func(t *testing.T) {
		sum := 0.0
		for _, p := range igPods(e, agentNS, "app.kubernetes.io/name=boxe-ingress") {
			sum += igMetric(t, e, p, 9091, `boxe_decisions_total{component="ingress-gateway",decision="allow",mode="Enforce",reason="rule_matched",stage="ingress"`)
		}
		if sum < 1 {
			t.Fatalf("boxe_decisions_total allow %v", sum)
		}
	})
}
