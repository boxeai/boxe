//go:build e2e

// P1.9 end-to-end: the Egress Gateway (deploy/charts/boxe/templates/boxe-egress.yaml) on the
// kind cluster, driven by a stand-in for the node Tunnel (P1.7 is built in
// parallel): test/e2e/gateway/client runs as boxe-node on boxe-worker, gets
// genuine Sandbox Certificates from boxe-identity for real Kata Sandboxes
// there, and opens HTTP/2 CONNECTs exactly as the tunnel contract says, to
// an IP the Guest "dialed" that is never the real destination. Inside each
// tunnel it speaks what a Guest would.
//
// Covers every "Done when" line of P1.9:
// certificate and live-Sandbox checks (including a deleted and re-created
// Sandbox of the same name), Inspect/Passthrough/Deny (TLS without a server
// name, an uncovered name, the wrong port, a non-TLS non-HTTP protocol),
// inner Host against policy and server name, dialling by hostname (an
// attacker's IP with an allowed server name, in-cluster and on the
// internet), a policy change without a restart (with the LDS update's effect
// on open tunnels), the policy-unknown and ext_proc-down denials, and the
// decision events for each stage.
//
// Needs the cluster with boxe-podcert, boxe-identity and boxe-egress
// deployed. It creates ConfigMap boxe-system/boxe-egress-upstream-ca (the
// test origins' CA) and restarts boxe-egress so Envoy trusts it; cleanup
// deletes it, restarts boxe-egress again and deletes namespace
// boxe-e2e-gateway (BOXE_E2E_KEEP=1 keeps everything).
//
//	go test -tags e2e ./test/e2e/ -run EgressGateway -count=1 -v
package e2e

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	gwCtx       = "kind-boxe"
	gwNS        = "boxe-e2e-gateway"
	gwInstallNS = "boxe-system"
	gwClient    = "boxe-e2e-gw-client"
	gwBogus     = "203.0.113.10"
	gwEnvoy     = "envoyproxy/envoy:v1.39.5@sha256:8fc594a5d85eb76dca24155cfb9208882406873932b20cf33649a0a611194c43"
	// gwPolicyWindow bounds how long a policy edit takes to reach new
	// CONNECTs (watch delivery, table rebuild, LDS push and ACK), measured
	// through kubectl exec round trips.
	gwPolicyWindow = 15 * time.Second
)

var gwRoot = func() string {
	_, f, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(f), "..", "..")
}()

func gwHost(svc string) string { return svc + "." + gwNS + ".svc.cluster.local" }

func gwTry(name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	cmd.Dir = gwRoot
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func gwRun(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := gwTry(name, args...)
	if err != nil {
		t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
	}
	return out
}

func gwKubectl(t *testing.T, args ...string) string {
	t.Helper()
	return gwRun(t, "kubectl", append([]string{"--context", gwCtx}, args...)...)
}

func gwKubectlTry(args ...string) (string, error) {
	return gwTry("kubectl", append([]string{"--context", gwCtx}, args...)...)
}

func gwEventually(t *testing.T, timeout time.Duration, what string, cond func() (bool, string)) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var last string
	for {
		ok, s := cond()
		if ok {
			t.Logf("ok: %s", what)
			return
		}
		last = s
		if time.Now().After(deadline) {
			t.Fatalf("timed out after %s waiting for: %s (last: %s)", timeout, what, last)
		}
		time.Sleep(2 * time.Second)
	}
}

// gwProbe is one line of `client probe`.
type gwProbe struct {
	ConnectStatus int            `json:"connect_status"`
	ConnectReason string         `json:"connect_reason"`
	ConnectError  string         `json:"connect_error"`
	TLSError      string         `json:"tls_error"`
	TLSIssuer     string         `json:"tls_issuer"`
	TLSNames      []string       `json:"tls_names"`
	TLSVerified   bool           `json:"tls_verified"`
	Hello         string         `json:"hello"`
	Echo          string         `json:"echo"`
	HTTPStatus    int            `json:"http_status"`
	HTTPReason    string         `json:"http_reason"`
	HTTPConnClose bool           `json:"http_conn_close"`
	HTTPBody      map[string]any `json:"http_body"`
	HTTPError     string         `json:"http_error"`
	RawReply      string         `json:"raw_reply"`
	Closed        bool           `json:"closed"`
}

func gwProbeRun(t *testing.T, args ...string) gwProbe {
	t.Helper()
	out := gwKubectl(t, append([]string{"-n", gwInstallNS, "exec", gwClient, "--", "/app", "probe"}, args...)...)
	var p gwProbe
	if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &p); err != nil {
		t.Fatalf("probe %v: %q: %v", args, out, err)
	}
	t.Logf("probe %s -> %s", strings.Join(args, " "), strings.TrimSpace(out))
	return p
}

type gwMinted struct {
	OK         bool   `json:"ok"`
	Code       string `json:"code"`
	Message    string `json:"message"`
	SPIFFEID   string `json:"spiffe_id"`
	SandboxUID string `json:"sandbox_uid"`
	PodUID     string `json:"pod_uid"`
	CertSHA256 string `json:"cert_sha256"`
}

func gwMint(t *testing.T, sandbox, dir string) gwMinted {
	t.Helper()
	uid := strings.TrimSpace(gwKubectl(t, "-n", gwNS, "get", "pod", sandbox, "-o", "jsonpath={.metadata.uid}"))
	out := gwKubectl(t, "-n", gwInstallNS, "exec", gwClient, "--", "/app", "mint",
		"--pod-namespace="+gwNS, "--pod-name="+sandbox, "--pod-uid="+uid, "--out=/work/"+dir)
	var m gwMinted
	if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &m); err != nil || !m.OK {
		t.Fatalf("mint %s: %q %v", sandbox, out, err)
	}
	return m
}

// gwOriginPKI writes a CA and a certificate for every origin name.
func gwOriginPKI(t *testing.T, dir string) (caFile, certFile, keyFile string) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "boxe e2e origin CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(48 * time.Hour), IsCA: true,
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	var names []string
	for _, s := range []string{"gw-https", "gw-plain", "gw-pass", "gw-other", "gw-attacker"} {
		names = append(names, gwHost(s))
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "boxe e2e origin"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(48 * time.Hour), DNSNames: names,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, key.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalPKCS8PrivateKey(key)
	caFile, certFile, keyFile = filepath.Join(dir, "ca.pem"), filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	for f, b := range map[string][]byte{
		caFile:   pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		certFile: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		keyFile:  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
	} {
		if err := os.WriteFile(f, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return caFile, certFile, keyFile
}

// gwEvents reads every decision event the boxe-egress pods have written.
func gwEvents(t *testing.T) []map[string]any {
	t.Helper()
	pods := strings.Fields(gwKubectl(t, "-n", gwInstallNS, "get", "pods", "-l", "app.kubernetes.io/name=boxe-egress",
		"-o", "jsonpath={.items[*].metadata.name}"))
	var out []map[string]any
	for _, p := range pods {
		for _, c := range []string{"extproc", "envoy"} {
			logs, err := gwKubectlTry("-n", gwInstallNS, "logs", p, "-c", c, "--tail=-1")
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
	}
	return out
}

// gwField reads a dotted path from an event.
func gwField(m map[string]any, path string) any {
	var cur any = m
	for _, k := range strings.Split(path, ".") {
		mm, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = mm[k]
	}
	return cur
}

// gwExpectEvent waits for exactly one event whose fields equal want (dotted
// paths; nil means the field must be absent), and returns it.
func gwExpectEvent(t *testing.T, what string, want map[string]any) map[string]any {
	t.Helper()
	return gwExpectEvents(t, what, want, true)
}

// gwExpectEvents is gwExpectEvent; with exact false, one or more events (for
// decisions a polling loop repeated) and the last is returned.
func gwExpectEvents(t *testing.T, what string, want map[string]any, exact bool) map[string]any {
	t.Helper()
	var found []map[string]any
	gwEventually(t, 30*time.Second, "decision event: "+what, func() (bool, string) {
		found = nil
		for _, ev := range gwEvents(t) {
			match := true
			for k, v := range want {
				got := gwField(ev, k)
				if v == nil {
					match = match && got == nil
				} else {
					match = match && fmt.Sprint(got) == fmt.Sprint(v)
				}
			}
			if match {
				found = append(found, ev)
			}
		}
		return len(found) == 1 || !exact && len(found) > 1, fmt.Sprintf("%d matching events", len(found))
	})
	ev := found[len(found)-1]
	b, _ := json.Marshal(ev)
	t.Logf("event: %s", b)
	for _, k := range []string{"time", "level", "schema", "component", "instance", "stage", "decision", "reason", "mode", "tunnel_id"} {
		if gwField(ev, k) == nil {
			t.Errorf("event %s lacks %s", what, k)
		}
	}
	return ev
}

func gwPods(t *testing.T) []string {
	t.Helper()
	return strings.Fields(gwKubectl(t, "-n", gwInstallNS, "get", "pods", "-l", "app.kubernetes.io/name=boxe-egress",
		"--field-selector=status.phase=Running", "-o", "jsonpath={.items[*].metadata.name}"))
}

func gwPodIP(t *testing.T, pod string) string {
	t.Helper()
	return strings.TrimSpace(gwKubectl(t, "-n", gwInstallNS, "get", "pod", pod, "-o", "jsonpath={.status.podIP}"))
}

// gwKillExtproc sends SIGTERM to the extproc container's process from an
// ephemeral container sharing its PID namespace (the image has no shell),
// and waits until the container has stopped (or already been restarted:
// the first restart has no back-off).
func gwKillExtproc(t *testing.T, pod string) {
	t.Helper()
	status := func(f string) string {
		return gwKubectl(t, "-n", gwInstallNS, "get", "pod", pod, "-o", `jsonpath={.status.containerStatuses[?(@.name=="extproc")].`+f+`}`)
	}
	before := status("restartCount")
	gwKubectl(t, "-n", gwInstallNS, "debug", "pod/"+pod, "--target=extproc", "--profile=restricted",
		"--image="+gwEnvoy, "--", "sh", "-c", "kill 1")
	deadline := time.Now().Add(30 * time.Second)
	for strings.Contains(status("state"), "running") && status("restartCount") == before {
		if time.Now().After(deadline) {
			t.Fatalf("extproc in %s not killed", pod)
		}
		time.Sleep(300 * time.Millisecond)
	}
}

func gwStat(t *testing.T, pod, name string) string {
	t.Helper()
	body := gwKubectl(t, "-n", gwInstallNS, "exec", gwClient, "--", "/app", "get", "http://"+gwPodIP(t, pod)+":15021/stats/prometheus")
	for _, l := range strings.Split(body, "\n") {
		if strings.HasPrefix(l, name+" ") || strings.HasPrefix(l, name+"{") {
			f := strings.Fields(l)
			return f[len(f)-1]
		}
	}
	return ""
}

// Disruptive, runs alone: re-renders and restarts boxe-egress and changes its ClusterRole.
func TestEgressGateway(t *testing.T) {
	// Images: the client and the origin.
	bin := t.TempDir()
	for _, b := range []struct{ name, pkg string }{{"e2e-gw-client", "./test/e2e/gateway/client"}, {"e2e-gw-origin", "./test/e2e/gateway/origin"}} {
		build := exec.Command("go", "build", "-o", filepath.Join(bin, b.name), b.pkg)
		build.Dir = gwRoot
		build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+runtime.GOARCH)
		if out, err := build.CombinedOutput(); err != nil {
			t.Fatalf("building %s: %v\n%s", b.name, err, out)
		}
		gwRun(t, "bash", "-c", fmt.Sprintf(`set -e; eval "$(hack/env.sh)"
docker build -q --build-arg CMD=%s -t boxe/%s:dev -f Dockerfile %s >/dev/null
hack/image-push.sh boxe/%s:dev`, b.name, b.name, bin, b.name))
	}
	for _, d := range []string{"boxe-podcert", "boxe-identity", "boxe-egress"} {
		gwKubectl(t, "-n", gwInstallNS, "rollout", "status", "deploy/"+d, "--timeout=120s")
	}
	if s := gwKubectl(t, "get", "clustertrustbundle", "boxe.dev:egress-mitm:primary", "-o", "jsonpath={.spec.signerName}"); s != "boxe.dev/egress-mitm" {
		t.Fatalf("MITM trust bundle signer %q", s)
	}

	t.Cleanup(func() {
		if os.Getenv("BOXE_E2E_KEEP") != "" {
			return
		}
		_, _ = gwKubectlTry("-n", gwInstallNS, "delete", "pod", gwClient, "--ignore-not-found", "--wait=false")
		_, _ = gwKubectlTry("delete", "namespace", gwNS, "--ignore-not-found", "--wait=false")
		_, _ = gwKubectlTry("-n", gwInstallNS, "delete", "configmap", "boxe-egress-upstream-ca", "--ignore-not-found")
		_, _ = gwKubectlTry("apply", "-f", installManifest("boxe-egress.yaml"))
		_, _ = gwKubectlTry("-n", gwInstallNS, "rollout", "restart", "deploy/boxe-egress")
	})

	// The origins' CA, trusted by boxe-egress for re-origination.
	pki := t.TempDir()
	caFile, certFile, keyFile := gwOriginPKI(t, pki)
	gwKubectl(t, "apply", "-f", "test/e2e/gateway/manifests.yaml", "--dry-run=client", "-o", "name")
	gwRun(t, "bash", "-c", fmt.Sprintf(`set -e
kubectl --context %[1]s create namespace %[2]s --dry-run=client -o yaml | kubectl --context %[1]s apply -f - >/dev/null
kubectl --context %[1]s -n %[2]s create secret tls gw-origin-tls --cert=%[3]s --key=%[4]s --dry-run=client -o yaml | kubectl --context %[1]s apply -f - >/dev/null
kubectl --context %[1]s -n %[5]s create configmap boxe-egress-upstream-ca --from-file=ca.pem=%[6]s --dry-run=client -o yaml | kubectl --context %[1]s apply -f - >/dev/null`,
		gwCtx, gwNS, certFile, keyFile, gwInstallNS, caFile))
	gwKubectl(t, "-n", gwInstallNS, "rollout", "restart", "deploy/boxe-egress")
	gwKubectl(t, "-n", gwInstallNS, "rollout", "status", "deploy/boxe-egress", "--timeout=180s")

	_, _ = gwKubectlTry("-n", gwInstallNS, "delete", "pod", gwClient, "--ignore-not-found", "--wait=true")
	gwKubectl(t, "apply", "-f", "test/e2e/gateway/manifests.yaml")
	gwKubectl(t, "apply", "-f", "test/e2e/gateway/policy.yaml")
	gwKubectl(t, "apply", "-f", "test/e2e/gateway/sandboxes.yaml")
	gwKubectl(t, "-n", gwInstallNS, "wait", "pod/"+gwClient, "--for=condition=Ready", "--timeout=120s")
	// A re-run brings a new origin certificate.
	gwKubectl(t, "-n", gwNS, "rollout", "restart", "deploy/gw-origin", "deploy/gw-attacker")
	gwKubectl(t, "-n", gwNS, "rollout", "status", "deploy/gw-origin", "--timeout=120s")
	gwKubectl(t, "-n", gwNS, "rollout", "status", "deploy/gw-attacker", "--timeout=120s")
	for _, s := range []string{"gw-a", "gw-recreate", "gw-nopolicy"} {
		gwEventually(t, 5*time.Minute, "Sandbox pod "+s+" exists", func() (bool, string) {
			out, err := gwKubectlTry("-n", gwNS, "get", "pod", s)
			return err == nil, out
		})
		gwKubectl(t, "-n", gwNS, "wait", "pod/"+s, "--for=condition=Ready", "--timeout=300s")
	}

	a := gwMint(t, "gw-a", "a")
	_ = gwMint(t, "gw-nopolicy", "nopolicy")
	oldRecreate := gwMint(t, "gw-recreate", "recreate-old")
	attackerIP := strings.TrimSpace(gwKubectl(t, "-n", gwNS, "get", "svc", "gw-attacker", "-o", "jsonpath={.spec.clusterIP}"))
	mitmRoots := "--roots=/var/run/boxe-id/mitm-ca.pem"
	originRoots := "--roots=/etc/upstream-ca/ca.pem"

	t.Run("tunnel authentication", func(t *testing.T) {
		if p := gwProbeRun(t, "--cert=none"); p.ConnectError == "" || p.ConnectStatus != 0 {
			t.Errorf("no client certificate: %+v", p)
		}
		if p := gwProbeRun(t, "--cert=selfsigned"); p.ConnectError == "" || p.ConnectStatus != 0 {
			t.Errorf("certificate from another CA: %+v", p)
		}
		if p := gwProbeRun(t, "--cert=/work/a"); p.ConnectStatus != 200 {
			t.Errorf("valid certificate: %+v", p)
		}
		if p := gwProbeRun(t, "--cert=/work/a", "--authority=gw-https.example:443"); p.ConnectStatus != 400 || p.ConnectReason != "connect_malformed" {
			t.Errorf("hostname authority: %+v", p)
		}
		if p := gwProbeRun(t, "--cert=/work/nopolicy"); p.ConnectStatus != 403 || p.ConnectReason != "no_egress_policy" {
			t.Errorf("Sandbox with no policy: %+v", p)
		}
		gwExpectEvent(t, "no_egress_policy", map[string]any{"stage": "connect", "reason": "no_egress_policy",
			"sandbox.name": "gw-nopolicy", "sandbox.sandbox_name": "gw-nopolicy", "decision": "deny", "peer": nil})
	})

	t.Run("deleted and re-created Sandbox", func(t *testing.T) {
		if p := gwProbeRun(t, "--cert=/work/recreate-old"); p.ConnectStatus != 200 {
			t.Fatalf("before deletion: %+v", p)
		}
		gwKubectl(t, "-n", gwNS, "delete", "sandboxes.agents.x-k8s.io", "gw-recreate", "--wait=true")
		gwEventually(t, 2*time.Minute, "pod gw-recreate gone", func() (bool, string) {
			out, err := gwKubectlTry("-n", gwNS, "get", "pod", "gw-recreate")
			return err != nil, out
		})
		gwEventually(t, 30*time.Second, "old certificate refused after deletion", func() (bool, string) {
			p := gwProbeRun(t, "--cert=/work/recreate-old")
			return p.ConnectStatus == 403 && p.ConnectReason == "sandbox_not_found", p.ConnectReason
		})
		gwKubectl(t, "apply", "-f", "test/e2e/gateway/sandboxes.yaml")
		gwEventually(t, 5*time.Minute, "gw-recreate re-created", func() (bool, string) {
			out, err := gwKubectlTry("-n", gwNS, "get", "pod", "gw-recreate")
			return err == nil, out
		})
		gwKubectl(t, "-n", gwNS, "wait", "pod/gw-recreate", "--for=condition=Ready", "--timeout=300s")
		gwEventually(t, 30*time.Second, "old certificate refused by the re-created Sandbox", func() (bool, string) {
			p := gwProbeRun(t, "--cert=/work/recreate-old")
			return p.ConnectStatus == 403 && p.ConnectReason == "sandbox_uid_mismatch", p.ConnectReason
		})
		fresh := gwMint(t, "gw-recreate", "recreate-new")
		if fresh.SPIFFEID != oldRecreate.SPIFFEID || fresh.SandboxUID == oldRecreate.SandboxUID {
			t.Fatalf("re-created Sandbox: %+v vs %+v", fresh, oldRecreate)
		}
		if p := gwProbeRun(t, "--cert=/work/recreate-new"); p.ConnectStatus != 200 {
			t.Errorf("re-created Sandbox's own certificate: %+v", p)
		}
		// Refusals at steps 2-11 report the certificate under peer, never as
		// an authenticated sandbox.
		gwExpectEvents(t, "sandbox_uid_mismatch", map[string]any{"stage": "connect", "reason": "sandbox_uid_mismatch",
			"peer.cert_sha256": oldRecreate.CertSHA256, "peer.uri_san": oldRecreate.SPIFFEID, "sandbox": nil,
			"destination.authority": gwBogus + ":443", "destination.port": 443}, false)
	})

	https, pass, plain, other := gwHost("gw-https"), gwHost("gw-pass"), gwHost("gw-plain"), gwHost("gw-other")
	t.Run("Inspect", func(t *testing.T) {
		p := gwProbeRun(t, "--cert=/work/a", "--inner=tls", "--sni="+https, mitmRoots, "--host="+https, "--path=/e2e/inspect")
		if !p.TLSVerified || !strings.HasPrefix(p.TLSIssuer, "egress-mitm-") || len(p.TLSNames) != 1 || p.TLSNames[0] != https {
			t.Errorf("minted leaf: %+v", p)
		}
		if p.HTTPStatus != 200 || p.HTTPBody["origin"] != "origin" || p.HTTPBody["host"] != https || p.HTTPBody["tls"] != true {
			t.Errorf("re-originated request: %+v", p)
		}
		if id, _ := p.HTTPBody["x_request_id"].(string); id == "guest-chosen-id" {
			t.Errorf("the Guest's x-request-id reached the origin")
		}
		ev := gwExpectEvent(t, "inspected request allowed", map[string]any{"stage": "request", "decision": "allow", "reason": "rule_matched",
			"request.path": "/e2e/inspect", "verdict": "Inspect", "policy.name": "gw-a", "rule.index": 0, "rule.type": "https", "rule.host": https,
			"destination.sni": https, "destination.host": https, "destination.transport": "tls", "destination.authority": gwBogus + ":443",
			"sandbox.sandbox_uid": a.SandboxUID, "sandbox.pod_uid": a.PodUID, "sandbox.spiffe_id": a.SPIFFEID, "request.method": "GET"})
		if gwField(ev, "request_id") == nil {
			t.Errorf("request event without request_id")
		}
	})

	t.Run("Passthrough", func(t *testing.T) {
		p := gwProbeRun(t, "--cert=/work/a", "--inner=tls", "--sni="+pass, originRoots, "--line")
		if !p.TLSVerified || p.TLSIssuer != "boxe e2e origin CA" || p.Hello != "hello from origin sni="+pass || p.Echo != "echo: ping" {
			t.Errorf("passthrough: %+v", p)
		}
		gwExpectEvent(t, "passthrough allowed", map[string]any{"stage": "connection", "decision": "allow", "reason": "rule_matched",
			"verdict": "Passthrough", "policy.name": "gw-a", "rule.index": 1, "rule.type": "tlsPassthrough", "rule.host": pass,
			"destination.sni": pass, "destination.port": 443, "sandbox.pod_uid": a.PodUID})
	})

	t.Run("Cleartext", func(t *testing.T) {
		p := gwProbeRun(t, "--cert=/work/a", "--authority="+gwBogus+":80", "--inner=http", "--host="+plain, "--path=/e2e/plain")
		if p.HTTPStatus != 200 || p.HTTPBody["origin"] != "origin" || p.HTTPBody["tls"] != false || p.HTTPBody["host"] != plain {
			t.Errorf("cleartext: %+v", p)
		}
		gwExpectEvent(t, "cleartext request allowed", map[string]any{"stage": "request", "decision": "allow", "reason": "rule_matched",
			"request.path": "/e2e/plain", "verdict": "Inspect", "rule.type": "http", "destination.transport": "cleartext", "destination.port": 80})
	})

	t.Run("Deny", func(t *testing.T) {
		if p := gwProbeRun(t, "--cert=/work/a", "--inner=tls", "--sni="+other, mitmRoots); p.TLSError == "" {
			t.Errorf("uncovered server name: %+v", p)
		}
		gwExpectEvent(t, "uncovered server name", map[string]any{"stage": "connection", "decision": "deny", "reason": "not_covered",
			"verdict": "Deny", "destination.sni": other, "sandbox.pod_uid": a.PodUID})
		if p := gwProbeRun(t, "--cert=/work/a", "--inner=tls", "--sni=", mitmRoots); p.TLSError == "" {
			t.Errorf("TLS with no server name: %+v", p)
		}
		gwExpectEvent(t, "TLS with no server name", map[string]any{"stage": "connection", "decision": "deny", "reason": "sni_missing",
			"sandbox.pod_uid": a.PodUID, "destination.sni": nil})
		if p := gwProbeRun(t, "--cert=/work/a", "--authority="+gwBogus+":8443", "--inner=tls", "--sni="+https, mitmRoots); p.TLSError == "" {
			t.Errorf("inspected host on a port its rule does not name: %+v", p)
		}
		gwExpectEvent(t, "wrong port", map[string]any{"stage": "connection", "reason": "not_covered", "destination.port": 8443, "destination.sni": https})
		if p := gwProbeRun(t, "--cert=/work/a", "--authority="+gwBogus+":22", "--inner=raw", "--raw=SSH-2.0-OpenSSH_9.9\r\n"); !p.Closed || p.RawReply != "" {
			t.Errorf("neither TLS nor HTTP: %+v", p)
		}
		gwExpectEvent(t, "unknown protocol", map[string]any{"stage": "connection", "reason": "protocol_unsupported", "destination.port": 22})
	})

	t.Run("inner Host against policy and server name", func(t *testing.T) {
		p := gwProbeRun(t, "--cert=/work/a", "--inner=tls", "--sni="+https, mitmRoots, "--host="+plain, "--path=/e2e/mismatch")
		if p.HTTPStatus != 403 || p.HTTPReason != "host_sni_mismatch" {
			t.Errorf("Host differs from the server name: %+v", p)
		}
		gwExpectEvent(t, "host_sni_mismatch", map[string]any{"stage": "request", "decision": "deny", "reason": "host_sni_mismatch",
			"request.path": "/e2e/mismatch", "destination.host": plain, "destination.sni": https})
		p = gwProbeRun(t, "--cert=/work/a", "--authority="+gwBogus+":80", "--inner=http", "--host="+other, "--path=/e2e/uncovered")
		if p.HTTPStatus != 403 || p.HTTPReason != "not_covered" {
			t.Errorf("cleartext Host not covered: %+v", p)
		}
		gwExpectEvent(t, "cleartext Host not covered", map[string]any{"stage": "request", "decision": "deny", "reason": "not_covered",
			"request.path": "/e2e/uncovered", "verdict": "Deny", "destination.host": other})
		// An https host is not a cleartext host.
		p = gwProbeRun(t, "--cert=/work/a", "--authority="+gwBogus+":80", "--inner=http", "--host="+https, "--path=/e2e/https-as-http")
		if p.HTTPStatus != 403 || p.HTTPReason != "not_covered" {
			t.Errorf("https host over cleartext: %+v", p)
		}
	})

	t.Run("upstream dialled by hostname", func(t *testing.T) {
		// The Guest dialed the attacker's real, listening IP.
		p := gwProbeRun(t, "--cert=/work/a", "--authority="+attackerIP+":443", "--inner=tls", "--sni="+https, mitmRoots, "--host="+https, "--path=/e2e/attacker")
		if p.HTTPStatus != 200 || p.HTTPBody["origin"] != "origin" {
			t.Errorf("inspected tunnel to the attacker's IP: %+v", p)
		}
		p = gwProbeRun(t, "--cert=/work/a", "--authority="+attackerIP+":443", "--inner=tls", "--sni="+pass, originRoots, "--line")
		if p.Hello != "hello from origin sni="+pass {
			t.Errorf("passthrough tunnel to the attacker's IP: %+v", p)
		}
		p = gwProbeRun(t, "--cert=/work/a", "--authority="+attackerIP+":80", "--inner=http", "--host="+plain, "--path=/e2e/attacker-plain")
		if p.HTTPStatus != 200 || p.HTTPBody["origin"] != "origin" {
			t.Errorf("cleartext tunnel to the attacker's IP: %+v", p)
		}
		// A real host on the internet, if there is one.
		p = gwProbeRun(t, "--cert=/work/a", "--authority="+attackerIP+":443", "--inner=tls", "--sni=example.com", mitmRoots, "--host=example.com", "--path=/")
		if p.HTTPStatus == 0 && p.HTTPError != "" {
			t.Logf("internet host unreachable from the gateway, skipped: %+v", p)
			return
		}
		raw, _ := p.HTTPBody["raw"].(string)
		if p.HTTPStatus != 200 || !strings.Contains(raw, "Example Domain") {
			t.Errorf("example.com through the attacker's IP: %+v", p)
		}
	})

	t.Run("policy change without restart; LDS update keeps open tunnels", func(t *testing.T) {
		before := map[string]string{}
		for _, pod := range gwPods(t) {
			before[pod] = gwStat(t, pod, "envoy_listener_manager_listener_in_place_updated")
		}
		var holdOut string
		var holdErr error
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			holdOut, holdErr = gwKubectlTry("-n", gwInstallNS, "exec", gwClient, "--", "/app", "hold",
				"--cert=/work/a", "--inspect="+https, "--pass="+pass, "--duration=40s")
		}()
		time.Sleep(8 * time.Second)
		changed := time.Now()
		gwKubectl(t, "apply", "-f", "test/e2e/gateway/policy-changed.yaml")
		gwEventually(t, gwPolicyWindow, "a new tunnel sees gw-other inspected", func() (bool, string) {
			p := gwProbeRun(t, "--cert=/work/a", "--inner=tls", "--sni="+other, mitmRoots, "--host="+other, "--path=/e2e/changed")
			return p.HTTPStatus == 200, fmt.Sprint(p.TLSError, p.HTTPStatus)
		})
		gwEventually(t, gwPolicyWindow, "a new tunnel finds gw-pass closed", func() (bool, string) {
			p := gwProbeRun(t, "--cert=/work/a", "--inner=tls", "--sni="+pass, originRoots, "--line")
			return p.TLSError != "", p.Hello
		})
		t.Logf("policy change reached new tunnels within %s", time.Since(changed).Round(time.Second))
		wg.Wait()
		if holdErr != nil {
			t.Fatalf("hold: %v\n%s", holdErr, holdOut)
		}
		ticks := 0
		for _, l := range strings.Split(strings.TrimSpace(holdOut), "\n") {
			var tk struct {
				T             int    `json:"t"`
				InspectStatus int    `json:"inspect_status"`
				InspectClose  bool   `json:"inspect_conn_close"`
				InspectError  string `json:"inspect_error"`
				PassEcho      string `json:"pass_echo"`
				PassError     string `json:"pass_error"`
			}
			if json.Unmarshal([]byte(l), &tk) != nil {
				t.Fatalf("hold line %q", l)
			}
			ticks++
			if tk.InspectStatus != 200 || tk.InspectClose || tk.InspectError != "" || tk.PassError != "" || !strings.HasPrefix(tk.PassEcho, "echo: tick") {
				t.Errorf("open tunnels disturbed at t=%ds: %s", tk.T, l)
			}
		}
		if ticks < 25 {
			t.Errorf("only %d ticks", ticks)
		}
		for _, pod := range gwPods(t) {
			after := gwStat(t, pod, "envoy_listener_manager_listener_in_place_updated")
			draining := gwStat(t, pod, "envoy_listener_manager_total_filter_chains_draining")
			t.Logf("%s: listener_in_place_updated %s -> %s, total_filter_chains_draining %s", pod, before[pod], after, draining)
			if after == before[pod] || draining != "0" {
				t.Errorf("%s: no in-place update, or chains draining", pod)
			}
		}
		gwKubectl(t, "apply", "-f", "test/e2e/gateway/policy.yaml")
	})

	// The rest stops parts of one pod; dial that pod directly.
	pod := gwPods(t)[0]
	target := "--gateway=" + gwPodIP(t, pod) + ":8443"

	t.Run("ext_proc down means denied", func(t *testing.T) {
		// The processor is killed, and the kubelet's restart back-off (at
		// least 10 s after an earlier restart) keeps it away for a while.
		// SIGSTOP would be neater but is ignored: the processor is its PID
		// namespace's init.
		// A first kill starts the back-off.
		gwKillExtproc(t, pod)
		gwEventually(t, 3*time.Minute, "extproc running again", func() (bool, string) {
			st := gwKubectl(t, "-n", gwInstallNS, "get", "pod", pod, "-o", `jsonpath={.status.containerStatuses[?(@.name=="extproc")].ready}`)
			return st == "true", st
		})
		var inner gwProbe
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			// A tunnel already open and inspected when the processor goes.
			inner = gwProbeRun(t, target, "--cert=/work/a", "--inner=tls", "--sni="+https, mitmRoots, "--host="+https, "--path=/e2e/extproc-down", "--delay=6s")
		}()
		time.Sleep(2 * time.Second)
		gwKillExtproc(t, pod)
		p := gwProbeRun(t, target, "--cert=/work/a")
		if p.ConnectStatus != 503 || p.ConnectReason != "" {
			t.Errorf("CONNECT with ext_proc down: %+v", p)
		}
		wg.Wait()
		if inner.HTTPStatus != 503 || inner.HTTPReason != "" {
			t.Errorf("inner request with ext_proc down: %+v", inner)
		}
		gwExpectEvent(t, "CONNECT extproc_unavailable", map[string]any{"stage": "connect", "reason": "extproc_unavailable", "decision": "deny",
			"instance": pod, "peer.uri_san": a.SPIFFEID, "peer.cert_sha256": a.CertSHA256, "sandbox": nil, "destination.authority": gwBogus + ":443"})
		gwExpectEvent(t, "request extproc_unavailable", map[string]any{"stage": "request", "reason": "extproc_unavailable", "decision": "deny",
			"instance": pod, "request.path": "/e2e/extproc-down", "destination.port": 443, "destination.sni": https})
		gwEventually(t, 3*time.Minute, "ext_proc answers again", func() (bool, string) {
			p := gwProbeRun(t, target, "--cert=/work/a")
			return p.ConnectStatus == 200, fmt.Sprint(p.ConnectStatus)
		})
	})

	t.Run("policy unknown means denied", func(t *testing.T) {
		// Without list on egresspolicies a restarted ext_proc never syncs
		// its EgressPolicy cache.
		restore := func() { _, _ = gwKubectlTry("apply", "-f", installManifest("boxe-egress.yaml")) }
		defer restore()
		gwKubectl(t, "patch", "clusterrole", "boxe-egress", "--type=json", "-p", `[{"op":"remove","path":"/rules/2"}]`)
		gwKillExtproc(t, pod)
		gwEventually(t, 3*time.Minute, "extproc running again", func() (bool, string) {
			st := gwKubectl(t, "-n", gwInstallNS, "get", "pod", pod, "-o", `jsonpath={.status.containerStatuses[?(@.name=="extproc")].state}`)
			return strings.Contains(st, "running"), st
		})
		gwEventually(t, 60*time.Second, "CONNECT refused while the policy is unknown", func() (bool, string) {
			p := gwProbeRun(t, target, "--cert=/work/a")
			return p.ConnectStatus == 503 && p.ConnectReason == "policy_unknown", fmt.Sprint(p.ConnectStatus, p.ConnectReason)
		})
		gwExpectEvents(t, "policy_unknown", map[string]any{"stage": "connect", "reason": "policy_unknown", "instance": pod,
			"sandbox.pod_uid": a.PodUID, "peer": nil}, false)
		restore()
		gwEventually(t, 2*time.Minute, "policy known again", func() (bool, string) {
			p := gwProbeRun(t, target, "--cert=/work/a")
			return p.ConnectStatus == 200, fmt.Sprint(p.ConnectStatus, p.ConnectReason)
		})
	})
}
