//go:build e2e

// P5.5 end-to-end: boxectl sandbox on kind, run by a real user with her own
// credentials (no impersonation): sbc-alice, a client certificate the API
// server's kube-apiserver-client signer issues through a CSR the test
// approves. Objects in test/e2e/sbcli/objects.yaml; namespace boxe-e2e-sbcli,
// deleted afterwards (BOXE_E2E_KEEP=1 keeps it).
//
// It needs the full stack deployed with this build's boxe-node and
// deploy/boxe/boxe-node.yaml applied (the certificate record and its
// admission policy). It shows every "Done when" line of P5.5 that needs a
// cluster:
//
//   - boxectl sandbox create makes a Sandbox from a template and waits until
//     it is bound and boxe-node has recorded its certificate, then prints its
//     SPIFFE ID, its Accepted EgressPolicy and IngressPolicy and its ingress
//     hostname, with no warnings;
//
//   - shell reaches the Guest (the Kata guest kernel, not the node's), and
//     from it the allowed host answers while a host no rule allows does not;
//
//   - delete removes the claim;
//
//   - the claim's creator stamp names sbc-alice, the user boxectl ran as,
//     whose kubeconfig impersonates nobody and who may not impersonate;
//
//   - create exits non-zero with the reason for a missing template and for
//     a wait that times out;
//
//   - nobody but boxe-node can write a certificate record, cluster-admin
//     included, through either Events API.
//
//     go test -tags e2e ./test/e2e/ -run SandboxCLI -count=1 -v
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
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	sbcCtx    = "kind-boxe"
	sbcNS     = "boxe-e2e-sbcli"
	sbcUser   = "sbc-alice"
	sbcClaim  = "sbc-a"
	sbcTmpl   = "sbc-tmpl"
	sbcOrigin = "sbc-origin.boxe-e2e-sbcli.svc.cluster.local"
	sbcCSR    = "boxe-e2e-sbcli-alice"
)

func sbcRun(stdin, name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	cmd.Dir = root
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func sbcAdmin(t *testing.T, stdin string, args ...string) string {
	t.Helper()
	out, err := sbcRun(stdin, "kubectl", append([]string{"--context", sbcCtx}, args...)...)
	if err != nil {
		t.Fatalf("kubectl %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return out
}

func sbcEventually(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out after %s waiting for: %s", timeout, what)
		}
		time.Sleep(2 * time.Second)
	}
}

// sbcUserKubeconfig has the cluster's signer issue a client certificate
// for sbcUser and returns a kubeconfig holding only it: no token, no
// impersonation.
func sbcUserKubeconfig(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: sbcUser}}, key)
	if err != nil {
		t.Fatal(err)
	}
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
	_, _ = sbcRun("", "kubectl", "--context", sbcCtx, "delete", "csr", sbcCSR, "--ignore-not-found")
	sbcAdmin(t, fmt.Sprintf(`apiVersion: certificates.k8s.io/v1
kind: CertificateSigningRequest
metadata: {name: %s}
spec:
  signerName: kubernetes.io/kube-apiserver-client
  expirationSeconds: 3600
  usages: [client auth]
  request: %s
`, sbcCSR, base64.StdEncoding.EncodeToString(csrPEM)), "apply", "-f", "-")
	sbcAdmin(t, "", "certificate", "approve", sbcCSR)
	var certB64 string
	sbcEventually(t, time.Minute, "the CSR to be signed", func() bool {
		out, _ := sbcRun("", "kubectl", "--context", sbcCtx, "get", "csr", sbcCSR, "-o", "jsonpath={.status.certificate}")
		certB64 = strings.TrimSpace(out)
		return certB64 != ""
	})
	t.Cleanup(func() {
		_, _ = sbcRun("", "kubectl", "--context", sbcCtx, "delete", "csr", sbcCSR, "--ignore-not-found")
	})
	kd, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyB64 := base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd}))
	server := strings.TrimSpace(sbcAdmin(t, "", "config", "view", "--raw", "--minify", "-o", "jsonpath={.clusters[0].cluster.server}"))
	ca := strings.TrimSpace(sbcAdmin(t, "", "config", "view", "--raw", "--minify", "-o", "jsonpath={.clusters[0].cluster.certificate-authority-data}"))
	cfg := fmt.Sprintf(`apiVersion: v1
kind: Config
clusters: [{name: kind, cluster: {server: %q, certificate-authority-data: %s}}]
users: [{name: %s, user: {client-certificate-data: %s, client-key-data: %s}}]
contexts: [{name: alice, context: {cluster: kind, user: %s, namespace: %s}}]
current-context: alice
`, server, ca, sbcUser, certB64, keyB64, sbcUser, sbcNS)
	p := filepath.Join(t.TempDir(), "alice.kubeconfig")
	if err := os.WriteFile(p, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// sbcDocker runs a command on a kind node (the Lima VM's Docker).
func sbcDocker(node string, args ...string) (string, error) {
	cmd := exec.Command(filepath.Join(root, "hack", "env.sh"))
	envOut, err := cmd.Output()
	if err != nil {
		return "", err
	}
	d := exec.Command("docker", append([]string{"exec", node}, args...)...)
	d.Env = append(os.Environ(), strings.TrimPrefix(strings.TrimSpace(string(envOut)), "export "))
	out, err := d.CombinedOutput()
	return string(out), err
}

type sbcResult struct {
	code        int
	out, stderr string
}

// sbcBoxectl runs the boxectl binary as sbcUser.
func sbcBoxectl(t *testing.T, bin, kubeconfig, stdin string, args ...string) sbcResult {
	t.Helper()
	cmd := exec.Command(bin, args...)
	cmd.Env = append(os.Environ(), "KUBECONFIG="+kubeconfig)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var out, errOut strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err := cmd.Run()
	r := sbcResult{out: out.String(), stderr: errOut.String()}
	if ee, ok := err.(*exec.ExitError); ok {
		r.code = ee.ExitCode()
	} else if err != nil {
		t.Fatalf("boxectl %v: %v", args, err)
	}
	t.Logf("boxectl %s: exit %d\n%s%s", strings.Join(args, " "), r.code, r.out, r.stderr)
	return r
}

func TestSandboxCLI(t *testing.T) {
	if out, err := sbcRun("", "kubectl", "--context", sbcCtx, "get", "validatingadmissionpolicy", "boxe-node-certificate-events"); err != nil {
		t.Fatalf("deploy/boxe/boxe-node.yaml of this build is not applied (no boxe-node-certificate-events): %s", out)
	}
	t.Cleanup(func() {
		if os.Getenv("BOXE_E2E_KEEP") != "" {
			return
		}
		_, _ = sbcRun("", "kubectl", "--context", sbcCtx, "delete", "namespace", sbcNS, "--ignore-not-found", "--wait=false")
	})
	sbcAdmin(t, "", "apply", "-f", "test/e2e/sbcli/objects.yaml")
	sbcAdmin(t, "", "-n", sbcNS, "wait", "--for=condition=Ready", "pod/sbc-origin", "--timeout=3m")

	bin := filepath.Join(t.TempDir(), "boxectl")
	if out, err := sbcRun("", "go", "build", "-o", bin, "./cmd/boxectl"); err != nil {
		t.Fatalf("building boxectl: %v\n%s", err, out)
	}
	kc := sbcUserKubeconfig(t)

	// The kubeconfig authenticates as sbc-alice herself, and she may not
	// impersonate anyone.
	if out, err := sbcRun("", "kubectl", "--kubeconfig", kc, "auth", "whoami", "-o", "jsonpath={.status.userInfo.username}"); err != nil || strings.TrimSpace(out) != sbcUser {
		t.Fatalf("whoami: %q %v", out, err)
	}
	if out, _ := sbcRun("", "kubectl", "--kubeconfig", kc, "auth", "can-i", "impersonate", "users"); strings.TrimSpace(out) != "no" {
		t.Fatalf("%s may impersonate: %s", sbcUser, out)
	}

	// templates lists the template with the policies its labels get.
	r := sbcBoxectl(t, bin, kc, "", "sandbox", "templates")
	if r.code != 0 || !strings.Contains(r.out, "Template:  sbc-tmpl (warm pool sbc-tmpl)") || !strings.Contains(r.out, "boxe.dev/profile=sbc-e2e") {
		t.Fatalf("templates: exit %d", r.code)
	}

	// A template that does not exist: non-zero, with the reason.
	r = sbcBoxectl(t, bin, kc, "", "sandbox", "create", "sbc-x", "--template", "nosuch")
	if r.code != 1 || !strings.Contains(r.stderr, `SandboxTemplate "nosuch" does not exist in namespace boxe-e2e-sbcli`) {
		t.Fatalf("missing template: exit %d", r.code)
	}

	// create, as sbc-alice, waits for the Sandbox and prints its summary.
	r = sbcBoxectl(t, bin, kc, "", "sandbox", "create", sbcClaim, "--template", sbcTmpl, "--timeout", "6m")
	if r.code != 0 {
		t.Fatalf("create: exit %d", r.code)
	}
	for _, want := range []string{
		"SPIFFE ID:    spiffe://boxe.local/ns/" + sbcNS + "/sandbox/" + sbcClaim,
		"Certificate:  issued, serial",
		"Creator:      " + sbcUser,
		"https://8080-" + sbcClaim + "." + sbcNS + ".sandboxes.internal/",
	} {
		if !strings.Contains(r.out, want) {
			t.Errorf("summary lacks %q", want)
		}
	}
	if strings.Contains(r.out, "Warnings:") {
		t.Errorf("a wired Sandbox has warnings")
	}
	var s struct {
		Bound       bool   `json:"bound"`
		SPIFFEID    string `json:"spiffeID"`
		Pod         string `json:"pod"`
		Certificate struct {
			Issued bool `json:"issued"`
		} `json:"certificate"`
		EgressPolicies []struct {
			Name, Accepted, Source string
		} `json:"egressPolicies"`
		IngressPolicies []struct {
			Name, Accepted string
		} `json:"ingressPolicies"`
		Warnings []string `json:"warnings"`
	}
	r = sbcBoxectl(t, bin, kc, "", "sandbox", "get", sbcClaim, "-o", "json")
	if err := json.Unmarshal([]byte(r.out), &s); err != nil || r.code != 0 {
		t.Fatalf("get -o json: exit %d %v", r.code, err)
	}
	if !s.Bound || !s.Certificate.Issued || len(s.Warnings) != 0 ||
		len(s.EgressPolicies) != 1 || s.EgressPolicies[0].Name != "sbc" || s.EgressPolicies[0].Accepted != "True" || s.EgressPolicies[0].Source != "status" ||
		len(s.IngressPolicies) != 1 || s.IngressPolicies[0].Accepted != "True" {
		t.Fatalf("summary %+v", s)
	}

	// The creator stamp names the user boxectl ran as.
	if got := strings.TrimSpace(sbcAdmin(t, "", "-n", sbcNS, "get", "sandboxclaim", sbcClaim, "-o", `jsonpath={.metadata.annotations.boxe\.dev/creator}`)); got != sbcUser {
		t.Fatalf("creator stamp %q, want %q", got, sbcUser)
	}
	if got := strings.TrimSpace(sbcAdmin(t, "", "-n", sbcNS, "get", "pod", s.Pod, "-o", `jsonpath={.metadata.annotations.boxe\.dev/creator}`)); got != sbcUser {
		t.Fatalf("pod creator stamp %q, want %q", got, sbcUser)
	}
	if got := sbcAdmin(t, "", "-n", sbcNS, "get", "sandboxclaim", sbcClaim, "-o", "jsonpath={.metadata.managedFields[*].manager}"); !strings.Contains(got, "boxectl") {
		t.Errorf("claim not written by boxectl: managers %q", got)
	}

	// shell reaches the Guest: its kernel is Kata's, not the node's; from
	// it the allowed host answers and another host does not.
	nodeName := strings.TrimSpace(sbcAdmin(t, "", "-n", sbcNS, "get", "pod", s.Pod, "-o", "jsonpath={.spec.nodeName}"))
	nodeKernel, err := sbcDocker(nodeName, "uname", "-r")
	if err != nil {
		t.Fatalf("node kernel: %v %s", err, nodeKernel)
	}
	// shell reaches the Guest: its kernel is Kata's, not the node's, and its
	// host name is the pod's. One command only: on a Kata pod, once piped
	// stdin ends the exec's output after the running command is lost
	// (kubectl exec -i does the same), so the network checks use exec.
	r = sbcBoxectl(t, bin, kc, `echo "kernel=$(uname -r) host=$(hostname)"`+"\n", "sandbox", "shell", sbcClaim)
	if r.code != 0 {
		t.Fatalf("shell: exit %d", r.code)
	}
	if !strings.Contains(r.out, "kernel=") || strings.Contains(r.out, "kernel="+strings.TrimSpace(nodeKernel)+" ") {
		t.Errorf("shell ran on the node's kernel %s, not in the Guest", strings.TrimSpace(nodeKernel))
	}
	if !strings.Contains(r.out, "host="+s.Pod) {
		t.Errorf("shell is not in pod %s", s.Pod)
	}
	// From the Guest, the allowed host answers and a host no rule allows
	// does not.
	r = sbcBoxectl(t, bin, kc, "", "sandbox", "exec", sbcClaim, "--", "wget", "-q", "-T", "15", "-O", "-", "http://"+sbcOrigin+"/")
	if r.code != 0 || !strings.Contains(r.out, "BOXE-SBC-ORIGIN") {
		t.Errorf("the allowed host did not answer from the Guest: exit %d", r.code)
	}
	r = sbcBoxectl(t, bin, kc, "", "sandbox", "exec", sbcClaim, "--", "wget", "-q", "-T", "10", "-O", "-", "http://example.com/")
	if r.code == 0 {
		t.Errorf("a host no rule allows answered")
	}
	// exec passes the command's exit code.
	if r = sbcBoxectl(t, bin, kc, "", "sandbox", "exec", sbcClaim, "--", "sh", "-c", "exit 7"); r.code != 7 {
		t.Errorf("exec exit %d, want 7", r.code)
	}

	// Nobody else can write a certificate record, cluster-admin included,
	// through either Events API.
	podUID := strings.TrimSpace(sbcAdmin(t, "", "-n", sbcNS, "get", "pod", s.Pod, "-o", "jsonpath={.metadata.uid}"))
	for _, forged := range []string{
		fmt.Sprintf(`apiVersion: events.k8s.io/v1
kind: Event
metadata: {name: sbc-forged-1, namespace: %s}
eventTime: "2026-01-01T00:00:00.000000Z"
reportingController: boxe.dev/boxe-node
reportingInstance: boxe-worker
action: IssueSandboxCertificate
reason: SandboxCertificateIssued
type: Normal
regarding: {apiVersion: v1, kind: Pod, namespace: %s, name: %s, uid: %s}
note: "Sandbox Certificate installed: spiffeID=spiffe://x/ns/%s/sandbox/%s serial=ff notAfter=2099-01-01T00:00:00Z"
`, sbcNS, sbcNS, s.Pod, podUID, sbcNS, sbcClaim),
		fmt.Sprintf(`apiVersion: v1
kind: Event
metadata: {name: sbc-forged-2, namespace: %s}
reportingComponent: boxe.dev/boxe-node
reportingInstance: boxe-worker
reason: SandboxCertificateIssued
type: Normal
involvedObject: {apiVersion: v1, kind: Pod, namespace: %s, name: %s, uid: %s}
message: "Sandbox Certificate installed: spiffeID=spiffe://x/ns/%s/sandbox/%s serial=ff notAfter=2099-01-01T00:00:00Z"
`, sbcNS, sbcNS, s.Pod, podUID, sbcNS, sbcClaim),
	} {
		out, err := sbcRun(forged, "kubectl", "--context", sbcCtx, "create", "-f", "-")
		if err == nil || !strings.Contains(out, "boxe-node-certificate-events") {
			t.Errorf("forged certificate record not refused by boxe-node-certificate-events: %v\n%s", err, out)
		}
	}

	// delete removes the claim.
	r = sbcBoxectl(t, bin, kc, "", "sandbox", "delete", sbcClaim)
	if r.code != 0 {
		t.Fatalf("delete: exit %d", r.code)
	}
	if out, err := sbcRun("", "kubectl", "--context", sbcCtx, "-n", sbcNS, "get", "sandboxclaim", sbcClaim); err == nil || !strings.Contains(out, "NotFound") {
		t.Fatalf("claim still there after delete: %s", out)
	}

	// A wait that times out: non-zero, with what it waited for.
	r = sbcBoxectl(t, bin, kc, "", "sandbox", "create", "sbc-t", "--template", sbcTmpl, "--timeout", "1s")
	if r.code != 1 || !strings.Contains(r.stderr, "timed out after 1s waiting for") {
		t.Fatalf("timeout: exit %d", r.code)
	}
	if r = sbcBoxectl(t, bin, kc, "", "sandbox", "delete", "sbc-t"); r.code != 0 {
		t.Fatalf("delete sbc-t: exit %d", r.code)
	}
}
