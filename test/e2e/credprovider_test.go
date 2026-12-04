//go:build e2e

// P2.3 end-to-end: the k8s Credential Provider on the kind cluster.
//
// It needs boxe-podcert deployed. It builds and loads the provider image and
// the test client (test/e2e/credprovider/fetch), applies
// deploy/charts/boxe/templates/boxe-credprovider-k8s.yaml and test/e2e/credprovider/clients.yaml,
// and checks, against the real API server and real component certificates:
//
//   - a stand-in for the Egress Gateway (service account boxe-egress) is
//     served a Secret key (by URI, FetchSecret) for a Sandbox whose
//     namespace the namespace policy grants the Secret's, with no label on the
//     Secret, and the value exactly as stored (empty, trailing newline and
//     control characters included: the gateway checks values, not the
//     provider);
//   - another component (intruder) is refused as not the gateway
//     (UNAUTHENTICATED);
//   - a Sandbox of one namespace is refused another namespace's Secret, both
//     ways (PERMISSION_DENIED), and its own namespace once its grant is
//     removed from the namespace policy and the provider restarted;
//   - a missing Secret is PERMISSION_DENIED and a missing key NOT_FOUND; a
//     refusal is a plain gRPC status with no details;
//   - a rotated Secret is served on the next call, with no provider restart;
//   - of every service account in boxe-system, only the provider can read a
//     Team Secret (boxe-credprovider-aws no longer can: static keys are this
//     provider's since P5.9), and only get, not list or watch; the gateway,
//     which was just served the value through the provider, cannot read it.
//
// Namespaces boxe-e2e-cred and boxe-e2e-cred-other are deleted afterwards
// (BOXE_E2E_KEEP=1 keeps them).
//
//	go test -tags e2e ./test/e2e/ -run CredentialProvider -count=1 -v
package e2e

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

const (
	cpCtx       = "kind-boxe"
	cpNS        = "boxe-e2e-cred"
	cpOtherNS   = "boxe-e2e-cred-other"
	cpInstallNS = "boxe-system"
	cpGateway   = "boxe-e2e-cred-gateway"
	cpIntruder  = "boxe-e2e-cred-intruder"
	cpSandbox   = "spiffe://boxe.local/ns/" + cpNS + "/sandbox/alice"
	cpOtherSbx  = "spiffe://boxe.local/ns/" + cpOtherNS + "/sandbox/bob"
	cpProvider  = "boxe-credprovider-k8s"
)

var cpRoot = func() string {
	_, f, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(f), "..", "..")
}()

func cpTry(name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	cmd.Dir = cpRoot
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func cpRun(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := cpTry(name, args...)
	if err != nil {
		t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
	}
	return out
}

func cpKubectl(t *testing.T, args ...string) string {
	t.Helper()
	return cpRun(t, "kubectl", append([]string{"--context", cpCtx}, args...)...)
}

// cpBuildImage builds ./<pkg> for linux and pushes it to the local registry
// as localhost:5001/boxe/<name>:dev (hack/image-push.sh).
func cpBuildImage(t *testing.T, pkg, name string) {
	t.Helper()
	bin := t.TempDir()
	build := exec.Command("go", "build", "-o", filepath.Join(bin, name), "./"+pkg)
	build.Dir = cpRoot
	build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+runtime.GOARCH)
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building %s: %v\n%s", pkg, err, out)
	}
	cpRun(t, "bash", "-c", fmt.Sprintf(`set -e; eval "$(hack/env.sh)"
docker build -q --build-arg CMD=%[1]s -t boxe/%[1]s:dev -f Dockerfile %[2]s >/dev/null
hack/image-push.sh boxe/%[1]s:dev`, name, bin))
}

type cpResult struct {
	OK          bool              `json:"ok"`
	Code        string            `json:"code"`
	Reason      string            `json:"reason"`
	Domain      string            `json:"domain"`
	Metadata    map[string]string `json:"metadata"`
	Details     int               `json:"details"`
	Message     string            `json:"message"`
	HTTPStatus  int               `json:"http_status"`
	ValueSHA256 string            `json:"value_sha256"`
	ValueLen    int               `json:"value_len"`
}

func cpFetch(t *testing.T, clientNS, clientPod, sandbox, ns, name, key string) cpResult {
	t.Helper()
	out := cpKubectl(t, "-n", clientNS, "exec", clientPod, "--", "/app", "call",
		"--sandbox="+sandbox, "--namespace="+ns, "--name="+name, "--key="+key)
	var r cpResult
	if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &r); err != nil {
		t.Fatalf("client output %q: %v", out, err)
	}
	t.Logf("%s/%s as %s -> %s/%s[%s]: %+v", clientNS, clientPod, sandbox, ns, name, key, r)
	return r
}

func cpServed(t *testing.T, r cpResult, value string) {
	t.Helper()
	sum := sha256.Sum256([]byte(value))
	if !r.OK || r.ValueSHA256 != hex.EncodeToString(sum[:]) || r.ValueLen != len(value) {
		t.Fatalf("not served the expected value: %+v", r)
	}
}

// cpSettled waits until every restarted provider replica answers: for a
// while after the rollout, a new pod can be unreachable (the Service still
// routing to a terminating pod, or the CNI not yet applying the provider's
// NetworkPolicy to the new pod), and a call to it times out
// (DeadlineExceeded) or finds no endpoint (Unavailable). Six answers in a
// row from fresh clients, each landing on a random replica, mean both serve.
func cpSettled(t *testing.T, gw func(sandbox, ns, name, key string) cpResult, sandbox, ns string) {
	t.Helper()
	streak := 0
	dlEventually(t, 3*time.Minute, "every restarted provider replica answers", func() (bool, string) {
		r := gw(sandbox, ns, "anthropic", "api-key")
		if r.OK || (r.Code != "Unavailable" && r.Code != "DeadlineExceeded") {
			streak++
		} else {
			streak = 0
		}
		return streak >= 6, fmt.Sprintf("%s, %d answers in a row", r.Code, streak)
	})
}

func cpRefused(t *testing.T, r cpResult, code string, httpStatus int) {
	t.Helper()
	if r.OK {
		t.Fatalf("served, want %s: %+v", code, r)
	}
	if r.Code != code || r.Details != 0 || r.HTTPStatus != httpStatus {
		t.Fatalf("refused with %s (%d details, HTTP %d), want %s HTTP %d, no details",
			r.Code, r.Details, r.HTTPStatus, code, httpStatus)
	}
}

// cpProviderPods returns "name uid restarts" for each provider pod.
func cpProviderPods(t *testing.T) string {
	t.Helper()
	return cpKubectl(t, "-n", cpInstallNS, "get", "pods", "-l", "app.kubernetes.io/name="+cpProvider,
		"-o", `jsonpath={range .items[*]}{.metadata.name} {.metadata.uid} {.status.containerStatuses[0].restartCount}{"\n"}{end}`)
}

// Disruptive, runs alone: re-renders and restarts boxe-credprovider-k8s.
func TestCredentialProvider(t *testing.T) {
	cpBuildImage(t, "cmd/boxe-credprovider-k8s", cpProvider)
	cpBuildImage(t, "test/e2e/credprovider/fetch", "e2e-fetch")

	cpKubectl(t, "-n", cpInstallNS, "rollout", "status", "deploy/boxe-podcert", "--timeout=60s")
	cpKubectl(t, "apply", "-f", installManifest("boxe-credprovider-k8s.yaml"))
	cpKubectl(t, "-n", cpInstallNS, "rollout", "restart", "deploy/"+cpProvider)
	cpKubectl(t, "-n", cpInstallNS, "rollout", "status", "deploy/"+cpProvider, "--timeout=120s")

	t.Cleanup(func() {
		if os.Getenv("BOXE_E2E_KEEP") != "" {
			return
		}
		_, _ = cpTry("kubectl", "--context", cpCtx, "-n", cpInstallNS, "delete", "pod", cpGateway, cpIntruder, "--ignore-not-found", "--wait=false")
		_, _ = cpTry("kubectl", "--context", cpCtx, "-n", cpInstallNS, "delete", "serviceaccount", cpIntruder, "--ignore-not-found")
		_, _ = cpTry("kubectl", "--context", cpCtx, "delete", "namespace", cpNS, cpOtherNS, "--ignore-not-found", "--wait=false")
	})
	cpKubectl(t, "apply", "-f", "test/e2e/credprovider/clients.yaml")
	cpKubectl(t, "-n", cpInstallNS, "wait", "pod/"+cpGateway, "pod/"+cpIntruder, "--for=condition=Ready", "--timeout=120s")
	cpKubectl(t, "-n", cpNS, "wait", "pod/intruder", "--for=condition=Ready", "--timeout=120s")

	// Each Sandbox namespace its own, nothing more.
	e2eGrant(t, cpNS, cpNS)
	e2eGrant(t, cpOtherNS, cpOtherNS)
	gw := func(sandbox, ns, name, key string) cpResult {
		return cpFetch(t, cpInstallNS, cpGateway, sandbox, ns, name, key)
	}
	// Wait for the restart's old pods to be gone.
	var podsBefore string
	for deadline := time.Now().Add(2 * time.Minute); ; {
		podsBefore = cpProviderPods(t)
		if len(strings.Split(strings.TrimSpace(podsBefore), "\n")) == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("provider pods: %s", podsBefore)
		}
		time.Sleep(3 * time.Second)
	}

	t.Run("gateway is served a Secret of a granted namespace", func(t *testing.T) {
		cpServed(t, gw(cpSandbox, cpNS, "anthropic", "api-key"), "e2e-first-value")
		cpServed(t, gw(cpOtherSbx, cpOtherNS, "anthropic", "api-key"), "e2e-other-team")
	})
	// D55: each layer on its own.
	t.Run("NetworkPolicy: an unlabelled pod cannot connect", func(t *testing.T) {
		r := cpFetch(t, cpNS, "intruder", cpSandbox, cpNS, "anthropic", "api-key")
		if r.OK || (r.Code != "Unavailable" && r.Code != "DeadlineExceeded") {
			t.Fatalf("want a connection failure with no provider answer, got %+v", r)
		}
	})
	t.Run("RPC: a labelled pod that is not the gateway is refused", func(t *testing.T) {
		cpRefused(t, cpFetch(t, cpInstallNS, cpIntruder, cpSandbox, cpNS, "anthropic", "api-key"), "Unauthenticated", 403)
	})
	t.Run("Secret in an ungranted namespace", func(t *testing.T) {
		cpRefused(t, gw(cpSandbox, cpOtherNS, "anthropic", "api-key"), "PermissionDenied", 403)
		cpRefused(t, gw(cpOtherSbx, cpNS, "anthropic", "api-key"), "PermissionDenied", 403)
	})
	t.Run("a URI the provider cannot serve", func(t *testing.T) {
		for _, uri := range []string{
			"boxe-secret://vault.example.com/" + cpNS + "/anthropic/api-key",
			"boxe-secret://k8s.boxe.dev/" + cpNS + "/anthropic",
			"boxe-secret://k8s.boxe.dev/" + cpNS + "/anthropic/api-key?x",
		} {
			out := cpKubectl(t, "-n", cpInstallNS, "exec", cpGateway, "--", "/app", "call", "--sandbox="+cpSandbox, "--uri="+uri)
			var r cpResult
			if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &r); err != nil {
				t.Fatal(err)
			}
			cpRefused(t, r, "InvalidArgument", 403)
		}
	})
	for name, c := range map[string]struct{ secret, key, code string }{
		"missing Secret": {"nope", "api-key", "PermissionDenied"},
		"missing key":    {"anthropic", "nope", "NotFound"},
	} {
		t.Run(name, func(t *testing.T) {
			cpRefused(t, gw(cpSandbox, cpNS, c.secret, c.key), c.code, 403)
		})
	}
	t.Run("values are served as stored, with no label on the Secret", func(t *testing.T) {
		for key, want := range map[string]string{"newline": "e2e-value\n", "control": "e2e\u0007value"} {
			cpServed(t, gw(cpSandbox, cpNS, "anthropic", key), want)
		}
		if r := gw(cpSandbox, cpNS, "anthropic", "empty"); !r.OK || r.ValueLen != 0 {
			t.Fatalf("empty value: %+v", r)
		}
		cpServed(t, gw(cpSandbox, cpNS, "unlabelled", "api-key"), "e2e-unlabelled")
	})

	t.Run("a rotated Secret applies without a restart", func(t *testing.T) {
		cpKubectl(t, "-n", cpNS, "patch", "secret", "anthropic", "--type=merge", "-p", `{"stringData":{"api-key":"e2e-rotated-value"}}`)
		// Both replicas, so ask several times.
		for range 4 {
			cpServed(t, gw(cpSandbox, cpNS, "anthropic", "api-key"), "e2e-rotated-value")
		}
		if after := cpProviderPods(t); after != podsBefore {
			t.Fatalf("provider pods changed:\nbefore %s\nafter  %s", podsBefore, after)
		}
		for _, line := range strings.Split(strings.TrimSpace(podsBefore), "\n") {
			if f := strings.Fields(line); len(f) != 3 || f[2] != "0" {
				t.Fatalf("provider pod restarted: %q", line)
			}
		}
	})

	t.Run("a revoked grant applies after a provider restart", func(t *testing.T) {
		// The provider reads the namespace policy at start: revoking
		// other-team's grant of its own namespace, then restarting, refuses
		// it on both replicas.
		e2eRevoke(t, cpOtherNS)
		cpSettled(t, gw, cpOtherSbx, cpOtherNS)
		for range 4 {
			cpRefused(t, gw(cpOtherSbx, cpOtherNS, "anthropic", "api-key"), "PermissionDenied", 403)
		}
		e2eRegrant(t, cpOtherNS, cpOtherNS)
		cpSettled(t, gw, cpOtherSbx, cpOtherNS)
		for range 4 {
			cpServed(t, gw(cpOtherSbx, cpOtherNS, "anthropic", "api-key"), "e2e-other-team")
		}
	})

	t.Run("only the provider can read Team Secrets", func(t *testing.T) {
		sas := strings.Fields(cpKubectl(t, "-n", cpInstallNS, "get", "serviceaccounts", "-o", "jsonpath={.items[*].metadata.name}"))
		if len(sas) < 3 {
			t.Fatalf("service accounts in %s: %v", cpInstallNS, sas)
		}
		can := func(sa, verb, ns string) bool {
			out, _ := cpTry("kubectl", "--context", cpCtx, "auth", "can-i", verb, "secrets", "-n", ns,
				"--as=system:serviceaccount:"+cpInstallNS+":"+sa)
			return strings.TrimSpace(out) == "yes"
		}
		for _, sa := range sas {
			for _, verb := range []string{"get", "list", "watch"} {
				for _, ns := range []string{cpNS, cpOtherNS} {
					// Since P5.9 static AWS keys are this provider's (D93):
					// boxe-credprovider-aws reads no Secret.
					want := sa == cpProvider && verb == "get"
					if got := can(sa, verb, ns); got != want {
						t.Errorf("%s can %s secrets in %s: %v, want %v", sa, verb, ns, got, want)
					}
				}
			}
		}
		// The gateway, which the provider just served, holds no Secret access.
		if can("boxe-egress", "get", cpNS) || can("boxe-egress", "get", cpInstallNS) {
			t.Error("boxe-egress can read Secrets")
		}
		// The Team's own intruder service account cannot either.
		out, _ := cpTry("kubectl", "--context", cpCtx, "auth", "can-i", "get", "secrets", "-n", cpNS, "--as=system:serviceaccount:"+cpNS+":intruder")
		if strings.TrimSpace(out) == "yes" {
			t.Error("a Team service account can read Secrets")
		}
	})

	// The provider logs references, never values. The revoke subtest
	// restarted the provider, so refuse once more for the current pods to
	// have a refusal to log.
	cpSettled(t, gw, cpSandbox, cpOtherNS)
	cpRefused(t, gw(cpSandbox, cpOtherNS, "anthropic", "api-key"), "PermissionDenied", 403)
	time.Sleep(time.Second)
	logs := cpKubectl(t, "-n", cpInstallNS, "logs", "-l", "app.kubernetes.io/name="+cpProvider, "--tail=-1", "--prefix")
	for _, v := range []string{"e2e-first-value", "e2e-rotated-value", "e2e-other-team", "e2e-unlabelled", "e2e-value"} {
		if strings.Contains(logs, v) {
			t.Errorf("provider log contains the value %q", v)
		}
	}
	if !strings.Contains(logs, `"code":"PermissionDenied"`) || !strings.Contains(logs, `"served credential"`) {
		t.Errorf("provider log lacks the decisions:\n%s", logs)
	}
}
