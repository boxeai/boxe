//go:build e2e

// End-to-end: creator stamping (docs/dev/contracts/creator-stamp.md) on the
// kind cluster, with users impersonated by kubectl --as and a service
// account standing in for a controller that acts for users.
//
// It needs deploy/charts/boxe/templates/boxe-creator.yaml applied (make
// deploy does it) and agent-sandbox installed. It shows:
//
//   - a boxe Sandbox made by alice records alice, on itself, on the claim
//     boxe-controller makes for it (both places) and on its pod (also after
//     suspend and resume);
//   - every update that alters or removes the pod's stamp is refused,
//     cluster-admin included, while other updates pass;
//   - a stamp cannot be planted on a pod;
//   - a controller (service account portal) impersonating carol makes a
//     boxe Sandbox that records carol; without impersonation it records
//     itself and cannot name alice; it cannot impersonate someone RBAC does
//     not let it.
//
// Objects live in namespace boxe-e2e-creator, deleted afterwards
// (BOXE_E2E_KEEP=1 keeps it), and class cr-agent.
//
//	go test -tags e2e ./test/e2e/ -run Creator -count=1 -v
package e2e

import (
	"encoding/base64"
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
	crCtx        = "kind-boxe"
	crNS         = "boxe-e2e-creator"
	crKey        = "boxe.dev/creator"
	crPortalUser = "system:serviceaccount:" + crNS + ":portal"
	crAdmin      = "" // the kubeconfig's own user (cluster-admin on kind)
	crBoxes      = "sandboxes.boxe.boxeai.github.io"
	// crAgentSandbox is agent-sandbox's controller, the only writer of its
	// Sandboxes (boxe-backend-writer).
	crAgentSandbox = "system:serviceaccount:agent-sandbox-system:agent-sandbox-controller"
)

var crRoot = func() string {
	_, f, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(f), "..", "..")
}()

// crJSONKey is crKey escaped for a kubectl jsonpath.
const crJSONKey = `boxe\.dev/creator`

// crRun runs kubectl with args and stdin, returning combined output.
func crRun(stdin string, args ...string) (string, error) {
	cmd := exec.Command("kubectl", args...)
	cmd.Dir = crRoot
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// crAs runs kubectl in the test namespace as user (crAdmin: no
// impersonation).
func crAs(user, stdin string, args ...string) (string, error) {
	a := []string{"--context", crCtx, "-n", crNS}
	if user != crAdmin {
		a = append(a, "--as="+user)
	}
	return crRun(stdin, append(a, args...)...)
}

func crMust(t *testing.T, user, stdin string, args ...string) string {
	t.Helper()
	out, err := crAs(user, stdin, args...)
	if err != nil {
		t.Fatalf("as %q: kubectl %s: %v\n%s", user, strings.Join(args, " "), err, out)
	}
	return out
}

// crRefused asserts that the request failed and was denied by the named
// admission policy.
func crRefused(t *testing.T, policy string, out string, err error) {
	t.Helper()
	if err == nil {
		t.Fatalf("allowed, want refused by %s:\n%s", policy, out)
	}
	want := fmt.Sprintf("ValidatingAdmissionPolicy '%s'", policy)
	if !strings.Contains(out, want) {
		t.Fatalf("refused, but not by %s:\n%s", policy, out)
	}
	t.Logf("refused: %s", strings.TrimSpace(out))
}

func crGet(t *testing.T, kind, name, path string) string {
	t.Helper()
	return crMust(t, crAdmin, "", "get", kind, name, "-o", "jsonpath="+path)
}

func crEventually(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out after %s waiting for: %s", timeout, what)
		}
		time.Sleep(2 * time.Second)
	}
	t.Logf("ok: %s", what)
}

// crClaimFrom is a SandboxClaim named name on warm pool pool, with the two
// stamps ("" leaves one out). Only boxe-controller may write it.
func crClaimFrom(pool, name, metaCreator, podCreator string) string {
	s := fmt.Sprintf("apiVersion: extensions.agents.x-k8s.io/v1beta1\nkind: SandboxClaim\nmetadata:\n  name: %s\n", name)
	if metaCreator != "" {
		s += fmt.Sprintf("  annotations: {%s: %q}\n", crKey, metaCreator)
	}
	s += fmt.Sprintf("spec:\n  warmPoolRef: {name: %s}\n", pool)
	if podCreator != "" {
		s += fmt.Sprintf("  additionalPodMetadata: {annotations: {%s: %q}}\n", crKey, podCreator)
	}
	return s
}

// crBox is a boxe Sandbox of class cr-agent named name, stamped creator
// ("" leaves the stamp to admission).
func crBox(name, creator string) string {
	s := fmt.Sprintf("apiVersion: boxe.boxeai.github.io/v1alpha1\nkind: Sandbox\nmetadata:\n  name: %s\n", name)
	if creator != "" {
		s += fmt.Sprintf("  annotations: {%s: %q}\n", crKey, creator)
	}
	return s + "spec: {className: cr-agent, args: [sleep, infinity]}\n"
}

// crReady waits for boxe Sandbox name to be Ready and returns its pod.
func crReady(t *testing.T, name string) string {
	t.Helper()
	get := func(path string) string {
		out, _ := crAs(crAdmin, "", "get", crBoxes, name, "-o", "jsonpath="+path)
		return strings.TrimSpace(out)
	}
	crEventually(t, 6*time.Minute, "Sandbox "+name+" Ready", func() bool {
		if r := get(`{.status.conditions[?(@.type=="Claimed")].status}`); r == "False" {
			t.Fatalf("Sandbox %s: %s", name, get(`{.status.conditions[?(@.type=="Claimed")].message}`))
		}
		return get("{.status.phase}") == "Ready"
	})
	return get("{.status.pod}")
}

// crStamps returns the boxe Sandbox's stamp, its claim's two and its pod's.
func crStamps(t *testing.T, name, pod string) string {
	t.Helper()
	return crGet(t, crBoxes, name, "{.metadata.annotations."+crJSONKey+"}") + " " +
		crGet(t, "sandboxclaim", name, "{.metadata.annotations."+crJSONKey+"}") + " " +
		crGet(t, "sandboxclaim", name, "{.spec.additionalPodMetadata.annotations."+crJSONKey+"}") + " " +
		crGet(t, "pod", pod, "{.metadata.annotations."+crJSONKey+"}")
}

// crPortalKubeconfig writes a kubeconfig that authenticates as service
// account portal with a fresh token, and returns its path.
func crPortalKubeconfig(t *testing.T) string {
	t.Helper()
	server, err := crRun("", "config", "view", "--raw", "--minify", "--context", crCtx, "-o", "jsonpath={.clusters[0].cluster.server}")
	if err != nil {
		t.Fatalf("server: %v %s", err, server)
	}
	ca, err := crRun("", "config", "view", "--raw", "--minify", "--context", crCtx, "-o", "jsonpath={.clusters[0].cluster.certificate-authority-data}")
	if err != nil {
		t.Fatalf("CA: %v %s", err, ca)
	}
	if _, err := base64.StdEncoding.DecodeString(ca); err != nil {
		t.Fatalf("CA data: %v", err)
	}
	token := strings.TrimSpace(crMust(t, crAdmin, "", "create", "token", "portal", "--duration=1h"))
	cfg := fmt.Sprintf(`apiVersion: v1
kind: Config
clusters: [{name: kind, cluster: {server: %q, certificate-authority-data: %s}}]
users: [{name: portal, user: {token: %s}}]
contexts: [{name: portal, context: {cluster: kind, user: portal, namespace: %s}}]
current-context: portal
`, server, ca, token, crNS)
	path := filepath.Join(t.TempDir(), "portal.kubeconfig")
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// crPortal runs kubectl as service account portal, impersonating as (none
// if empty). Validation is off so that a refused impersonation shows the
// API server's answer, not a failed OpenAPI download.
func crPortal(kubeconfig, as, stdin string, args ...string) (string, error) {
	a := []string{"--kubeconfig", kubeconfig, "-n", crNS}
	if as != "" {
		a = append(a, "--as="+as)
	}
	return crRun(stdin, append(a, args...)...)
}

// Isolated: its own namespace, class and a ClusterRole of its own.
func TestCreatorStamp(t *testing.T) {
	parallelSuite(t, guestMiB(2, 256), crNS)
	// The policies are installed and fail closed.
	for _, p := range []string{"boxe-creator-boxe-sandbox", "boxe-creator-pod"} {
		if fp := crGet(t, "validatingadmissionpolicy", p, "{.spec.failurePolicy}"); fp != "Fail" {
			t.Fatalf("ValidatingAdmissionPolicy %s failurePolicy %q", p, fp)
		}
	}
	if fp := crGet(t, "mutatingadmissionpolicy", "boxe-creator-stamp-boxe-sandbox", "{.spec.failurePolicy}"); fp != "Fail" {
		t.Fatalf("MutatingAdmissionPolicy boxe-creator-stamp-boxe-sandbox failurePolicy %q", fp)
	}

	t.Cleanup(func() {
		if os.Getenv("BOXE_E2E_KEEP") != "" {
			return
		}
		_, _ = crRun("", "--context", crCtx, "delete", "namespace", crNS, "--ignore-not-found", "--wait=false")
		_, _ = crRun("", "--context", crCtx, "delete", "clusterrolebinding,clusterrole", "boxe-e2e-creator-portal", "--ignore-not-found")
		_, _ = crRun("", "--context", crCtx, "delete", "sandboxclasses.boxe.boxeai.github.io", "cr-agent", "--ignore-not-found")
	})
	e2eCreateTeamNS(t, crNS)
	if out, err := crRun("", "--context", crCtx, "apply", "-f", "test/e2e/creator/objects.yaml"); err != nil {
		t.Fatalf("apply: %v\n%s", err, out)
	}
	crEventually(t, time.Minute, "service account portal exists", func() bool {
		_, err := crAs(crAdmin, "", "get", "serviceaccount", "portal")
		return err == nil
	})

	var alicePod string
	t.Run("boxe Sandbox by alice records alice down to its pod", func(t *testing.T) {
		crMust(t, "alice", crBox("cr-alice", ""), "create", "-f", "-")
		alicePod = crReady(t, "cr-alice")
		if got := crStamps(t, "cr-alice", alicePod); got != "alice alice alice alice" {
			t.Fatalf("stamps (Sandbox, claim, claim's pod metadata, pod) %q, want alice everywhere", got)
		}
	})
	if alicePod == "" {
		t.Fatal("no pod for alice's Sandbox")
	}

	t.Run("update that alters the pod's stamp is refused", func(t *testing.T) {
		out, err := crAs("alice", "", "annotate", "pod", alicePod, crKey+"=bob", "--overwrite")
		crRefused(t, "boxe-creator-pod", out, err)
		out, err = crAs(crAdmin, "", "annotate", "pod", alicePod, crKey+"-")
		crRefused(t, "boxe-creator-pod", out, err)
		crMust(t, "alice", "", "annotate", "pod", alicePod, "e2e=unrelated")
		if p := crGet(t, "pod", alicePod, "{.metadata.annotations."+crJSONKey+"}"); p != "alice" {
			t.Fatalf("pod stamp %q after refused updates", p)
		}
	})

	t.Run("a stamp cannot be planted", func(t *testing.T) {
		pod := fmt.Sprintf(`apiVersion: v1
kind: Pod
metadata: {name: cr-planted, annotations: {%s: alice}}
spec:
  # Otherwise a Sandbox pod as boxe-sandbox-pod requires, so that only
  # boxe-creator-pod refuses it.
  runtimeClassName: kata-qemu
  automountServiceAccountToken: false
  containers: [{name: main, image: python:3.13-alpine, resources: {limits: {memory: 64Mi}}}]
`, crKey)
		out, err := crAs(crAdmin, pod, "create", "-f", "-", "--dry-run=server")
		crRefused(t, "boxe-creator-pod", out, err)
	})

	portal := crPortalKubeconfig(t)
	if out, err := crPortal(portal, "", "", "auth", "whoami", "-o", "jsonpath={.status.userInfo.username}"); err != nil || out != crPortalUser {
		t.Fatalf("portal is %q (%v)", out, err)
	}

	t.Run("controller acting for carol records carol", func(t *testing.T) {
		if out, err := crPortal(portal, "carol", crBox("cr-portal-carol", ""), "create", "--validate=false", "-f", "-"); err != nil {
			t.Fatalf("create as carol: %v\n%s", err, out)
		}
		pod := crReady(t, "cr-portal-carol")
		if got := crStamps(t, "cr-portal-carol", pod); got != "carol carol carol carol" {
			t.Fatalf("stamps %q, want carol everywhere", got)
		}
	})
	t.Run("controller without impersonation records itself and cannot name a user", func(t *testing.T) {
		out, err := crPortal(portal, "", crBox("cr-portal-forged", "alice"), "create", "--validate=false", "-f", "-")
		crRefused(t, "boxe-creator-boxe-sandbox", out, err)
		if out, err := crPortal(portal, "", crBox("cr-portal-self", ""), "create", "--validate=false", "-f", "-", "--dry-run=server", "-o", "jsonpath={.metadata.annotations."+crJSONKey+"}"); err != nil || out != crPortalUser {
			t.Fatalf("portal's own Sandbox records %q (%v)", out, err)
		}
	})
	t.Run("controller cannot impersonate a user RBAC does not allow", func(t *testing.T) {
		out, err := crPortal(portal, "bob", crBox("cr-portal-bob", ""), "create", "--validate=false", "-f", "-")
		if err == nil || !strings.Contains(out, `cannot impersonate resource "users"`) {
			t.Fatalf("impersonating bob: %v\n%s", err, out)
		}
		t.Logf("refused: %s", strings.TrimSpace(out))
	})

	// Suspend and resume replace the pod; its stamp comes again from the
	// claim. Only agent-sandbox's controller writes its Sandboxes: the test
	// stands in for it.
	t.Run("stamp survives suspend and resume", func(t *testing.T) {
		asAgent := []string{"--as=" + crAgentSandbox, "--as-group=system:masters"}
		oldUID := crGet(t, "pod", alicePod, "{.metadata.uid}")
		crMust(t, crAdmin, "", append(asAgent, "patch", "sandboxes.agents.x-k8s.io", alicePod, "--type=merge", "-p", `{"spec":{"operatingMode":"Suspended"}}`)...)
		crEventually(t, 2*time.Minute, "pod "+alicePod+" is gone", func() bool {
			out, err := crAs(crAdmin, "", "get", "pod", alicePod, "-o", "jsonpath={.metadata.uid}")
			return err != nil || out != oldUID
		})
		crMust(t, crAdmin, "", append(asAgent, "patch", "sandboxes.agents.x-k8s.io", alicePod, "--type=merge", "-p", `{"spec":{"operatingMode":"Running"}}`)...)
		crEventually(t, 5*time.Minute, "a new pod "+alicePod+" exists", func() bool {
			out, err := crAs(crAdmin, "", "get", "pod", alicePod, "-o", "jsonpath={.metadata.uid}")
			return err == nil && out != "" && out != oldUID
		})
		if p := crGet(t, "pod", alicePod, "{.metadata.annotations."+crJSONKey+"}"); p != "alice" {
			t.Fatalf("resumed pod stamp %q, want alice", p)
		}
	})
}
