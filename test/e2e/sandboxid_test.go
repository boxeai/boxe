//go:build e2e

// End-to-end: the identity service on the kind cluster.
//
// It needs boxe-podcert and boxe-identity deployed (make deploy).
// It builds the test client (test/e2e/sandboxid/mint) and runs it:
//
//   - as boxe-node on boxe-worker (service account boxe-node in boxe-system,
//     host network, its component certificate attesting boxe-worker), which
//     gets a verified certificate for a Sandbox claimed cold and for one
//     claimed from a warm pool, on its own node, and is refused for a Sandbox
//     on boxe-worker2, for a wrong pod UID, for an unclaimed warm-pool
//     Sandbox, for a Sandbox no claim owns and for a pod that does not
//     exist;
//   - as another component on the control plane, which is refused as not
//     boxe-node.
//
// Sandboxes live in namespace boxe-e2e-identity, deleted afterwards
// (BOXE_E2E_KEEP=1 keeps it).
//
//	go test -tags e2e ./test/e2e/ -run SandboxIdentity -count=1 -v
package e2e

import (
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
	sidCtx        = "kind-boxe"
	sidNS         = "boxe-e2e-identity"
	sidInstallNS  = "boxe-system"
	sidNodeClient = "boxe-e2e-identity-node-client"
	sidIntruder   = "intruder"
	sidNode       = "boxe-worker"
)

var sidRoot = func() string {
	_, f, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(f), "..", "..")
}()

func sidRun(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := sidTry(name, args...)
	if err != nil {
		t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
	}
	return out
}

func sidTry(name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	cmd.Dir = sidRoot
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func sidKubectl(t *testing.T, args ...string) string {
	t.Helper()
	return sidRun(t, "kubectl", append([]string{"--context", sidCtx}, args...)...)
}

func sidEventually(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out after %s waiting for: %s", timeout, what)
		}
		time.Sleep(3 * time.Second)
	}
	t.Logf("ok: %s", what)
}

// sidResult is the JSON line test/e2e/sandboxid/mint prints.
type sidResult struct {
	OK          bool              `json:"ok"`
	Code        string            `json:"code"`
	Reason      string            `json:"reason"`
	Domain      string            `json:"domain"`
	Metadata    map[string]string `json:"metadata"`
	Details     int               `json:"details"`
	Message     string            `json:"message"`
	SPIFFEID    string            `json:"spiffe_id"`
	PodUID      string            `json:"pod_uid"`
	SandboxUID  string            `json:"sandbox_uid"`
	ClaimName   string            `json:"claim_name"`
	ClaimUID    string            `json:"claim_uid"`
	ChainLength int               `json:"chain_length"`
	Verified    bool              `json:"verified"`
	VerifyError string            `json:"verify_error"`
}

// sidMint asks for a certificate for namespace/name/uid from client pod
// (namespace/pod).
func sidMint(t *testing.T, clientNS, clientPod, namespace, name, uid string) sidResult {
	t.Helper()
	out := sidKubectl(t, "-n", clientNS, "exec", clientPod, "--", "/app", "call",
		"--pod-namespace="+namespace, "--pod-name="+name, "--pod-uid="+uid)
	var r sidResult
	if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &r); err != nil {
		t.Fatalf("client output %q: %v", out, err)
	}
	t.Logf("%s/%s -> %s/%s: %+v", clientNS, clientPod, namespace, name, r)
	return r
}

func sidRefused(t *testing.T, r sidResult, code, reason, namespace, name string) {
	t.Helper()
	if r.OK {
		t.Fatalf("issued, want %s/%s: %+v", code, reason, r)
	}
	if r.Code != code || r.Reason != reason || r.Domain != "identity.boxe.dev" || r.Details != 1 {
		t.Fatalf("refused with %s/%s (domain %q, %d details), want %s/%s", r.Code, r.Reason, r.Domain, r.Details, code, reason)
	}
	if len(r.Metadata) != 2 || r.Metadata["pod_namespace"] != namespace || r.Metadata["pod_name"] != name {
		t.Fatalf("ErrorInfo metadata %v", r.Metadata)
	}
}

// sidIssued checks an issued certificate: verified against the Sandbox
// trust bundle and served as the leaf and the Sandbox CA's intermediate.
func sidIssued(t *testing.T, r sidResult, spiffeID, podUID, sandboxUID, claimName, claimUID string) {
	t.Helper()
	if !r.OK || !r.Verified {
		t.Fatalf("not issued and verified: %+v", r)
	}
	if r.SPIFFEID != spiffeID || r.PodUID != podUID || r.SandboxUID != sandboxUID || r.ClaimName != claimName || r.ClaimUID != claimUID || r.ChainLength != 2 {
		t.Fatalf("issued %+v, want %s pod %s sandbox %s claim %s/%s", r, spiffeID, podUID, sandboxUID, claimName, claimUID)
	}
}

func sidJSONPath(t *testing.T, namespace, kind, name, path string) string {
	t.Helper()
	return sidKubectl(t, "-n", namespace, "get", kind, name, "-o", "jsonpath="+path)
}

// Isolated: its own namespace; its test clients are its own pods.
func TestSandboxIdentity(t *testing.T) {
	parallelSuite(t, guestMiB(3, 256), sidNS)
	// Build and load the client image.
	bin := t.TempDir()
	build := exec.Command("go", "build", "-o", filepath.Join(bin, "e2e-mint"), "./test/e2e/sandboxid/mint")
	build.Dir = sidRoot
	build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+runtime.GOARCH)
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building client: %v\n%s", err, out)
	}
	sidRun(t, "bash", "-c", fmt.Sprintf(`set -e; eval "$(hack/env.sh)"
docker build -q --build-arg CMD=e2e-mint -t boxe/e2e-mint:dev -f Dockerfile %s >/dev/null
hack/image-push.sh boxe/e2e-mint:dev`, bin))

	sidKubectl(t, "-n", sidInstallNS, "rollout", "status", "deploy/boxe-podcert", "--timeout=60s")
	sidKubectl(t, "-n", sidInstallNS, "rollout", "status", "deploy/boxe-identity", "--timeout=60s")
	// The Sandbox CA root is published for the gateway.
	if signer := sidKubectl(t, "get", "clustertrustbundle", "boxe.dev:sandbox-identity:primary", "-o", "jsonpath={.spec.signerName}"); signer != "boxe.dev/sandbox-identity" {
		t.Fatalf("Sandbox trust bundle signer %q", signer)
	}

	t.Cleanup(func() {
		if os.Getenv("BOXE_E2E_KEEP") != "" {
			return
		}
		_, _ = sidTry("kubectl", "--context", sidCtx, "-n", sidInstallNS, "delete", "pod", sidNodeClient, "--ignore-not-found", "--wait=false")
		_, _ = sidTry("kubectl", "--context", sidCtx, "delete", "namespace", sidNS, "--ignore-not-found", "--wait=false")
	})
	sidKubectl(t, "apply", "-f", "test/e2e/sandboxid/clients.yaml")
	sidKubectl(t, append(asBoxeController, "apply", "-f", "test/e2e/sandboxid/sandboxes.yaml")...)
	// Only agent-sandbox's controller may create an agent-sandbox Sandbox:
	// this one stands in for one whose claim is gone (orphaned).
	sidKubectl(t, "--as=system:serviceaccount:agent-sandbox-system:agent-sandbox-controller", "--as-group=system:masters",
		"apply", "-f", "test/e2e/sandboxid/unclaimed.yaml")
	sidKubectl(t, "-n", sidInstallNS, "wait", "pod/"+sidNodeClient, "--for=condition=Ready", "--timeout=120s")
	sidKubectl(t, "-n", sidNS, "wait", "pod/"+sidIntruder, "--for=condition=Ready", "--timeout=120s")
	// The stand-in's component certificate attests its node: kube-apiserver
	// filled nodeName from the kubelet's PodCertificateRequest.
	if n := sidJSONPath(t, sidInstallNS, "pod", sidNodeClient, "{.spec.nodeName}"); n != sidNode {
		t.Fatalf("node client on %q", n)
	}

	for _, p := range []string{"id-a", "id-b", "id-noclaim"} {
		sidEventually(t, 5*time.Minute, "pod "+p+" exists", func() bool {
			_, err := sidTry("kubectl", "--context", sidCtx, "-n", sidNS, "get", "pod", p)
			return err == nil
		})
		sidKubectl(t, "-n", sidNS, "wait", "pod/"+p, "--for=condition=Ready", "--timeout=300s")
	}
	aUID := sidJSONPath(t, sidNS, "pod", "id-a", "{.metadata.uid}")
	aSbxUID := sidJSONPath(t, sidNS, "sandboxes.agents.x-k8s.io", "id-a", "{.metadata.uid}")
	aClaimUID := sidJSONPath(t, sidNS, "sandboxclaim", "id-a", "{.metadata.uid}")
	bUID := sidJSONPath(t, sidNS, "pod", "id-b", "{.metadata.uid}")
	if n := sidJSONPath(t, sidNS, "pod", "id-b", "{.spec.nodeName}"); n == sidNode {
		t.Fatalf("id-b is on %s", n)
	}
	noClaimUID := sidJSONPath(t, sidNS, "pod", "id-noclaim", "{.metadata.uid}")

	node := func(namespace, name, uid string) sidResult {
		return sidMint(t, sidInstallNS, sidNodeClient, namespace, name, uid)
	}

	t.Run("cold-claimed Sandbox on the caller's node", func(t *testing.T) {
		sidIssued(t, node(sidNS, "id-a", aUID), "spiffe://boxe.local/ns/"+sidNS+"/sandbox/id-a", aUID, aSbxUID, "id-a", aClaimUID)
	})
	t.Run("Sandbox no claim owns", func(t *testing.T) {
		sidRefused(t, node(sidNS, "id-noclaim", noClaimUID), "FailedPrecondition", "SANDBOX_NOT_CLAIMED", sidNS, "id-noclaim")
	})
	t.Run("Sandbox on the other node", func(t *testing.T) {
		sidRefused(t, node(sidNS, "id-b", bUID), "PermissionDenied", "POD_NOT_ON_CALLER_NODE", sidNS, "id-b")
	})
	t.Run("wrong pod UID", func(t *testing.T) {
		sidRefused(t, node(sidNS, "id-a", "00000000-0000-4000-8000-000000000000"), "Aborted", "POD_UID_MISMATCH", sidNS, "id-a")
	})
	t.Run("no such pod", func(t *testing.T) {
		sidRefused(t, node(sidNS, "id-nope", aUID), "NotFound", "POD_NOT_FOUND", sidNS, "id-nope")
	})
	t.Run("caller is not boxe-node", func(t *testing.T) {
		sidRefused(t, sidMint(t, sidNS, sidIntruder, sidNS, "id-a", aUID), "PermissionDenied", "CALLER_NOT_NODE_AGENT", sidNS, "id-a")
	})

	// The warm pool's Sandbox, unclaimed, then claimed.
	var warm string
	sidEventually(t, 5*time.Minute, "a warm-pool pod is running on "+sidNode, func() bool {
		out, err := sidTry("kubectl", "--context", sidCtx, "-n", sidNS, "get", "pods", "-l", "agents.x-k8s.io/warm-pool-sandbox",
			"--field-selector=status.phase=Running", "-o", "jsonpath={.items[0].metadata.name}")
		warm = strings.TrimSpace(out)
		return err == nil && warm != ""
	})
	warmUID := sidJSONPath(t, sidNS, "pod", warm, "{.metadata.uid}")
	t.Run("unclaimed warm-pool Sandbox", func(t *testing.T) {
		sidRefused(t, node(sidNS, warm, warmUID), "FailedPrecondition", "SANDBOX_NOT_CLAIMED", sidNS, warm)
	})

	sidKubectl(t, append(asBoxeController, "apply", "-f", "test/e2e/sandboxid/claim.yaml")...)
	var claimUID string
	sidEventually(t, 2*time.Minute, "claim id-alice adopts "+warm, func() bool {
		claimUID = sidJSONPath(t, sidNS, "sandboxclaim", "id-alice", "{.metadata.uid}")
		return claimUID != "" && sidJSONPath(t, sidNS, "pod", warm, `{.metadata.labels.agents\.x-k8s\.io/claim-uid}`) == claimUID
	})
	sbxUID := sidJSONPath(t, sidNS, "sandboxes.agents.x-k8s.io", warm, "{.metadata.uid}")
	t.Run("claimed Sandbox on the caller's node", func(t *testing.T) {
		sidIssued(t, node(sidNS, warm, warmUID), "spiffe://boxe.local/ns/"+sidNS+"/sandbox/id-alice", warmUID, sbxUID, "id-alice", claimUID)
	})
}
