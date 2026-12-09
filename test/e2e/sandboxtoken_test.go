//go:build e2e

// End-to-end: MintSandboxToken and the issuer on the kind cluster.
//
// It needs boxe-podcert and boxe-identity deployed (make deploy). It builds the test client
// (test/e2e/sandboxtoken/client) and runs it on boxe-control-plane:
//
//   - as boxe-egress (an allowed minter), which gets tokens for a Sandbox
//     a claim created cold and one a claim adopted from a warm pool, and
//     validates each with github.com/coreos/go-oidc from the issuer URL
//     https://boxe-identity-issuer.boxe-system.svc alone, trusting only the
//     published component bundle (the component CA issues the issuer's
//     serving certificate); and is refused for an
//     unclaimed warm-pool Sandbox, for an agent-sandbox Sandbox with no
//     claim at all, for a stale UID after the Sandbox is deleted and
//     re-created, for a Sandbox that does not exist, and for lifetimes
//     outside 5 to 60 minutes;
//   - as boxe-node and as an unrelated service account, both refused as not
//     a token minter.
//
// Sandboxes live in namespace boxe-e2e-token, deleted afterwards
// (BOXE_E2E_KEEP=1 keeps it).
//
//	go test -tags e2e ./test/e2e/ -run SandboxToken -count=1 -v
package e2e

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	stkCtx       = "kind-boxe"
	stkNS        = "boxe-e2e-token"
	stkInstallNS = "boxe-system"
	stkEgress    = "boxe-e2e-token-egress"
	stkNodeAgent = "boxe-e2e-token-node"
	stkIntruder  = "intruder"
	stkIssuer    = "https://boxe-identity-issuer.boxe-system.svc"
	stkAudience  = "sts.amazonaws.com"
)

var stkRoot = func() string {
	_, f, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(f), "..", "..")
}()

func stkTry(name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	cmd.Dir = stkRoot
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func stkRun(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := stkTry(name, args...)
	if err != nil {
		t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
	}
	return out
}

func stkKubectl(t *testing.T, args ...string) string {
	t.Helper()
	return stkRun(t, "kubectl", append([]string{"--context", stkCtx}, args...)...)
}

func stkJSONPath(namespace, kind, name, path string) string {
	out, _ := stkTry("kubectl", "--context", stkCtx, "-n", namespace, "get", kind, name, "-o", "jsonpath="+path)
	return strings.TrimSpace(out)
}

func stkEventually(t *testing.T, timeout time.Duration, what string, cond func() bool) {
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

// stkResult is the JSON line test/e2e/sandboxtoken/client prints.
type stkResult struct {
	OK           bool              `json:"ok"`
	Code         string            `json:"code"`
	Reason       string            `json:"reason"`
	Domain       string            `json:"domain"`
	Metadata     map[string]string `json:"metadata"`
	Details      int               `json:"details"`
	Message      string            `json:"message"`
	SPIFFEID     string            `json:"spiffe_id"`
	SandboxUID   string            `json:"sandbox_uid"`
	KeyID        string            `json:"kid"`
	OIDCVerified bool              `json:"oidc_verified"`
	OIDCError    string            `json:"oidc_error"`
	Header       map[string]any    `json:"header"`
	Claims       struct {
		Iss     string `json:"iss"`
		Sub     string `json:"sub"`
		Aud     string `json:"aud"`
		Sandbox struct {
			Namespace   string `json:"namespace"`
			SandboxName string `json:"sandboxName"`
			SandboxUID  string `json:"sandboxUID"`
			ClaimName   string `json:"claimName"`
			ClaimUID    string `json:"claimUID"`
		} `json:"sandbox.boxe.dev"`
	} `json:"claims"`
	Lifetime int64 `json:"lifetime"`
}

func stkMint(t *testing.T, clientNS, clientPod, name, uid string, expiration int) stkResult {
	t.Helper()
	out := stkKubectl(t, "-n", clientNS, "exec", clientPod, "--", "/app", "call",
		"--namespace="+stkNS, "--sandbox-name="+name, "--sandbox-uid="+uid,
		"--audience="+stkAudience, "--expiration="+strconv.Itoa(expiration))
	var r stkResult
	if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &r); err != nil {
		t.Fatalf("client output %q: %v", out, err)
	}
	t.Logf("%s/%s -> %s/%s: ok=%v code=%s reason=%s spiffe=%s kid=%s oidc=%v %s", clientNS, clientPod, stkNS, name,
		r.OK, r.Code, r.Reason, r.SPIFFEID, r.KeyID, r.OIDCVerified, r.OIDCError)
	return r
}

func stkRefused(t *testing.T, r stkResult, code, reason, name string) {
	t.Helper()
	if r.OK {
		t.Fatalf("minted, want %s/%s", code, reason)
	}
	if r.Code != code || r.Reason != reason || r.Domain != "identity.boxe.dev" || r.Details != 1 {
		t.Fatalf("refused with %s/%s (domain %q, %d details), want %s/%s", r.Code, r.Reason, r.Domain, r.Details, code, reason)
	}
	if len(r.Metadata) != 2 || r.Metadata["namespace"] != stkNS || r.Metadata["sandbox_name"] != name {
		t.Fatalf("ErrorInfo metadata %v", r.Metadata)
	}
}

func stkIssued(t *testing.T, r stkResult, spiffeID, name, uid, claimName, claimUID string, lifetime int64) {
	t.Helper()
	if !r.OK || !r.OIDCVerified {
		t.Fatalf("not minted and validated by go-oidc: %+v", r)
	}
	if r.Header["alg"] != "RS256" || r.Header["typ"] != "JWT" || r.Header["kid"] != r.KeyID || r.KeyID == "" {
		t.Fatalf("header %v (kid %s)", r.Header, r.KeyID)
	}
	c := r.Claims
	if c.Iss != stkIssuer || c.Sub != spiffeID || c.Aud != stkAudience || r.Lifetime != lifetime || r.SPIFFEID != spiffeID {
		t.Fatalf("claims %+v lifetime %d", c, r.Lifetime)
	}
	if c.Sandbox.Namespace != stkNS || c.Sandbox.SandboxName != name || c.Sandbox.SandboxUID != uid || r.SandboxUID != uid ||
		c.Sandbox.ClaimName != claimName || c.Sandbox.ClaimUID != claimUID {
		t.Fatalf("Sandbox claim %+v, want %s/%s claim %s/%s", c.Sandbox, name, uid, claimName, claimUID)
	}
}

// Isolated: its own namespace; its test clients are its own pods.
func TestSandboxToken(t *testing.T) {
	parallelSuite(t, guestMiB(3, 256), stkNS)
	bin := t.TempDir()
	build := exec.Command("go", "build", "-o", filepath.Join(bin, "e2e-token"), "./test/e2e/sandboxtoken/client")
	build.Dir = stkRoot
	build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+runtime.GOARCH)
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building client: %v\n%s", err, out)
	}
	stkRun(t, "bash", "-c", fmt.Sprintf(`set -e; eval "$(hack/env.sh)"
docker build -q --build-arg CMD=e2e-token -t boxe/e2e-token:dev -f Dockerfile %s >/dev/null
hack/image-push.sh boxe/e2e-token:dev`, bin))

	stkKubectl(t, "-n", stkInstallNS, "rollout", "status", "deploy/boxe-podcert", "--timeout=60s")
	stkKubectl(t, "-n", stkInstallNS, "rollout", "status", "deploy/boxe-identity", "--timeout=60s")
	// The component root, which the issuer's serving certificate chains
	// to, is published for relying parties.
	stkEventually(t, time.Minute, "ClusterTrustBundle boxe.dev:component-identity:primary is published", func() bool {
		out, err := stkTry("kubectl", "--context", stkCtx, "get", "clustertrustbundle", "boxe.dev:component-identity:primary", "-o", "jsonpath={.spec.signerName}")
		return err == nil && out == "boxe.dev/component-identity"
	})

	t.Cleanup(func() {
		if os.Getenv("BOXE_E2E_KEEP") != "" {
			return
		}
		_, _ = stkTry("kubectl", "--context", stkCtx, "-n", stkInstallNS, "delete", "pod", stkEgress, stkNodeAgent, "--ignore-not-found", "--wait=false")
		_, _ = stkTry("kubectl", "--context", stkCtx, "delete", "namespace", stkNS, "--ignore-not-found", "--wait=false")
	})
	stkKubectl(t, "apply", "-f", "test/e2e/sandboxtoken/clients.yaml")
	stkKubectl(t, append(asBoxeController, "apply", "-f", "test/e2e/sandboxtoken/cold.yaml", "-f", "test/e2e/sandboxtoken/pool.yaml")...)
	// Only agent-sandbox's controller may create an agent-sandbox Sandbox;
	// the test stands in for it to make one with no claim.
	stkKubectl(t, "apply", "--as=system:serviceaccount:agent-sandbox-system:agent-sandbox-controller", "--as-group=system:masters",
		"-f", "test/e2e/sandboxtoken/orphan.yaml")
	for _, p := range []string{stkEgress, stkNodeAgent} {
		stkKubectl(t, "-n", stkInstallNS, "wait", "pod/"+p, "--for=condition=Ready", "--timeout=120s")
	}
	stkKubectl(t, "-n", stkNS, "wait", "pod/"+stkIntruder, "--for=condition=Ready", "--timeout=120s")

	running := func(pod string) bool { return stkJSONPath(stkNS, "pod", pod, "{.status.phase}") == "Running" }
	stkEventually(t, 5*time.Minute, "pod tok-cold is running", func() bool { return running("tok-cold") })
	coldUID := stkJSONPath(stkNS, "sandboxes.agents.x-k8s.io", "tok-cold", "{.metadata.uid}")
	coldClaimUID := stkJSONPath(stkNS, "sandboxclaim", "tok-cold", "{.metadata.uid}")
	coldID := "spiffe://boxe.local/ns/" + stkNS + "/sandbox/tok-cold"

	egress := func(name, uid string, secs int) stkResult {
		return stkMint(t, stkInstallNS, stkEgress, name, uid, secs)
	}

	t.Run("egress gateway mints for a claimed Sandbox; go-oidc validates from the issuer URL", func(t *testing.T) {
		stkIssued(t, egress("tok-cold", coldUID, 900), coldID, "tok-cold", coldUID, "tok-cold", coldClaimUID, 900)
	})
	t.Run("lifetimes 5 and 60 minutes", func(t *testing.T) {
		stkIssued(t, egress("tok-cold", coldUID, 300), coldID, "tok-cold", coldUID, "tok-cold", coldClaimUID, 300)
		stkIssued(t, egress("tok-cold", coldUID, 3600), coldID, "tok-cold", coldUID, "tok-cold", coldClaimUID, 3600)
	})
	t.Run("lifetimes outside 5 to 60 minutes", func(t *testing.T) {
		stkRefused(t, egress("tok-cold", coldUID, 299), "InvalidArgument", "REQUEST_INVALID", "tok-cold")
		stkRefused(t, egress("tok-cold", coldUID, 3601), "InvalidArgument", "REQUEST_INVALID", "tok-cold")
	})
	t.Run("non-minter component may not mint", func(t *testing.T) {
		stkRefused(t, stkMint(t, stkInstallNS, stkNodeAgent, "tok-cold", coldUID, 900), "PermissionDenied", "CALLER_NOT_TOKEN_MINTER", "tok-cold")
	})
	t.Run("another service account may not mint", func(t *testing.T) {
		stkRefused(t, stkMint(t, stkNS, stkIntruder, "tok-cold", coldUID, 900), "PermissionDenied", "CALLER_NOT_TOKEN_MINTER", "tok-cold")
	})
	t.Run("no such Sandbox", func(t *testing.T) {
		stkRefused(t, egress("tok-nope", coldUID, 900), "NotFound", "SANDBOX_NOT_FOUND", "tok-nope")
	})
	// An agent-sandbox Sandbox with no claim has no identity: fail closed.
	stkEventually(t, 5*time.Minute, "pod tok-orphan is running", func() bool { return running("tok-orphan") })
	t.Run("Sandbox without a claim", func(t *testing.T) {
		orphanUID := stkJSONPath(stkNS, "sandboxes.agents.x-k8s.io", "tok-orphan", "{.metadata.uid}")
		stkRefused(t, egress("tok-orphan", orphanUID, 900), "FailedPrecondition", "SANDBOX_NOT_CLAIMED", "tok-orphan")
	})

	// The warm pool's Sandbox, unclaimed, then claimed.
	var warm string
	stkEventually(t, 5*time.Minute, "a warm-pool pod is running", func() bool {
		out, err := stkTry("kubectl", "--context", stkCtx, "-n", stkNS, "get", "pods", "-l", "agents.x-k8s.io/warm-pool-sandbox",
			"--field-selector=status.phase=Running", "-o", "jsonpath={.items[0].metadata.name}")
		warm = strings.TrimSpace(out)
		return err == nil && warm != ""
	})
	warmUID := stkJSONPath(stkNS, "sandboxes.agents.x-k8s.io", warm, "{.metadata.uid}")
	t.Run("unclaimed warm-pool Sandbox", func(t *testing.T) {
		stkRefused(t, egress(warm, warmUID, 900), "FailedPrecondition", "SANDBOX_NOT_CLAIMED", warm)
	})
	stkKubectl(t, append(asBoxeController, "apply", "-f", "test/e2e/sandboxtoken/claim.yaml")...)
	var claimUID string
	stkEventually(t, 2*time.Minute, "claim tok-alice adopts "+warm, func() bool {
		claimUID = stkJSONPath(stkNS, "sandboxclaim", "tok-alice", "{.metadata.uid}")
		return claimUID != "" && stkJSONPath(stkNS, "pod", warm, `{.metadata.labels.agents\.x-k8s\.io/claim-uid}`) == claimUID
	})
	t.Run("claimed Sandbox", func(t *testing.T) {
		stkIssued(t, egress(warm, warmUID, 900), "spiffe://boxe.local/ns/"+stkNS+"/sandbox/tok-alice", warm, warmUID, "tok-alice", claimUID, 900)
	})

	// Delete and re-create claim tok-cold, and so its Sandbox: same name and
	// SPIFFE ID, new UIDs. The old UID is never minted for again.
	stkKubectl(t, "-n", stkNS, "delete", "sandboxclaim", "tok-cold", "--wait=true", "--timeout=120s")
	stkEventually(t, 2*time.Minute, "Sandbox tok-cold is gone", func() bool {
		return stkJSONPath(stkNS, "sandboxes.agents.x-k8s.io", "tok-cold", "{.metadata.uid}") != coldUID
	})
	t.Run("deleted Sandbox", func(t *testing.T) {
		stkRefused(t, egress("tok-cold", coldUID, 900), "NotFound", "SANDBOX_NOT_FOUND", "tok-cold")
	})
	stkKubectl(t, append(asBoxeController, "apply", "-f", "test/e2e/sandboxtoken/cold.yaml")...)
	var newUID string
	stkEventually(t, 2*time.Minute, "tok-cold is re-created with a new UID", func() bool {
		newUID = stkJSONPath(stkNS, "sandboxes.agents.x-k8s.io", "tok-cold", "{.metadata.uid}")
		return newUID != "" && newUID != coldUID
	})
	newClaimUID := stkJSONPath(stkNS, "sandboxclaim", "tok-cold", "{.metadata.uid}")
	t.Run("re-created Sandbox: the old UID is refused", func(t *testing.T) {
		stkRefused(t, egress("tok-cold", coldUID, 900), "Aborted", "SANDBOX_UID_MISMATCH", "tok-cold")
	})
	t.Run("re-created Sandbox: refused until its pod runs, then minted for its new UID", func(t *testing.T) {
		sawNotRunning := false
		stkEventually(t, 5*time.Minute, "a token for the new tok-cold", func() bool {
			r := egress("tok-cold", newUID, 900)
			if r.OK {
				stkIssued(t, r, coldID, "tok-cold", newUID, "tok-cold", newClaimUID, 900)
				return true
			}
			switch r.Reason {
			case "POD_NOT_RUNNING", "POD_NOT_FOUND", "SANDBOX_NOT_FOUND", "SANDBOX_NOT_CLAIMED":
				sawNotRunning = sawNotRunning || r.Reason == "POD_NOT_RUNNING"
				return false
			}
			t.Fatalf("unexpected refusal %s/%s", r.Code, r.Reason)
			return false
		})
		t.Logf("saw POD_NOT_RUNNING before the pod ran: %v", sawNotRunning)
	})
}
