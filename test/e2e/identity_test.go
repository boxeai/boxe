//go:build e2e

// End-to-end check for component identity on the kind cluster.
//
// It builds the test peer image, runs three peers in namespace boxe-e2e-compid
// on boxe-control-plane (ordinary pods on sandbox nodes have no network) with
// cert-manager Certificates issued from the component CA intermediate, and
// checks from their logs that A and B authenticate each other by SPIFFE ID and
// that C, under another service account, is refused both as a client and as a
// server.
//
// With BOXE_E2E_ROTATION=1 it deletes peer-a-id and peer-b-id Secrets so
// cert-manager reissues them, and checks that calls succeed with the new
// certificates and no container restarted:
//
//	BOXE_E2E_ROTATION=1 go test -tags e2e ./test/e2e/ -run Identity -count=1 -timeout 10m -v
package e2e

import (
	"bufio"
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
	idCtx = "kind-boxe"
	idNS  = "boxe-e2e-compid"
	idA   = "spiffe://boxe.local/ns/boxe-e2e-compid/sa/peer-a"
	idB   = "spiffe://boxe.local/ns/boxe-e2e-compid/sa/peer-b"
	idC   = "spiffe://boxe.local/ns/boxe-e2e-compid/sa/intruder"
)

// copyComponentIntermediateSecret copies boxe-system/boxe-component-ca-intermediate
// into targetNS so a test Issuer in targetNS can issue component certificates
// chaining to the cluster's component root.
func copyComponentIntermediateSecret(t *testing.T, targetNS string) {
	t.Helper()
	raw := kubectl(t, "-n", "boxe-system", "get", "secret", "boxe-component-ca-intermediate", "-o", "json")
	var obj map[string]any
	if err := json.Unmarshal([]byte(raw), &obj); err != nil {
		t.Fatalf("parsing intermediate Secret: %v", err)
	}
	meta, _ := obj["metadata"].(map[string]any)
	obj["metadata"] = map[string]any{
		"name":      meta["name"],
		"namespace": targetNS,
	}
	out, err := json.Marshal(obj)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("kubectl", "--context", idCtx, "apply", "-f", "-")
	cmd.Dir = repoRoot(t)
	cmd.Stdin = strings.NewReader(string(out))
	if combined, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("copying intermediate Secret to %s: %v\n%s", targetNS, err, combined)
	}
}

func repoRoot(t *testing.T) string {
	t.Helper()
	out, err := exec.Command("git", "rev-parse", "--show-toplevel").Output()
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(out))
}

func run(t *testing.T, name string, args ...string) string {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Dir = repoRoot(t)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
	}
	return string(out)
}

func kubectl(t *testing.T, args ...string) string {
	t.Helper()
	return run(t, "kubectl", append([]string{"--context", idCtx}, args...)...)
}

type event struct {
	Event        string `json:"event"`
	Time         string `json:"time"`
	ID           string `json:"id"`
	Serial       string `json:"serial"`
	Target       string `json:"target"`
	PeerID       string `json:"peer_id"`
	PeerSerial   string `json:"peer_serial"`
	MySerial     string `json:"my_serial"`
	ClientID     string `json:"client_id"`
	ClientSerial string `json:"client_serial"`
	ClientNode   string `json:"client_node"`
	ClientNodeID string `json:"client_node_uid"`
	Err          string `json:"err"`
}

func logs(t *testing.T, deploy string) []event {
	t.Helper()
	out := kubectl(t, "-n", idNS, "logs", "deploy/"+deploy, "--tail=-1")
	var evs []event
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		var e event
		if json.Unmarshal(sc.Bytes(), &e) == nil && e.Event != "" {
			evs = append(evs, e)
		}
	}
	return evs
}

func has(evs []event, f func(event) bool) bool {
	for _, e := range evs {
		if f(e) {
			return true
		}
	}
	return false
}

// eventually polls cond until it holds or timeout passes.
func idEventually(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out after %s waiting for: %s", timeout, what)
		}
		time.Sleep(5 * time.Second)
	}
	t.Logf("ok: %s", what)
}

// Isolated: its Sandbox is refused at admission, so it holds no Kata memory.
func TestComponentIdentity(t *testing.T) {
	root := repoRoot(t)
	rotation := os.Getenv("BOXE_E2E_ROTATION") == "1"
	parallelSuite(t, 0, idNS)

	// Build and load the peer image.
	bin := t.TempDir()
	build := exec.Command("go", "build", "-o", filepath.Join(bin, "e2e-peer"), "./test/e2e/identity/peer")
	build.Dir = root
	build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+runtime.GOARCH)
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building peer: %v\n%s", err, out)
	}
	run(t, "bash", "-c", fmt.Sprintf(`set -e; eval "$(hack/env.sh)"
docker build -q --build-arg CMD=e2e-peer -t boxe/e2e-peer:dev -f Dockerfile %s >/dev/null
hack/image-push.sh boxe/e2e-peer:dev`, bin))

	t.Cleanup(func() {
		if os.Getenv("BOXE_E2E_KEEP") == "" {
			kubectl(t, "delete", "namespace", idNS, "--wait=false")
		}
	})
	kubectl(t, "apply", "-f", filepath.Join(root, "test/e2e/identity/manifest.yaml"))
	copyComponentIntermediateSecret(t, idNS)
	for _, d := range []string{"peer-a", "peer-b", "peer-c"} {
		kubectl(t, "-n", idNS, "rollout", "status", "deploy/"+d, "--timeout=120s")
	}

	// A and B authenticate each other.
	idEventually(t, 90*time.Second, "A calls B and sees B's ID", func() bool {
		return has(logs(t, "peer-a"), func(e event) bool { return e.Event == "call_ok" && e.PeerID == idB })
	})
	idEventually(t, 90*time.Second, "B calls A and sees A's ID", func() bool {
		return has(logs(t, "peer-b"), func(e event) bool { return e.Event == "call_ok" && e.PeerID == idA })
	})
	idEventually(t, 30*time.Second, "A served B and B served A, each seeing the other's ID", func() bool {
		return has(logs(t, "peer-a"), func(e event) bool { return e.Event == "served" && e.ClientID == idB }) &&
			has(logs(t, "peer-b"), func(e event) bool { return e.Event == "served" && e.ClientID == idA })
	})

	// A Sandbox's pod with a projected podCertificate volume is refused at
	// admission (boxe-sandbox-pod, defense in depth).
	sbx, err := os.ReadFile(filepath.Join(root, "test/e2e/identity/sandbox.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	uid := e2eEnsureManualSandbox(t, idNS, "wants-component-cert")
	owned := paSandboxPod(t, string(sbx), uid)
	if out, err := paDryRun(owned); err == nil ||
		!strings.Contains(out, paDenied) || !strings.Contains(out, "may not have a projected podCertificate volume") {
		t.Fatalf("the Sandbox's pod with a podCertificate volume was not refused at admission: %v\n%s", err, out)
	}
	if out, err := g4Kubectl(owned, append(asBoxeController, "create", "-f", "-")...); err == nil ||
		!strings.Contains(out, paDenied) || !strings.Contains(out, "may not have a projected podCertificate volume") {
		t.Fatalf("live create of wants-component-cert was not refused at admission: %v\n%s", err, out)
	}

	// C, another service account, is refused as a client by A and B...
	idEventually(t, 60*time.Second, "C's calls to A and B fail", func() bool {
		c := logs(t, "peer-c")
		return has(c, func(e event) bool { return e.Event == "call_failed" && strings.HasPrefix(e.Target, "peer-a") }) &&
			has(c, func(e event) bool { return e.Event == "call_failed" && strings.HasPrefix(e.Target, "peer-b") })
	})
	idEventually(t, 30*time.Second, "A and B log refusing C's handshake", func() bool {
		refusedC := func(e event) bool { return e.Event == "refused" && strings.Contains(e.Err, idC) }
		return has(logs(t, "peer-a"), refusedC) && has(logs(t, "peer-b"), refusedC)
	})
	// ...and as a server by A, which dials C's address expecting B.
	idEventually(t, 30*time.Second, "A refuses C answering in place of B", func() bool {
		return has(logs(t, "peer-a"), func(e event) bool {
			return e.Event == "call_failed" && strings.HasPrefix(e.Target, "peer-c") && strings.Contains(e.Err, idC+" is not authorized")
		})
	})
	for _, d := range []string{"peer-a", "peer-b", "peer-c"} {
		for _, e := range logs(t, d) {
			if e.Event == "call_ok" && e.PeerID == idC {
				t.Errorf("%s: call to C succeeded: %+v", d, e)
			}
			if e.Event == "served" && e.ClientID == idC && d != "peer-c" {
				t.Errorf("%s served C: %+v", d, e)
			}
		}
	}

	if !rotation {
		t.Log("rotation check skipped; set BOXE_E2E_ROTATION=1")
		return
	}

	firstSerial := map[string]string{}
	for _, d := range []string{"peer-a", "peer-b"} {
		for _, e := range logs(t, d) {
			if e.Event == "rotated" {
				firstSerial[d] = e.Serial
				break
			}
		}
	}
	t.Logf("initial serials: %v; deleting Secrets so cert-manager reissues them", firstSerial)
	kubectl(t, "-n", idNS, "delete", "secret", "peer-a-id", "peer-b-id")
	newSerial := map[string]string{}
	idEventually(t, 3*time.Minute, "A and B load a new certificate without restarting", func() bool {
		for _, d := range []string{"peer-a", "peer-b"} {
			for _, e := range logs(t, d) {
				if e.Event == "rotated" && e.Serial != firstSerial[d] {
					newSerial[d] = e.Serial
				}
			}
		}
		return newSerial["peer-a"] != "" && newSerial["peer-b"] != ""
	})
	t.Logf("rotated serials: %v", newSerial)
	idEventually(t, 60*time.Second, "A and B authenticate each other with the rotated certificates", func() bool {
		a, b := logs(t, "peer-a"), logs(t, "peer-b")
		return has(a, func(e event) bool {
			return e.Event == "call_ok" && e.PeerID == idB && e.MySerial == newSerial["peer-a"] && e.PeerSerial == newSerial["peer-b"]
		}) && has(b, func(e event) bool {
			return e.Event == "call_ok" && e.PeerID == idA && e.MySerial == newSerial["peer-b"] && e.PeerSerial == newSerial["peer-a"]
		})
	})
	restarts := kubectl(t, "-n", idNS, "get", "pods", "-o", "jsonpath={range .items[*]}{.metadata.name}={.status.containerStatuses[0].restartCount} {end}")
	for _, f := range strings.Fields(restarts) {
		if !strings.HasSuffix(f, "=0") {
			t.Errorf("container restarted: %s", f)
		}
	}
	t.Logf("restart counts: %s", restarts)
}
