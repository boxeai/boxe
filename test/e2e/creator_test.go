//go:build e2e

// End-to-end: creator stamping (docs/dev/contracts/creator-stamp.md) on the
// kind cluster, with users impersonated by kubectl --as and a service
// account standing in for a controller that acts for users.
//
// It needs deploy/charts/boxe/templates/boxe-creator.yaml applied (make deploy does it) and
// agent-sandbox installed. It shows:
//
//   - a claim made by alice records alice, on the claim and, after
//     adoption, on the Sandbox's pod template and its pod (also after
//     suspend and resume); an unclaimed warm-pool pod records nobody;
//   - a claim by bob against an empty warm pool (replicas 0) is served by a
//     Sandbox the controller makes for it: its pod template and pod
//     record bob, its own metadata nobody;
//   - a claim or Sandbox that names anyone but its requester is refused;
//   - every update that alters or removes the stamp, on the claim, the
//     Sandbox or the pod, is refused, cluster-admin included, while other
//     updates pass;
//   - a stamp cannot be planted on a pod or in a SandboxTemplate;
//   - a Sandbox created directly by carol records carol;
//   - a controller (service account portal) impersonating alice or carol
//     records alice or carol, for a claim and for a direct Sandbox; without
//     impersonation it records itself and cannot name alice; it cannot
//     impersonate someone RBAC does not let it.
//
// Objects live in namespace boxe-e2e-creator, deleted afterwards
// (BOXE_E2E_KEEP=1 keeps it).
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

func crClaim(name, metaCreator, podCreator string) string {
	return crClaimFrom("cr-warm", name, metaCreator, podCreator)
}

// crClaimFrom is crClaim against warm pool pool.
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

func crSandbox(name, metaCreator, podCreator string) string {
	s := fmt.Sprintf("apiVersion: agents.x-k8s.io/v1beta1\nkind: Sandbox\nmetadata:\n  name: %s\n", name)
	if metaCreator != "" {
		s += fmt.Sprintf("  annotations: {%s: %q}\n", crKey, metaCreator)
	}
	s += "spec:\n  podTemplate:\n"
	if podCreator != "" {
		s += fmt.Sprintf("    metadata: {annotations: {%s: %q}}\n", crKey, podCreator)
	}
	s += `    spec:
      runtimeClassName: kata-qemu
      automountServiceAccountToken: false
      tolerations: [{key: boxe.dev/sandbox-node, operator: Exists}]
      terminationGracePeriodSeconds: 0
      containers:
      - {name: main, image: python:3.13-alpine, command: [sleep, "3600"], resources: {limits: {memory: 256Mi}}}
`
	return s
}

// crClaimStamps returns the claim's two stamps.
func crClaimStamps(t *testing.T, name string) (meta, pod string) {
	t.Helper()
	return crGet(t, "sandboxclaim", name, "{.metadata.annotations."+crJSONKey+"}"),
		crGet(t, "sandboxclaim", name, "{.spec.additionalPodMetadata.annotations."+crJSONKey+"}")
}

// crSandboxStamps returns the Sandbox's stamp, its pod template's, and its
// pod's.
func crSandboxStamps(t *testing.T, name string) (meta, tmpl, pod string) {
	t.Helper()
	return crGet(t, "sandboxes.agents.x-k8s.io", name, "{.metadata.annotations."+crJSONKey+"}"),
		crGet(t, "sandboxes.agents.x-k8s.io", name, "{.spec.podTemplate.metadata.annotations."+crJSONKey+"}"),
		crGet(t, "pod", name, "{.metadata.annotations."+crJSONKey+"}")
}

// crAdopted waits for claim to adopt a Sandbox whose pod exists and carries
// the claim's UID, and returns the Sandbox's name.
func crAdopted(t *testing.T, claim string) string {
	t.Helper()
	var sbx string
	crEventually(t, 5*time.Minute, "claim "+claim+" adopts a Sandbox with a pod", func() bool {
		uid := crGet(t, "sandboxclaim", claim, "{.metadata.uid}")
		sbx = crGet(t, "sandboxclaim", claim, "{.status.sandbox.name}")
		if sbx == "" {
			return false
		}
		out, err := crAs(crAdmin, "", "get", "pod", sbx, "-o", `jsonpath={.metadata.labels.agents\.x-k8s\.io/claim-uid}`)
		return err == nil && out == uid
	})
	return sbx
}

func crPodExists(t *testing.T, name string) {
	t.Helper()
	crEventually(t, 5*time.Minute, "pod "+name+" exists", func() bool {
		_, err := crAs(crAdmin, "", "get", "pod", name)
		return err == nil
	})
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

// Isolated: its own namespace, warm pools and a ClusterRole of its own.
func TestCreatorStamp(t *testing.T) {
	parallelSuite(t, guestMiB(5, 256), crNS)
	// The policies are installed and fail closed.
	for _, p := range []string{"boxe-creator-claim", "boxe-creator-sandbox", "boxe-creator-template", "boxe-creator-pod"} {
		if fp := crGet(t, "validatingadmissionpolicy", p, "{.spec.failurePolicy}"); fp != "Fail" {
			t.Fatalf("ValidatingAdmissionPolicy %s failurePolicy %q", p, fp)
		}
	}
	for _, p := range []string{"boxe-creator-stamp-claim", "boxe-creator-stamp-sandbox"} {
		if fp := crGet(t, "mutatingadmissionpolicy", p, "{.spec.failurePolicy}"); fp != "Fail" {
			t.Fatalf("MutatingAdmissionPolicy %s failurePolicy %q", p, fp)
		}
	}

	t.Cleanup(func() {
		if os.Getenv("BOXE_E2E_KEEP") != "" {
			return
		}
		_, _ = crRun("", "--context", crCtx, "delete", "namespace", crNS, "--ignore-not-found", "--wait=false")
		_, _ = crRun("", "--context", crCtx, "delete", "clusterrolebinding,clusterrole", "boxe-e2e-creator-portal", "--ignore-not-found")
	})
	e2eCreateTeamNS(t, crNS)
	if out, err := crRun("", "--context", crCtx, "apply", "-f", "test/e2e/creator/objects.yaml"); err != nil {
		t.Fatalf("apply: %v\n%s", err, out)
	}
	crEventually(t, time.Minute, "service account portal exists", func() bool {
		_, err := crAs(crAdmin, "", "get", "serviceaccount", "portal")
		return err == nil
	})

	// An unclaimed warm-pool Sandbox has no creator anywhere.
	var warm string
	crEventually(t, 5*time.Minute, "a warm-pool pod exists", func() bool {
		out, err := crAs(crAdmin, "", "get", "pods", "-l", "agents.x-k8s.io/warm-pool-sandbox", "-o", "jsonpath={.items[0].metadata.name}")
		warm = strings.TrimSpace(out)
		return err == nil && warm != ""
	})
	t.Run("unclaimed warm-pool Sandbox records nobody", func(t *testing.T) {
		if m, tm, p := crSandboxStamps(t, warm); m != "" || tm != "" || p != "" {
			t.Fatalf("warm Sandbox %s stamps %q %q %q", warm, m, tm, p)
		}
	})

	var aliceSbx string
	t.Run("claim by alice records alice", func(t *testing.T) {
		crMust(t, "alice", crClaim("cr-alice", "", ""), "create", "-f", "-")
		if m, p := crClaimStamps(t, "cr-alice"); m != "alice" || p != "alice" {
			t.Fatalf("claim stamps %q %q, want alice", m, p)
		}
		aliceSbx = crAdopted(t, "cr-alice")
		// The Sandbox object's own metadata is not stamped for a claimed
		// Sandbox (the controller cannot set it); its pod template and pod are.
		if m, tm, p := crSandboxStamps(t, aliceSbx); m != "" || tm != "alice" || p != "alice" {
			t.Fatalf("Sandbox %s stamps meta %q template %q pod %q, want \"\", alice, alice", aliceSbx, m, tm, p)
		}
	})
	if aliceSbx == "" {
		t.Fatal("no adopted Sandbox for alice")
	}

	// With no warm Sandbox free, the controller serves the claim with a
	// Sandbox it makes at claim time, stamped on the pod template only.
	t.Run("claim against an empty warm pool records bob on the pod only", func(t *testing.T) {
		if r := crGet(t, "sandboxwarmpool", "cr-empty", "{.spec.replicas}"); r != "0" {
			t.Fatalf("cr-empty replicas %q, want 0", r)
		}
		before := crMust(t, crAdmin, "", "get", "sandboxes.agents.x-k8s.io", "-o", `jsonpath={range .items[*]}{.metadata.name}{" "}{end}`)
		crMust(t, "bob", crClaimFrom("cr-empty", "cr-bob-empty", "", ""), "create", "-f", "-")
		if m, p := crClaimStamps(t, "cr-bob-empty"); m != "bob" || p != "bob" {
			t.Fatalf("claim stamps %q %q, want bob", m, p)
		}
		sbx := crAdopted(t, "cr-bob-empty")
		if strings.Contains(" "+before, " "+sbx+" ") {
			t.Fatalf("Sandbox %s existed before the claim (Sandboxes then: %s)", sbx, before)
		}
		if m, tm, p := crSandboxStamps(t, sbx); m != "" || tm != "bob" || p != "bob" {
			t.Fatalf("Sandbox %s stamps meta %q template %q pod %q, want \"\", bob, bob", sbx, m, tm, p)
		}
		// What the controller did, for the finding: owners and creation
		// times of the claim, the Sandbox and its pod.
		owners := `{range .metadata.ownerReferences[*]}{.kind}/{.name}(controller={.controller}) {end}`
		for _, o := range [][2]string{{"sandboxclaim", "cr-bob-empty"}, {"sandboxes.agents.x-k8s.io", sbx}, {"pod", sbx}} {
			t.Logf("%s %s: created %s, owners [%s], labels %s", o[0], o[1],
				crGet(t, o[0], o[1], "{.metadata.creationTimestamp}"), strings.TrimSpace(crGet(t, o[0], o[1], owners)),
				crGet(t, o[0], o[1], "{.metadata.labels}"))
		}
		if r := crGet(t, "sandboxwarmpool", "cr-empty", "{.status.replicas}"); r != "" && r != "0" {
			t.Logf("cr-empty status.replicas %q", r)
		}
	})

	t.Run("claim stating its requester is accepted", func(t *testing.T) {
		crMust(t, "bob", crClaim("cr-bob", "bob", "bob"), "create", "-f", "-", "--dry-run=server")
	})
	t.Run("claim naming someone else is refused", func(t *testing.T) {
		out, err := crAs("alice", crClaim("cr-forged-meta", "bob", ""), "create", "-f", "-")
		crRefused(t, "boxe-creator-claim", out, err)
		out, err = crAs("alice", crClaim("cr-forged-pod", "", "bob"), "create", "-f", "-")
		crRefused(t, "boxe-creator-claim", out, err)
		out, err = crAs("alice", crClaim("cr-forged-both", "bob", "bob"), "create", "-f", "-")
		crRefused(t, "boxe-creator-claim", out, err)
	})

	t.Run("update that alters the claim's stamp is refused", func(t *testing.T) {
		out, err := crAs("alice", "", "annotate", "sandboxclaim", "cr-alice", crKey+"=bob", "--overwrite")
		crRefused(t, "boxe-creator-claim", out, err)
		out, err = crAs("alice", "", "patch", "sandboxclaim", "cr-alice", "--type=merge",
			"-p", `{"spec":{"additionalPodMetadata":{"annotations":{"boxe.dev/creator":"bob"}}}}`)
		crRefused(t, "boxe-creator-claim", out, err)
		out, err = crAs(crAdmin, "", "annotate", "sandboxclaim", "cr-alice", crKey+"-")
		crRefused(t, "boxe-creator-claim", out, err)
		out, err = crAs(crAdmin, "", "patch", "sandboxclaim", "cr-alice", "--type=json",
			"-p", `[{"op":"remove","path":"/spec/additionalPodMetadata/annotations/boxe.dev~1creator"}]`)
		crRefused(t, "boxe-creator-claim", out, err)
		// An update that leaves the stamp alone passes.
		crMust(t, "alice", "", "label", "sandboxclaim", "cr-alice", "e2e=unrelated")
		if m, p := crClaimStamps(t, "cr-alice"); m != "alice" || p != "alice" {
			t.Fatalf("claim stamps %q %q after refused updates", m, p)
		}
	})

	t.Run("update that alters the Sandbox's or pod's stamp is refused", func(t *testing.T) {
		out, err := crAs("alice", "", "annotate", "pod", aliceSbx, crKey+"=bob", "--overwrite")
		crRefused(t, "boxe-creator-pod", out, err)
		out, err = crAs(crAdmin, "", "annotate", "pod", aliceSbx, crKey+"-")
		crRefused(t, "boxe-creator-pod", out, err)
		out, err = crAs(crAdmin, "", "patch", "sandboxes.agents.x-k8s.io", aliceSbx, "--type=merge",
			"-p", `{"spec":{"podTemplate":{"metadata":{"annotations":{"boxe.dev/creator":"bob"}}}}}`)
		crRefused(t, "boxe-creator-sandbox", out, err)
		out, err = crAs(crAdmin, "", "annotate", "sandboxes.agents.x-k8s.io", aliceSbx, crKey+"=alice")
		crRefused(t, "boxe-creator-sandbox", out, err)
		crMust(t, "alice", "", "annotate", "pod", aliceSbx, "e2e=unrelated")
		if _, tm, p := crSandboxStamps(t, aliceSbx); tm != "alice" || p != "alice" {
			t.Fatalf("Sandbox %s stamps %q %q after refused updates", aliceSbx, tm, p)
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
		out, err = crAs(crAdmin, "", "patch", "sandboxtemplate", "cr-warm", "--type=merge",
			"-p", `{"spec":{"podTemplate":{"metadata":{"annotations":{"boxe.dev/creator":"alice"}}}}}`)
		crRefused(t, "boxe-creator-template", out, err)
		// On a warm (unclaimed) Sandbox, only the controller may add one.
		var w string
		crEventually(t, 5*time.Minute, "a warm-pool Sandbox exists", func() bool {
			out, err := crAs(crAdmin, "", "get", "pods", "-l", "agents.x-k8s.io/warm-pool-sandbox", "-o", "jsonpath={.items[0].metadata.name}")
			w = strings.TrimSpace(out)
			return err == nil && w != ""
		})
		out, err = crAs(crAdmin, "", "patch", "sandboxes.agents.x-k8s.io", w, "--type=merge",
			"-p", `{"spec":{"podTemplate":{"metadata":{"annotations":{"boxe.dev/creator":"alice"}}}}}`)
		crRefused(t, "boxe-creator-sandbox", out, err)
		out, err = crAs(crAdmin, "", "annotate", "pod", w, crKey+"=alice")
		crRefused(t, "boxe-creator-pod", out, err)
	})

	t.Run("Sandbox created directly by carol records carol", func(t *testing.T) {
		out, err := crAs("carol", crSandbox("cr-forged-direct", "", "alice"), "create", "-f", "-")
		crRefused(t, "boxe-creator-sandbox", out, err)
		crMust(t, "carol", crSandbox("cr-carol", "", ""), "create", "-f", "-")
		crPodExists(t, "cr-carol")
		if m, tm, p := crSandboxStamps(t, "cr-carol"); m != "carol" || tm != "carol" || p != "carol" {
			t.Fatalf("Sandbox cr-carol stamps %q %q %q, want carol", m, tm, p)
		}
		out, err = crAs("carol", "", "annotate", "sandboxes.agents.x-k8s.io", "cr-carol", crKey+"=bob", "--overwrite")
		crRefused(t, "boxe-creator-sandbox", out, err)
	})

	portal := crPortalKubeconfig(t)
	if out, err := crPortal(portal, "", "", "auth", "whoami", "-o", "jsonpath={.status.userInfo.username}"); err != nil || out != crPortalUser {
		t.Fatalf("portal is %q (%v)", out, err)
	}

	t.Run("controller acting for alice records alice", func(t *testing.T) {
		if out, err := crPortal(portal, "alice", crClaim("cr-portal-alice", "", ""), "create", "--validate=false", "-f", "-"); err != nil {
			t.Fatalf("create as alice: %v\n%s", err, out)
		}
		if m, p := crClaimStamps(t, "cr-portal-alice"); m != "alice" || p != "alice" {
			t.Fatalf("claim stamps %q %q, want alice", m, p)
		}
		sbx := crAdopted(t, "cr-portal-alice")
		if _, tm, p := crSandboxStamps(t, sbx); tm != "alice" || p != "alice" {
			t.Fatalf("Sandbox %s stamps %q %q, want alice", sbx, tm, p)
		}
	})
	t.Run("controller acting for carol creates a Sandbox recording carol", func(t *testing.T) {
		if out, err := crPortal(portal, "carol", crSandbox("cr-portal-carol", "", ""), "create", "--validate=false", "-f", "-"); err != nil {
			t.Fatalf("create as carol: %v\n%s", err, out)
		}
		crPodExists(t, "cr-portal-carol")
		if m, tm, p := crSandboxStamps(t, "cr-portal-carol"); m != "carol" || tm != "carol" || p != "carol" {
			t.Fatalf("Sandbox cr-portal-carol stamps %q %q %q, want carol", m, tm, p)
		}
	})
	t.Run("controller without impersonation records itself and cannot name a user", func(t *testing.T) {
		out, err := crPortal(portal, "", crClaim("cr-portal-forged", "alice", "alice"), "create", "--validate=false", "-f", "-")
		crRefused(t, "boxe-creator-claim", out, err)
		if out, err := crPortal(portal, "", crClaim("cr-portal-self", "", ""), "create", "--validate=false", "-f", "-", "--dry-run=server", "-o", "jsonpath={.metadata.annotations."+crJSONKey+"}"); err != nil || out != crPortalUser {
			t.Fatalf("portal's own claim records %q (%v)", out, err)
		}
	})
	t.Run("controller cannot impersonate a user RBAC does not allow", func(t *testing.T) {
		out, err := crPortal(portal, "bob", crClaim("cr-portal-bob", "", ""), "create", "--validate=false", "-f", "-")
		if err == nil || !strings.Contains(out, `cannot impersonate resource "users"`) {
			t.Fatalf("impersonating bob: %v\n%s", err, out)
		}
		t.Logf("refused: %s", strings.TrimSpace(out))
	})

	t.Run("stamp survives suspend and resume", func(t *testing.T) {
		oldUID := crGet(t, "pod", aliceSbx, "{.metadata.uid}")
		crMust(t, crAdmin, "", "patch", "sandboxes.agents.x-k8s.io", aliceSbx, "--type=merge", "-p", `{"spec":{"operatingMode":"Suspended"}}`)
		crEventually(t, 2*time.Minute, "pod "+aliceSbx+" is gone", func() bool {
			out, err := crAs(crAdmin, "", "get", "pod", aliceSbx, "-o", "jsonpath={.metadata.uid}")
			return err != nil || out != oldUID
		})
		crMust(t, crAdmin, "", "patch", "sandboxes.agents.x-k8s.io", aliceSbx, "--type=merge", "-p", `{"spec":{"operatingMode":"Running"}}`)
		crEventually(t, 5*time.Minute, "a new pod "+aliceSbx+" exists", func() bool {
			out, err := crAs(crAdmin, "", "get", "pod", aliceSbx, "-o", "jsonpath={.metadata.uid}")
			return err == nil && out != "" && out != oldUID
		})
		if p := crGet(t, "pod", aliceSbx, "{.metadata.annotations."+crJSONKey+"}"); p != "alice" {
			t.Fatalf("resumed pod stamp %q, want alice", p)
		}
	})
}
