//go:build e2e

// End-to-end: the boxe Sandbox's admission and reconciler on kind.
// Users are impersonated by kubectl
// --as; the Sandbox that reaches its Guest, with a real user's own
// credentials and the audit log, is TestSandboxCLI's. It shows every
// negative case of the boxe Sandbox's admission and reconciler:
//
//   - a boxe Sandbox creates a Pod of its own name, owned by it;
//   - a user without boxe Sandbox create gets nothing;
//   - a name of more than 63 characters is refused, and the spec has no
//     field for labels, annotations, a policy, a template or security;
//   - the Pod is boxe-controller's (managedFields), carrying class labels;
//   - there is one front door: a user whose Role lets her create Pods,
//     another service account and a cluster admin are all refused creating a
//     Pod with a boxe.ai/ ownerReference (boxe-sandbox-owner) or class label
//     (boxe-class-label), and may not relabel bx-a's Pod; boxe-controller's
//     Pod is admitted;
//   - a pre-existing same-named Pod is not adopted and survives the boxe
//     Sandbox's deletion;
//   - boxe-controller's ClusterRole has no impersonate rule, and it may not
//     impersonate;
//   - while boxe-controller cannot read the boxe Sandbox it writes no Pod,
//     and a refused Pod create leaves a Failed status and no Pod (its RBAC
//     narrowed for the test, then restored).
//
// The test changes cluster-wide objects for a while (boxe-controller's
// ClusterRole) and restores them: run it only while holding the cluster
// lock. BOXE_E2E_KEEP=1 keeps the namespace.
//
//	go test -tags e2e ./test/e2e/ -run BoxeSandbox -count=1 -v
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

const crCtx = "kind-boxe"

var crRoot = func() string {
	_, f, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(f), "..", "..")
}()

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

const (
	bxNS    = "boxe-e2e-boxesandbox"
	bxRes   = "sandboxes.boxe.ai"
	bxCtrl  = "system:serviceaccount:boxe-system:boxe-controller"
	bxAlice = "bx-alice"
)

func bxAs(user, stdin string, args ...string) (string, error) {
	a := []string{"--context", crCtx, "-n", bxNS}
	if user != "" {
		a = append(a, "--as="+user)
	}
	return crRun(stdin, append(a, args...)...)
}

func bxMust(t *testing.T, user, stdin string, args ...string) string {
	t.Helper()
	out, err := bxAs(user, stdin, args...)
	if err != nil {
		t.Fatalf("as %q: kubectl %s: %v\n%s", user, strings.Join(args, " "), err, out)
	}
	return out
}

func bxBox(name string) string {
	return fmt.Sprintf("apiVersion: boxe.ai/v1alpha1\nkind: Sandbox\nmetadata:\n  name: %s\nspec: {className: bx-e2e}\n", name)
}

// bxPodYAML builds a Sandbox-shaped Pod named name, with classLabel when set
// and a controller ownerReference to boxe Sandbox owner when ownerUID is set.
func bxPodYAML(name, classLabel, owner, ownerUID string) string {
	s := fmt.Sprintf("apiVersion: v1\nkind: Pod\nmetadata:\n  name: %s\n", name)
	if classLabel != "" {
		s += fmt.Sprintf("  labels: {boxe.ai/class: %s}\n", classLabel)
	}
	if ownerUID != "" {
		s += fmt.Sprintf("  ownerReferences: [{apiVersion: boxe.ai/v1alpha1, kind: Sandbox, name: %s, uid: %s, controller: true, blockOwnerDeletion: true}]\n", owner, ownerUID)
	}
	return s + "spec:\n  runtimeClassName: kata-qemu\n  automountServiceAccountToken: false\n  nodeSelector: {boxe.ai/bx-e2e-never: \"true\"}\n  containers: [{name: main, image: x, resources: {limits: {memory: 128Mi}}}]\n"
}

func bxGet(t *testing.T, res, name, path string) string {
	t.Helper()
	out, _ := bxAs("", "", "get", res, name, "-o", "jsonpath="+path)
	return strings.TrimSpace(out)
}

func bxExists(res, name string) bool {
	out, err := bxAs("", "", "get", res, name, "-o", "name")
	return err == nil && strings.TrimSpace(out) != ""
}

// bxPodCreated waits for the boxe Sandbox's PodCreated condition to have reason.
func bxPodCreated(t *testing.T, name, reason string) {
	t.Helper()
	crEventually(t, 90*time.Second, "Sandbox "+name+" PodCreated reason "+reason, func() bool {
		return bxGet(t, bxRes, name, `{.status.conditions[?(@.type=="PodCreated")].reason}`) == reason
	})
}

// bxNoPod checks that no Pod named name appears for a while: boxe-controller
// reacts to a Sandbox's change within a second, so 6 s is many reconciles.
func bxNoPod(t *testing.T, name string) {
	t.Helper()
	for range 3 {
		if bxExists("pod", name) {
			t.Fatalf("a Pod %s exists", name)
		}
		time.Sleep(2 * time.Second)
	}
}

// Disruptive, runs alone: narrows boxe-controller's ClusterRole for a while.
func TestBoxeSandbox(t *testing.T) {
	if out, err := crRun("", "--context", crCtx, "get", "crd", bxRes); err != nil {
		t.Fatalf("this build's charts are not installed (make deploy): %s", out)
	}
	crRun("", "--context", crCtx, "-n", "boxe-system", "rollout", "status", "deploy/boxe-controller", "--timeout=120s")
	t.Cleanup(func() {
		if os.Getenv("BOXE_E2E_KEEP") == "" {
			_, _ = crRun("", "--context", crCtx, "delete", "namespace", bxNS, "--ignore-not-found", "--wait=false")
			// Cluster-scoped: the namespace does not take it.
			_, _ = crRun("", "--context", crCtx, "delete", "sandboxclasses.boxe.ai", "bx-e2e", "--ignore-not-found")
		}
	})
	e2eCreateSandboxNS(t, bxNS)
	if out, err := crRun("", append([]string{"--context", crCtx, "apply", "-f", "test/e2e/boxesandbox/objects.yaml"}, asBoxeController...)...); err != nil {
		t.Fatalf("apply: %v\n%s", err, out)
	}

	t.Run("pod-created", func(t *testing.T) {
		bxMust(t, bxAlice, bxBox("bx-a"), "create", "-f", "-")
		uid := bxGet(t, bxRes, "bx-a", "{.metadata.uid}")
		crEventually(t, 60*time.Second, "boxe-controller creates Pod bx-a", func() bool { return bxExists("pod", "bx-a") })
		got := bxGet(t, "pod", "bx-a", "{.metadata.ownerReferences[0].kind} {.metadata.ownerReferences[0].uid} {.metadata.ownerReferences[0].controller} {.metadata.managedFields[?(@.manager==\"boxe-controller\")].manager}")
		if want := "Sandbox " + uid + " true boxe-controller"; got != want {
			t.Fatalf("Pod %q, want %q", got, want)
		}
		bxPodCreated(t, "bx-a", "PodCreated")
		if got := bxGet(t, bxRes, "bx-a", "{.status.class.name} {.status.labels.boxe\\.ai/class}"); got != "bx-e2e bx-e2e" {
			t.Errorf("status class and labels %q", got)
		}
		bxMust(t, "", "", "label", bxRes, "bx-a", "unrelated=yes")
	})

	t.Run("no-create-right", func(t *testing.T) {
		out, err := bxAs("bx-bob", bxBox("bx-bob"), "create", "-f", "-")
		if err == nil || !strings.Contains(out, "forbidden") {
			t.Fatalf("bob created a Sandbox: %v %s", err, out)
		}
		if bxExists(bxRes, "bx-bob") || bxExists("pod", "bx-bob") {
			t.Fatal("bob got something")
		}
	})

	t.Run("name-and-spec", func(t *testing.T) {
		long := strings.Repeat("a", 64)
		out, err := bxAs(bxAlice, bxBox(long), "create", "-f", "-")
		if err == nil || !strings.Contains(out, "at most 63 characters") {
			t.Fatalf("a 64-character name: %v %s", err, out)
		}
		for _, field := range []string{"labels: {boxe.ai/profile: admin}", "annotations: {example.com/a: b}", "policy: admin", "sandboxSelector: {}",
			"template: bx-tmpl", "security: {level: Privileged}", "ports: [8080]"} {
			y := strings.Replace(bxBox("bx-spec"), "spec: {className: bx-e2e}", "spec: {className: bx-e2e, "+field+"}", 1)
			out, err := bxAs(bxAlice, y, "create", "--validate=strict", "-f", "-")
			if err == nil || !strings.Contains(out, "unknown field") {
				t.Fatalf("spec field %s: %v %s", field, err, out)
			}
		}
	})

	uid := bxGet(t, bxRes, "bx-a", "{.metadata.uid}")
	t.Run("one-front-door", func(t *testing.T) {
		// The shape boxe-controller uses is admitted (dry run).
		if out, err := bxAs(bxCtrl, bxPodYAML("bx-a2", "bx-e2e", "bx-a2", uid), "create", "--dry-run=server", "-f", "-"); err != nil {
			t.Fatalf("the controller's Pod refused: %v %s", err, out)
		}
		// Nobody else writes Sandbox-owned Pods (boxe-sandbox-owner) or class
		// labels (boxe-class-label): not alice, not bx-portal, not a cluster
		// admin.
		for _, who := range []string{bxAlice, "system:serviceaccount:" + bxNS + ":bx-portal", ""} {
			out, err := bxAs(who, bxPodYAML("bx-a2", "", "bx-a2", uid), "create", "--dry-run=server", "-f", "-")
			crRefused(t, "boxe-sandbox-owner", out, err)
			out, err = bxAs(who, bxPodYAML("bx-a2", "bx-e2e", "", ""), "create", "--dry-run=server", "-f", "-")
			crRefused(t, "boxe-class-label", out, err)
		}
		// Nor changes one: alice and a cluster admin may not relabel bx-a's Pod.
		for _, who := range []string{bxAlice, ""} {
			out, err := bxAs(who, "", "label", "pod", "bx-a", "--overwrite", "boxe.ai/class=other")
			crRefused(t, "boxe-class-label", out, err)
		}
	})

	t.Run("never-adopts", func(t *testing.T) {
		// A pre-existing foreign plain Pod of the same name (no Sandbox
		// ownerReference or class label).
		bxMust(t, bxAlice, bxPodYAML("bx-pre", "", "", ""), "create", "-f", "-")
		podUID := bxGet(t, "pod", "bx-pre", "{.metadata.uid}")
		bxMust(t, bxAlice, bxBox("bx-pre"), "create", "-f", "-")
		bxPodCreated(t, "bx-pre", "PodNotOwned")
		if got := bxGet(t, bxRes, "bx-pre", "{.status.phase}"); got != "Failed" {
			t.Errorf("phase %q", got)
		}
		if got := bxGet(t, "pod", "bx-pre", "{.metadata.uid} {.metadata.ownerReferences}"); got != podUID {
			t.Fatalf("Pod changed: %q", got)
		}
		bxMust(t, bxAlice, "", "delete", bxRes, "bx-pre", "--wait=true", "--timeout=60s")
		time.Sleep(5 * time.Second) // the garbage collector's turn
		if got := bxGet(t, "pod", "bx-pre", "{.metadata.uid}"); got != podUID {
			t.Fatalf("the pre-existing Pod did not survive the Sandbox's deletion: %q", got)
		}
	})

	t.Run("controller-cannot-impersonate", func(t *testing.T) {
		var role struct {
			Rules []struct {
				Verbs, Resources, APIGroups []string
			} `json:"rules"`
		}
		if err := json.Unmarshal([]byte(bxMust(t, "", "", "get", "clusterrole", "boxe-controller", "-o", "json")), &role); err != nil {
			t.Fatal(err)
		}
		for _, r := range role.Rules {
			for _, v := range r.Verbs {
				if v == "impersonate" || v == "*" {
					t.Errorf("rule %+v grants %s", r, v)
				}
			}
		}
		for _, what := range []string{"users", "groups", "serviceaccounts"} {
			out, _ := crRun("", "--context", crCtx, "auth", "can-i", "impersonate", what, "--as="+bxCtrl)
			if strings.TrimSpace(out) != "no" {
				t.Errorf("boxe-controller can-i impersonate %s: %q", what, out)
			}
		}
	})

	t.Run("fail-closed-controller", func(t *testing.T) {
		orig := bxMust(t, "", "", "get", "clusterrole", "boxe-controller", "-o", "json")
		restore := func() {
			var o map[string]any
			_ = json.Unmarshal([]byte(orig), &o)
			md := o["metadata"].(map[string]any)
			delete(md, "resourceVersion")
			b, _ := json.Marshal(o)
			if out, err := crRun(string(b), "--context", crCtx, "replace", "-f", "-"); err != nil {
				t.Errorf("restoring boxe-controller's ClusterRole: %v %s", err, out)
			}
		}
		t.Cleanup(restore)
		// without removes verb from the rule on resource in group.
		without := func(group, resource, verb string) {
			var o map[string]any
			_ = json.Unmarshal([]byte(orig), &o)
			for _, r := range o["rules"].([]any) {
				rule := r.(map[string]any)
				gs, _ := json.Marshal(rule["apiGroups"])
				rs, _ := json.Marshal(rule["resources"])
				if string(gs) != `["`+group+`"]` || string(rs) != `["`+resource+`"]` {
					continue
				}
				var keep []any
				for _, v := range rule["verbs"].([]any) {
					if v != verb {
						keep = append(keep, v)
					}
				}
				rule["verbs"] = keep
			}
			delete(o["metadata"].(map[string]any), "resourceVersion")
			b, _ := json.Marshal(o)
			bxMust(t, "", string(b), "replace", "-f", "-")
			target := resource
			if group != "" {
				target = resource + "." + group
			}
			crEventually(t, 30*time.Second, "boxe-controller lost "+verb+" "+resource, func() bool {
				out, _ := crRun("", "--context", crCtx, "auth", "can-i", verb, target, "-n", bxNS, "--as="+bxCtrl)
				return strings.TrimSpace(out) == "no"
			})
		}

		// It cannot read the Sandbox: no Pod.
		without("boxe.ai", "sandboxes", "get")
		bxMust(t, bxAlice, bxBox("bx-unread"), "create", "-f", "-")
		bxPodCreated(t, "bx-unread", "SandboxUnreadable")
		bxNoPod(t, "bx-unread")
		bxMust(t, bxAlice, "", "delete", bxRes, "bx-unread", "--wait=false")
		restore()

		// Its Pod create is refused: no Pod, and a Failed status with the API
		// server's reason.
		without("", "pods", "create")
		bxMust(t, bxAlice, bxBox("bx-refused"), "create", "-f", "-")
		bxPodCreated(t, "bx-refused", "PodRefused")
		bxNoPod(t, "bx-refused")
		if got := bxGet(t, bxRes, "bx-refused", `{.status.phase} {.status.conditions[?(@.type=="PodCreated")].message}`); !strings.HasPrefix(got, "Failed ") || !strings.Contains(got, "forbidden") {
			t.Errorf("status %q", got)
		}
		restore()
	})
}
