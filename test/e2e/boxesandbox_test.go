//go:build e2e

// End-to-end: the boxe Sandbox's admission and reconciler on kind.
// Users are impersonated by kubectl
// --as; the Sandbox that reaches its Guest, with a real user's own
// credentials and the audit log, is TestSandboxCLI's. It shows every
// negative case of the boxe Sandbox's admission and reconciler:
//
//   - a boxe Sandbox is stamped with its requester; one naming another
//     creator is refused, and its stamp cannot be changed or removed,
//     cluster-admin included;
//   - its claim is boxe-controller's, owned by it, with the same stamp;
//   - a user without boxe Sandbox create gets nothing;
//   - a name of more than 63 characters is refused, and the spec has no
//     field for labels, annotations, a policy, a template or security,
//     and its ports are TCP port numbers;
//   - the claim names the rendered empty pool boxe-<uid>, and the template
//     and pool are the Sandbox's;
//   - there is one front door: a user whose Role lets her create
//     SandboxClaims, SandboxTemplates, SandboxWarmPools and agent-sandbox
//     Sandboxes, another service account and a cluster admin are all
//     refused each of them (boxe-backend-writer), with or without a stamp
//     or a forged boxe Sandbox owner, and may not relabel or re-point the
//     boxe Sandbox's claim; boxe-controller's claim is admitted;
//   - a pre-existing same-named claim is not adopted and survives the boxe
//     Sandbox's deletion;
//   - a boxe Sandbox with a missing or empty stamp (the stamp policies
//     unbound for the test) gets no claim;
//   - boxe-controller's ClusterRole has no impersonate rule, and it may not
//     impersonate;
//   - while boxe-controller cannot read the boxe Sandbox it writes no claim,
//     and a refused claim create leaves a Failed status and no claim (its
//     RBAC narrowed for the test, then restored).
//
// The test changes cluster-wide objects for a while (the stamp policy
// bindings, boxe-controller's ClusterRole) and restores them: run it only
// while holding the cluster lock. BOXE_E2E_KEEP=1 keeps the namespace.
//
//	go test -tags e2e ./test/e2e/ -run BoxeSandbox -count=1 -v
package e2e

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

const (
	bxNS    = "boxe-e2e-boxesandbox"
	bxRes   = "sandboxes.boxe.boxeai.github.io"
	bxClaim = "sandboxclaims.extensions.agents.x-k8s.io"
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

func bxBox(name, creator string) string {
	s := fmt.Sprintf("apiVersion: boxe.boxeai.github.io/v1alpha1\nkind: Sandbox\nmetadata:\n  name: %s\n", name)
	if creator != "-" {
		s += fmt.Sprintf("  annotations: {%s: %q}\n", crKey, creator)
	}
	return s + "spec: {className: bx-e2e}\n"
}

// bxClaimYAML is a claim named name with the two stamps ("-" leaves one
// out) and, when ownerUID is set, a controller ownerReference to boxe
// Sandbox owner.
func bxClaimYAML(name, meta, pod, owner, ownerUID string) string {
	s := fmt.Sprintf("apiVersion: extensions.agents.x-k8s.io/v1beta1\nkind: SandboxClaim\nmetadata:\n  name: %s\n", name)
	if meta != "-" {
		s += fmt.Sprintf("  annotations: {%s: %q}\n", crKey, meta)
	}
	if ownerUID != "" {
		s += fmt.Sprintf("  ownerReferences: [{apiVersion: boxe.boxeai.github.io/v1alpha1, kind: Sandbox, name: %s, uid: %s, controller: true, blockOwnerDeletion: true}]\n", owner, ownerUID)
	}
	s += "spec:\n  warmPoolRef: {name: bx-tmpl}\n"
	if pod != "-" {
		s += fmt.Sprintf("  additionalPodMetadata: {annotations: {%s: %q}}\n", crKey, pod)
	}
	return s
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

// bxClaimed waits for the boxe Sandbox's Claimed condition to have reason.
func bxClaimed(t *testing.T, name, reason string) {
	t.Helper()
	crEventually(t, 90*time.Second, "Sandbox "+name+" Claimed reason "+reason, func() bool {
		return bxGet(t, bxRes, name, `{.status.conditions[?(@.type=="Claimed")].reason}`) == reason
	})
}

// bxNoClaim checks that no claim named name appears for a while: boxe-controller
// reacts to a Sandbox's change within a second, so 6 s is many reconciles.
func bxNoClaim(t *testing.T, name string) {
	t.Helper()
	for range 3 {
		if bxExists(bxClaim, name) {
			t.Fatalf("a SandboxClaim %s exists", name)
		}
		time.Sleep(2 * time.Second)
	}
}

// Disruptive, runs alone: removes an admission policy binding and re-applies boxe-creator.yaml.
func TestBoxeSandbox(t *testing.T) {
	for _, pre := range [][]string{
		{"get", "crd", bxRes},
		{"get", "validatingadmissionpolicy", "boxe-creator-boxe-sandbox"},
		{"get", "mutatingadmissionpolicy", "boxe-creator-stamp-boxe-sandbox"},
	} {
		if out, err := crRun("", append([]string{"--context", crCtx}, pre...)...); err != nil {
			t.Fatalf("this build's charts are not installed (make deploy): %s", out)
		}
	}
	crRun("", "--context", crCtx, "-n", "boxe-system", "rollout", "status", "deploy/boxe-controller", "--timeout=120s")
	t.Cleanup(func() {
		if os.Getenv("BOXE_E2E_KEEP") == "" {
			_, _ = crRun("", "--context", crCtx, "delete", "namespace", bxNS, "--ignore-not-found", "--wait=false")
			// Cluster-scoped: the namespace does not take it.
			_, _ = crRun("", "--context", crCtx, "delete", "sandboxclasses.boxe.boxeai.github.io", "bx-e2e", "--ignore-not-found")
		}
	})
	e2eCreateTeamNS(t, bxNS)
	if out, err := crRun("", append([]string{"--context", crCtx, "apply", "-f", "test/e2e/boxesandbox/objects.yaml"}, asBoxeController...)...); err != nil {
		t.Fatalf("apply: %v\n%s", err, out)
	}

	t.Run("stamped-and-claimed", func(t *testing.T) {
		bxMust(t, bxAlice, bxBox("bx-a", "-"), "create", "-f", "-")
		if got := bxGet(t, bxRes, "bx-a", "{.metadata.annotations."+crJSONKey+"}"); got != bxAlice {
			t.Fatalf("stamp %q", got)
		}
		uid := bxGet(t, bxRes, "bx-a", "{.metadata.uid}")
		crEventually(t, 60*time.Second, "boxe-controller claims bx-a", func() bool { return bxExists(bxClaim, "bx-a") })
		got := bxGet(t, bxClaim, "bx-a", "{.metadata.annotations."+crJSONKey+"} {.spec.additionalPodMetadata.annotations."+crJSONKey+
			"} {.metadata.ownerReferences[0].kind} {.metadata.ownerReferences[0].uid} {.metadata.ownerReferences[0].controller} {.metadata.managedFields[?(@.manager==\"boxe-controller\")].manager}")
		if want := bxAlice + " " + bxAlice + " Sandbox " + uid + " true boxe-controller"; got != want {
			t.Fatalf("claim %q, want %q", got, want)
		}
		bxClaimed(t, "bx-a", "Claimed")
		// The claim names the rendered, empty pool boxe-<uid>; the
		// template and pool are the Sandbox's, made by boxe-controller.
		if got := bxGet(t, bxClaim, "bx-a", "{.spec.warmPoolRef.name}"); got != "boxe-"+uid {
			t.Errorf("claim pool %q, want boxe-%s", got, uid)
		}
		for _, res := range []string{"sandboxtemplates.extensions.agents.x-k8s.io", "sandboxwarmpools.extensions.agents.x-k8s.io"} {
			got := bxGet(t, res, "boxe-"+uid, "{.metadata.ownerReferences[0].uid} {.metadata.managedFields[?(@.manager==\"boxe-controller\")].manager}")
			if got != uid+" boxe-controller" {
				t.Errorf("%s boxe-%s: %q", res, uid, got)
			}
		}
		if got := bxGet(t, "sandboxwarmpools.extensions.agents.x-k8s.io", "boxe-"+uid, "{.spec.replicas}"); got != "0" {
			t.Errorf("pool replicas %q", got)
		}
		if got := bxGet(t, bxRes, "bx-a", "{.status.class.name} {.status.labels.boxe\\.dev/class}"); got != "bx-e2e bx-e2e" {
			t.Errorf("status class and labels %q", got)
		}
		// The stamp cannot be changed or removed, cluster-admin included.
		for _, args := range [][]string{
			{"annotate", bxRes, "bx-a", crKey + "=bob", "--overwrite"},
			{"annotate", bxRes, "bx-a", crKey + "-"},
			{"annotate", bxRes, "bx-a", crKey + "=", "--overwrite"},
		} {
			out, err := bxAs("", "", args...)
			crRefused(t, "boxe-creator-boxe-sandbox", out, err)
		}
		out, err := bxAs(bxAlice, "", "annotate", bxRes, "bx-a", crKey+"=bob", "--overwrite")
		if err == nil {
			t.Fatalf("alice changed her stamp: %s", out)
		}
		bxMust(t, "", "", "label", bxRes, "bx-a", "unrelated=yes")
	})

	t.Run("naming-another-creator", func(t *testing.T) {
		out, err := bxAs(bxAlice, bxBox("bx-forged", "bob"), "create", "-f", "-")
		crRefused(t, "boxe-creator-boxe-sandbox", out, err)
		out, err = bxAs(bxAlice, bxBox("bx-empty-own", ""), "create", "-f", "-")
		crRefused(t, "boxe-creator-boxe-sandbox", out, err)
	})

	t.Run("no-create-right", func(t *testing.T) {
		out, err := bxAs("bx-bob", bxBox("bx-bob", "-"), "create", "-f", "-")
		if err == nil || !strings.Contains(out, "forbidden") {
			t.Fatalf("bob created a Sandbox: %v %s", err, out)
		}
		if bxExists(bxRes, "bx-bob") || bxExists(bxClaim, "bx-bob") {
			t.Fatal("bob got something")
		}
	})

	t.Run("name-and-spec", func(t *testing.T) {
		long := strings.Repeat("a", 64)
		out, err := bxAs(bxAlice, bxBox(long, "-"), "create", "-f", "-")
		if err == nil || !strings.Contains(out, "at most 63 characters") {
			t.Fatalf("a 64-character name: %v %s", err, out)
		}
		for _, field := range []string{"labels: {boxe.dev/profile: admin}", "annotations: {boxe.dev/creator: bob}", "policy: admin", "sandboxSelector: {}",
			"template: bx-tmpl", "security: {level: Privileged}"} {
			y := strings.Replace(bxBox("bx-spec", "-"), "spec: {className: bx-e2e}", "spec: {className: bx-e2e, "+field+"}", 1)
			out, err := bxAs(bxAlice, y, "create", "--validate=strict", "-f", "-")
			if err == nil || !strings.Contains(out, "unknown field") {
				t.Fatalf("spec field %s: %v %s", field, err, out)
			}
		}
		// Ports are the Sandbox's own, TCP port numbers only: no
		// hostPort or anything else a container port could carry.
		y := strings.Replace(bxBox("bx-spec", "-"), "spec: {className: bx-e2e}", "spec: {className: bx-e2e, ports: [{containerPort: 22, hostPort: 22}]}", 1)
		if out, err := bxAs(bxAlice, y, "create", "--dry-run=server", "--validate=strict", "-f", "-"); err == nil || !strings.Contains(out, "spec.ports[0]") {
			t.Fatalf("a ports object: %v %s", err, out)
		}
		y = strings.Replace(bxBox("bx-spec", "-"), "spec: {className: bx-e2e}", "spec: {className: bx-e2e, ports: [22, 8080]}", 1)
		if out, err := bxAs(bxAlice, y, "create", "--dry-run=server", "--validate=strict", "-f", "-"); err != nil {
			t.Fatalf("ports [22, 8080] refused: %v %s", err, out)
		}
	})

	uid := bxGet(t, bxRes, "bx-a", "{.metadata.uid}")
	t.Run("one-front-door", func(t *testing.T) {
		// The shape boxe-controller uses is admitted (dry run).
		if out, err := bxAs(bxCtrl, bxClaimYAML("bx-a2", bxAlice, bxAlice, "bx-a2", uid), "create", "--dry-run=server", "-f", "-"); err != nil {
			t.Fatalf("the controller's claim refused: %v %s", err, out)
		}
		// Nobody else writes agent-sandbox's objects (boxe-backend-writer):
		// not alice, whose Role lets her create all four kinds here, not
		// another service account, not a cluster admin; with a stamp of
		// her own or a forged boxe Sandbox owner, or none.
		backend := map[string]string{
			"claim":         bxClaimYAML("bx-a2", bxAlice, bxAlice, "", ""),
			"claim-owned":   bxClaimYAML("bx-a2", bxAlice, bxAlice, "bx-a2", uid),
			"claim-forged":  bxClaimYAML("bx-a2", "bob", "bob", "bx-a2", uid),
			"template":      "apiVersion: extensions.agents.x-k8s.io/v1beta1\nkind: SandboxTemplate\nmetadata: {name: bx-own}\nspec: {podTemplate: {spec: {containers: [{name: main, image: x}]}}}\n",
			"warm-pool":     "apiVersion: extensions.agents.x-k8s.io/v1beta1\nkind: SandboxWarmPool\nmetadata: {name: bx-own}\nspec: {replicas: 1, sandboxTemplateRef: {name: bx-tmpl}}\n",
			"agent-sandbox": "apiVersion: agents.x-k8s.io/v1beta1\nkind: Sandbox\nmetadata: {name: bx-own}\nspec: {podTemplate: {spec: {containers: [{name: main, image: x}]}}}\n",
		}
		for _, who := range []string{bxAlice, "system:serviceaccount:" + bxNS + ":bx-portal", ""} {
			for kind, y := range backend {
				out, err := bxAs(who, y, "create", "--dry-run=server", "-f", "-")
				if err == nil || !strings.Contains(out, "ValidatingAdmissionPolicy 'boxe-backend-writer'") {
					t.Errorf("as %q, a %s: not refused by boxe-backend-writer: %v %s", who, kind, err, out)
				}
			}
		}
		// Nor changes one: alice and a cluster admin may not relabel or
		// re-point bx-a's claim.
		for _, who := range []string{bxAlice, ""} {
			out, err := bxAs(who, "", "label", bxClaim, "bx-a", "boxe.dev/class=other")
			crRefused(t, "boxe-backend-writer", out, err)
			out, err = bxAs(who, "", "patch", bxClaim, "bx-a", "--type=merge", "-p", `{"spec":{"warmPoolRef":{"name":"bx-tmpl"}}}`)
			crRefused(t, "boxe-backend-writer", out, err)
		}
	})

	t.Run("never-adopts", func(t *testing.T) {
		// A leftover claim of the same name, which only boxe-controller
		// can have written: written here as boxe-controller.
		bxMust(t, "", bxClaimYAML("bx-pre", "-", "-", "", ""), append(asBoxeController, "create", "-f", "-")...)
		claimUID := bxGet(t, bxClaim, "bx-pre", "{.metadata.uid}")
		bxMust(t, bxAlice, bxBox("bx-pre", "-"), "create", "-f", "-")
		bxClaimed(t, "bx-pre", "ClaimNotOwned")
		if got := bxGet(t, bxRes, "bx-pre", "{.status.phase}"); got != "Failed" {
			t.Errorf("phase %q", got)
		}
		if got := bxGet(t, bxClaim, "bx-pre", "{.metadata.uid} {.metadata.ownerReferences}"); got != claimUID {
			t.Fatalf("claim changed: %q", got)
		}
		bxMust(t, bxAlice, "", "delete", bxRes, "bx-pre", "--wait=true", "--timeout=60s")
		time.Sleep(5 * time.Second) // the garbage collector's turn
		if got := bxGet(t, bxClaim, "bx-pre", "{.metadata.uid}"); got != claimUID {
			t.Fatalf("the pre-existing claim did not survive the Sandbox's deletion: %q", got)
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

	t.Run("missing-or-empty-stamp", func(t *testing.T) {
		// Sandboxes created while the stamp policies are not in force,
		// as if made before they were installed.
		restore := func() {
			_, _ = crRun("", "--context", crCtx, "apply", "-f", installManifest("boxe-creator.yaml"))
		}
		t.Cleanup(restore)
		bxMust(t, "", "", "delete", "mutatingadmissionpolicybinding", "boxe-creator-stamp-boxe-sandbox")
		bxMust(t, "", "", "delete", "validatingadmissionpolicybinding", "boxe-creator-boxe-sandbox")
		crEventually(t, 60*time.Second, "the stamp policies are out of force", func() bool {
			out, err := bxAs(bxAlice, bxBox("bx-probe", ""), "create", "--dry-run=server", "-o", "jsonpath={.metadata.annotations}", "-f", "-")
			if err != nil || !strings.Contains(out, `"boxe.dev/creator":""`) {
				return false
			}
			out, err = bxAs(bxAlice, bxBox("bx-probe", "-"), "create", "--dry-run=server", "-o", "jsonpath={.metadata.annotations}", "-f", "-")
			return err == nil && !strings.Contains(out, "boxe.dev/creator")
		})
		bxMust(t, bxAlice, bxBox("bx-nostamp", "-"), "create", "-f", "-")
		bxMust(t, bxAlice, bxBox("bx-emptystamp", ""), "create", "-f", "-")
		restore()
		for _, n := range []string{"bx-nostamp", "bx-emptystamp"} {
			bxClaimed(t, n, "NoCreator")
			bxNoClaim(t, n)
		}
		crEventually(t, 60*time.Second, "the stamp policies are back in force", func() bool {
			out, err := bxAs(bxAlice, bxBox("bx-probe", "bob"), "create", "--dry-run=server", "-f", "-")
			if err == nil || !strings.Contains(out, "boxe-creator-boxe-sandbox") {
				return false
			}
			out, err = bxAs(bxAlice, bxBox("bx-probe", "-"), "create", "--dry-run=server", "-o", "jsonpath={.metadata.annotations}", "-f", "-")
			return err == nil && strings.Contains(out, `"boxe.dev/creator":"`+bxAlice+`"`)
		})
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
			crEventually(t, 30*time.Second, "boxe-controller lost "+verb+" "+resource, func() bool {
				out, _ := crRun("", "--context", crCtx, "auth", "can-i", verb, resource+"."+group, "-n", bxNS, "--as="+bxCtrl)
				return strings.TrimSpace(out) == "no"
			})
		}

		// It cannot read the Sandbox's stamp: no claim.
		without("boxe.boxeai.github.io", "sandboxes", "get")
		bxMust(t, bxAlice, bxBox("bx-unread", "-"), "create", "-f", "-")
		bxClaimed(t, "bx-unread", "SandboxUnreadable")
		bxNoClaim(t, "bx-unread")
		bxMust(t, bxAlice, "", "delete", bxRes, "bx-unread", "--wait=false")
		restore()

		// Its claim create is refused: no claim, and a Failed status with
		// the API server's reason.
		without("extensions.agents.x-k8s.io", "sandboxclaims", "create")
		bxMust(t, bxAlice, bxBox("bx-refused", "-"), "create", "-f", "-")
		bxClaimed(t, "bx-refused", "ClaimRefused")
		bxNoClaim(t, "bx-refused")
		if got := bxGet(t, bxRes, "bx-refused", `{.status.phase} {.status.conditions[?(@.type=="Claimed")].message}`); !strings.HasPrefix(got, "Failed ") || !strings.Contains(got, "forbidden") {
			t.Errorf("status %q", got)
		}
		restore()
	})
}
