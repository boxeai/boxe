//go:build e2e

// End-to-end test of the per-Sandbox selection label boxe.dev/sandbox on
// kind. Objects in test/e2e/sblabel/objects.yaml, namespace
// boxe-e2e-sblabel. It shows, from inside the Guests:
//
//   - an EgressPolicy selecting boxe.dev/sandbox: sl-a lets Sandbox sl-a
//     reach its origin, and Sandbox sl-b, of the same class, is denied;
//   - the label comes from the binding, not from the pod: sl-a's pod
//     carries no boxe.dev/sandbox, its status reports it;
//   - a warm pool naming sl-a's own rendered SandboxTemplate
//     (boxe-<sl-a's UID>) is refused to a cluster admin
//     (boxe-backend-writer); made anyway as boxe-controller (standing in
//     for a bug in it), a claim from it is selected under its own name,
//     sl-thief: it reaches sl-thief's origin and not sl-a's;
//   - admission refuses a pod that sets boxe.dev/sandbox
//     (boxe-sandbox-label), and a cluster admin's SandboxTemplate or
//     SandboxClaim, which could carry it to a pod (boxe-backend-writer).
//
// BOXE_E2E_KEEP=1 keeps the namespace and the class.
//
//	go test -tags e2e ./test/e2e/ -run SandboxLabel -count=1 -v
package e2e

import (
	"os"
	"strings"
	"testing"
	"time"
)

const slNS = "boxe-e2e-sblabel"

func slAs(stdin string, args ...string) (string, error) {
	return crRun(stdin, append([]string{"--context", crCtx, "-n", slNS}, args...)...)
}

func slMust(t *testing.T, stdin string, args ...string) string {
	t.Helper()
	out, err := slAs(stdin, args...)
	if err != nil {
		t.Fatalf("kubectl %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return out
}

func slGet(kind, name, path string) string {
	out, _ := slAs("", "get", kind, name, "-o", "jsonpath="+path)
	return strings.TrimSpace(out)
}

// slFetch fetches origin's page from inside pod's Guest.
func slFetch(pod, origin string) (string, error) {
	return slAs("", "exec", pod, "-c", "main", "--", "wget", "-q", "-T", "10", "-O", "-", "http://"+origin+"."+slNS+".svc.cluster.local/")
}

// slReaches waits for pod to reach origin.
func slReaches(t *testing.T, pod, origin string) {
	t.Helper()
	crEventually(t, time.Minute, pod+" reaches "+origin, func() bool {
		out, err := slFetch(pod, origin)
		return err == nil && strings.Contains(out, "BOXE-SL-ORIGIN")
	})
}

// slDenied checks that pod cannot reach origin.
func slDenied(t *testing.T, pod, origin string) {
	t.Helper()
	if out, err := slFetch(pod, origin); err == nil {
		t.Errorf("%s reached %s, which no policy selecting it allows: %s", pod, origin, out)
	}
}

// Isolated: its own namespace and SandboxClass.
func TestSandboxLabel(t *testing.T) {
	parallelSuite(t, guestMiB(3, 256), slNS)
	if out, err := crRun("", "--context", crCtx, "get", "validatingadmissionpolicy", "boxe-sandbox-label"); err != nil {
		t.Fatalf("this build's chart is not installed (make deploy): %s", out)
	}
	t.Cleanup(func() {
		if os.Getenv("BOXE_E2E_KEEP") != "" {
			return
		}
		_, _ = crRun("", "--context", crCtx, "delete", "namespace", slNS, "--ignore-not-found", "--wait=false")
		_, _ = crRun("", "--context", crCtx, "delete", "sandboxclasses.boxe.boxeai.github.io", "sl-agent", "--ignore-not-found")
	})
	e2eCreateSandboxNS(t, slNS)
	if out, err := crRun("", "--context", crCtx, "apply", "-f", "test/e2e/sblabel/objects.yaml"); err != nil {
		t.Fatalf("apply: %v\n%s", err, out)
	}
	slMust(t, "", "wait", "--for=condition=Ready", "pod/sl-origin", "--timeout=3m")
	waitServiceEndpoints(t, slNS, 2*time.Minute)
	crEventually(t, time.Minute, "class sl-agent Accepted", func() bool {
		out, _ := crRun("", "--context", crCtx, "get", "sandboxclasses.boxe.boxeai.github.io", "sl-agent", "-o", `jsonpath={.status.conditions[?(@.type=="Accepted")].status}`)
		return strings.TrimSpace(out) == "True"
	})

	t.Run("admission", func(t *testing.T) {
		pod := `apiVersion: v1
kind: Pod
metadata: {name: sl-forged, labels: {boxe.dev/sandbox: sl-a}}
spec: {containers: [{name: main, image: x}]}
`
		out, err := slAs(pod, "create", "--dry-run=server", "-f", "-")
		crRefused(t, "boxe-sandbox-label", out, err)
		tmpl := `apiVersion: extensions.agents.x-k8s.io/v1beta1
kind: SandboxTemplate
metadata: {name: sl-forged}
spec:
  podTemplate:
    metadata: {labels: {boxe.dev/sandbox: sl-a}}
    spec: {containers: [{name: main, image: x}]}
`
		out, err = slAs(tmpl, "create", "--dry-run=server", "-f", "-")
		crRefused(t, "boxe-backend-writer", out, err)
		// agent-sandbox copies a claim's additionalPodMetadata onto the pod.
		claim := `apiVersion: extensions.agents.x-k8s.io/v1beta1
kind: SandboxClaim
metadata: {name: sl-forged}
spec:
  warmPoolRef: {name: sl-any}
  additionalPodMetadata: {labels: {boxe.dev/sandbox: sl-a}}
`
		out, err = slAs(claim, "create", "--dry-run=server", "-f", "-")
		crRefused(t, "boxe-backend-writer", out, err)
	})

	for _, n := range []string{"sl-a", "sl-b"} {
		slMust(t, scBox(n, "{className: sl-agent, args: [sleep, infinity]}"), "create", "-f", "-")
	}
	ready := func(name string) string {
		t.Helper()
		crEventually(t, 6*time.Minute, "Sandbox "+name+" Ready", func() bool {
			if r := slGet(scRes, name, `{.status.conditions[?(@.type=="Claimed")].status}`); r == "False" {
				t.Fatalf("Sandbox %s: %s", name, slGet(scRes, name, `{.status.conditions[?(@.type=="Claimed")].message}`))
			}
			return slGet(scRes, name, "{.status.phase}") == "Ready"
		})
		return slGet(scRes, name, "{.status.pod}")
	}
	podA, podB := ready("sl-a"), ready("sl-b")

	t.Run("selects-one-sandbox", func(t *testing.T) {
		if got := slGet(scRes, "sl-a", `{.status.labels.boxe\.dev/sandbox} {.status.egressPolicies[*].name}={.status.egressPolicies[*].accepted}`); got != "sl-a sl-a=True" {
			t.Errorf("sl-a status %q, want label sl-a and policy sl-a", got)
		}
		if got := slGet(scRes, "sl-b", `{.status.labels.boxe\.dev/sandbox} {.status.egressPolicies}`); got != "sl-b" {
			t.Errorf("sl-b status %q, want label sl-b and no policy", got)
		}
		// Derived, not written: the pod itself has no such label.
		if got := slGet("pod", podA, `{.metadata.labels.boxe\.dev/sandbox}`); got != "" {
			t.Errorf("sl-a's pod carries boxe.dev/sandbox=%q", got)
		}
		slReaches(t, podA, "sl-origin-a")
		slDenied(t, podA, "sl-origin-t")
		slDenied(t, podB, "sl-origin-a")
	})

	// Only boxe-controller may write a warm pool, and so point one at
	// sl-a's rendered template: a cluster admin is refused. Done anyway (here as
	// boxe-controller), the pod has sl-a's template and labels, but its
	// binding names the claim, sl-thief, so sl-a's policy does not select
	// it.
	t.Run("template-reuse", func(t *testing.T) {
		uid := slGet(scRes, "sl-a", "{.metadata.uid}")
		pool := "apiVersion: extensions.agents.x-k8s.io/v1beta1\nkind: SandboxWarmPool\nmetadata: {name: sl-steal}\n" +
			"spec: {replicas: 0, sandboxTemplateRef: {name: boxe-" + uid + "}}\n"
		out, err := slAs(pool, "create", "-f", "-")
		crRefused(t, "boxe-backend-writer", out, err)
		slMust(t, pool, append(asBoxeController, "create", "-f", "-")...)
		thiefClaim := "apiVersion: extensions.agents.x-k8s.io/v1beta1\nkind: SandboxClaim\nmetadata: {name: sl-thief}\nspec: {warmPoolRef: {name: sl-steal}}\n"
		slMust(t, thiefClaim, append(asBoxeController, "create", "-f", "-")...)
		var pod string
		crEventually(t, 6*time.Minute, "sl-thief's pod running", func() bool {
			claimUID := slGet("sandboxclaim", "sl-thief", "{.metadata.uid}")
			pod = slGet("sandboxclaim", "sl-thief", "{.status.sandbox.name}")
			return pod != "" && slGet("pod", pod, `{.metadata.labels.agents\.x-k8s\.io/claim-uid} {.status.phase}`) == claimUID+" Running"
		})
		if got := slGet("pod", pod, `{.metadata.labels.boxe\.dev/class} {.metadata.labels.boxe\.dev/sandbox}`); got != "sl-agent" {
			t.Errorf("sl-thief's pod labels %q, want sl-a's template's (class sl-agent, no boxe.dev/sandbox)", got)
		}
		// Its own policy applies (so it has an identity and egress at all),
		// sl-a's does not.
		slReaches(t, pod, "sl-origin-t")
		slDenied(t, pod, "sl-origin-a")
	})
}
