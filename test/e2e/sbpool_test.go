//go:build e2e

// SandboxPool end-to-end: warm starts on kind, from inside Kata Guests.
// Objects in test/e2e/sbpool/objects.yaml, namespace boxe-e2e-sbpool;
// users are impersonated by kubectl --as. It shows:
//
//   - creating a pool needs use on its class: sp-bob, without it, is
//     refused (boxe-sandbox-class-use);
//   - the pool keeps a warm VM of its class, which has no identity and no
//     egress: no creator stamp, no claim label, and a request from inside
//     it to an origin the class's EgressPolicy allows fails;
//   - nobody but boxe-controller may claim from the pool directly: sp-alice,
//     who may use the class and create claims, is refused
//     (boxe-backend-claim);
//   - nobody but boxe-controller may write a warm pool on the pool's
//     rendered template: sp-alice, who may create warm pools, and a cluster
//     admin are refused (boxe-backend-warm-pool); a warm pool on a
//     hand-written template is not;
//   - a Sandbox whose spec is exactly {className} takes that warm VM: its
//     pod UID is the warm pod's, its status says pool sp-pool and launch
//     Warm, and from inside the Guest it has its SPIFFE ID, a recorded
//     certificate, its creator's stamp, and the class's egress;
//   - the pool makes another warm VM;
//   - a Sandbox with any other field starts cold from its own rendering and
//     leaves the warm VM alone;
//   - the pool follows its class: a change to the class's labels reaches a
//     warm VM when a Sandbox takes it, and a change to its pod replaces the
//     warm VM and leaves the claimed one running;
//   - deleting the pool deletes its warm VM and leaves the Sandbox Ready.
//
// BOXE_E2E_KEEP=1 keeps the namespace and class.
//
//	go test -tags e2e ./test/e2e/ -run SandboxPool -count=1 -v
package e2e

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

const (
	spNS    = "boxe-e2e-sbpool"
	spPools = "sandboxpools.boxe.boxeai.github.io"
	spBoxes = "sandboxes.boxe.boxeai.github.io"
	spAlice = "sp-alice"
)

func spAs(user, stdin string, args ...string) (string, error) {
	a := []string{"--context", crCtx, "-n", spNS}
	if user != "" {
		a = append(a, "--as="+user)
	}
	return crRun(stdin, append(a, args...)...)
}

func spMust(t *testing.T, user, stdin string, args ...string) string {
	t.Helper()
	out, err := spAs(user, stdin, args...)
	if err != nil {
		t.Fatalf("as %q: kubectl %s: %v\n%s", user, strings.Join(args, " "), err, out)
	}
	return out
}

func spGet(res, name, path string) string {
	out, _ := spAs("", "", "get", res, name, "-o", "jsonpath="+path)
	return strings.TrimSpace(out)
}

// spWarmPods are the namespace's unclaimed warm pods that are not being
// deleted, as name=uid=phase.
func spWarmPods() []string {
	out, _ := spAs("", "", "get", "pods", "-l", "agents.x-k8s.io/warm-pool-sandbox,!agents.x-k8s.io/claim-uid",
		"-o", `jsonpath={range .items[*]}{.metadata.name}={.metadata.uid}={.status.phase}={.metadata.deletionTimestamp}{"\n"}{end}`)
	var pods []string
	for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
		if f := strings.Split(l, "="); len(f) == 4 && f[3] == "" {
			pods = append(pods, strings.Join(f[:3], "="))
		}
	}
	return pods
}

// spOneWarm waits for exactly one Running unclaimed warm pod and returns
// its name and UID.
func spOneWarm(t *testing.T, not string) (string, string) {
	t.Helper()
	var name, uid string
	crEventually(t, 6*time.Minute, "one running warm pod", func() bool {
		pods := spWarmPods()
		if len(pods) != 1 {
			return false
		}
		f := strings.Split(pods[0], "=")
		if len(f) != 3 || f[2] != "Running" || f[1] == not {
			return false
		}
		name, uid = f[0], f[1]
		return true
	})
	return name, uid
}

func spBox(name, spec string) string {
	return fmt.Sprintf("apiVersion: boxe.boxeai.github.io/v1alpha1\nkind: Sandbox\nmetadata: {name: %s}\nspec: %s\n", name, spec)
}

func spReady(t *testing.T, name string) {
	t.Helper()
	crEventually(t, 6*time.Minute, "Sandbox "+name+" Ready", func() bool {
		if r := spGet(spBoxes, name, `{.status.conditions[?(@.type=="Claimed")].status}`); r == "False" {
			t.Fatalf("Sandbox %s: %s", name, spGet(spBoxes, name, `{.status.conditions[?(@.type=="Claimed")].message}`))
		}
		return spGet(spBoxes, name, "{.status.phase}") == "Ready"
	})
}

func spCurl(pod string) (string, error) {
	return spAs("", "", "exec", pod, "-c", "main", "--", "curl", "-sS", "-m", "10", "http://sp-origin."+spNS+".svc.cluster.local/")
}

// Isolated: its own namespace and SandboxClass.
func TestSandboxPool(t *testing.T) {
	parallelSuite(t, guestMiB(3, 512), spNS)
	for _, pre := range [][]string{
		{"get", "crd", spPools},
		{"get", "validatingadmissionpolicy", "boxe-backend-claim"},
		{"get", "validatingadmissionpolicy", "boxe-backend-warm-pool"},
		{"get", "validatingadmissionpolicy", "boxe-sandbox-class-use"},
	} {
		if out, err := crRun("", append([]string{"--context", crCtx}, pre...)...); err != nil {
			t.Fatalf("this build's charts are not installed (make deploy): %s", out)
		}
	}
	td := strings.TrimSpace(func() string {
		out, _ := crRun("", "--context", crCtx, "-n", "boxe-system", "get", "configmap", "boxe-install", "-o", "jsonpath={.data.trustDomain}")
		return out
	}())
	t.Cleanup(func() {
		if os.Getenv("BOXE_E2E_KEEP") != "" {
			return
		}
		_, _ = crRun("", "--context", crCtx, "delete", "namespace", spNS, "--ignore-not-found", "--wait=false")
		_, _ = crRun("", "--context", crCtx, "delete", "sandboxclasses.boxe.boxeai.github.io", "sp-warm", "--ignore-not-found")
	})
	e2eCreateTeamNS(t, spNS)
	if out, err := crRun("", "--context", crCtx, "apply", "-f", "test/e2e/sbpool/objects.yaml"); err != nil {
		t.Fatalf("apply: %v\n%s", err, out)
	}
	spMust(t, "", "", "wait", "--for=condition=Ready", "pod/sp-origin", "--timeout=3m")
	waitServiceEndpoints(t, spNS, 2*time.Minute)
	crEventually(t, time.Minute, "class sp-warm Accepted", func() bool {
		out, _ := crRun("", "--context", crCtx, "get", "sandboxclasses.boxe.boxeai.github.io", "sp-warm", "-o", `jsonpath={.status.conditions[?(@.type=="Accepted")].status}`)
		return strings.TrimSpace(out) == "True"
	})
	pool := "apiVersion: boxe.boxeai.github.io/v1alpha1\nkind: SandboxPool\nmetadata: {name: sp-pool}\nspec: {className: sp-warm, replicas: 1}\n"

	// Without use on the class, no pool.
	out, err := spAs("sp-bob", pool, "create", "--dry-run=server", "-f", "-")
	crRefused(t, "boxe-sandbox-class-use", out, err)

	spMust(t, spAlice, pool, "create", "-f", "-")
	crEventually(t, time.Minute, "pool rendered", func() bool {
		return spGet(spPools, "sp-pool", `{.status.conditions[?(@.type=="Ready")].status}`) == "True"
	})
	warmPool := spGet(spPools, "sp-pool", "{.status.warmPool}")
	if warmPool != "boxe-"+spGet(spPools, "sp-pool", "{.metadata.uid}") {
		t.Fatalf("status.warmPool %q", warmPool)
	}
	warm, warmUID := spOneWarm(t, "")
	crEventually(t, 3*time.Minute, "pool reports its ready VM", func() bool {
		return spGet(spPools, "sp-pool", "{.status.readyReplicas}") == "1"
	})

	t.Run("warm-vm-has-no-identity", func(t *testing.T) {
		if got := spGet("pod", warm, `{.metadata.annotations.boxe\.dev/creator}`); got != "" {
			t.Errorf("the warm pod carries a creator stamp %q", got)
		}
		if out, err := spCurl(warm); err == nil || strings.Contains(out, "BOXE-SP-ORIGIN") {
			t.Errorf("the unclaimed warm VM reached the origin: %s", out)
		}
	})

	t.Run("direct-claim-refused", func(t *testing.T) {
		claim := fmt.Sprintf("apiVersion: extensions.agents.x-k8s.io/v1beta1\nkind: SandboxClaim\nmetadata: {name: sp-direct}\nspec: {warmPoolRef: {name: %s}}\n", warmPool)
		out, err := spAs(spAlice, claim, "create", "--dry-run=server", "-f", "-")
		crRefused(t, "boxe-backend-claim", out, err)
	})

	t.Run("warm-pool-on-rendered-template-refused", func(t *testing.T) {
		// The pool's template is named as its warm pool is.
		if got := spGet("sandboxtemplates.extensions.agents.x-k8s.io", warmPool, "{.metadata.name}"); got != warmPool {
			t.Fatalf("the pool's template %s: %q", warmPool, got)
		}
		wp := func(name, template string) string {
			return fmt.Sprintf("apiVersion: extensions.agents.x-k8s.io/v1beta1\nkind: SandboxWarmPool\nmetadata: {name: %s}\nspec: {replicas: 1, sandboxTemplateRef: {name: %s}}\n", name, template)
		}
		for _, who := range []string{spAlice, ""} {
			out, err := spAs(who, wp("sp-steal", warmPool), "create", "-f", "-")
			crRefused(t, "boxe-backend-warm-pool", out, err)
		}
		if out, err := spAs(spAlice, wp("sp-hand", "sp-hand-template"), "create", "--dry-run=server", "-f", "-"); err != nil {
			t.Errorf("a warm pool on a hand-written template was refused: %v\n%s", err, out)
		}
		if out, err := spAs("", "", "get", "sandboxwarmpools.extensions.agents.x-k8s.io", "sp-steal"); err == nil {
			t.Errorf("warm pool sp-steal exists: %s", out)
		}
	})

	spMust(t, spAlice, spBox("sp-warm", "{className: sp-warm}"), "create", "-f", "-")
	spReady(t, "sp-warm")

	t.Run("exact-sandbox-takes-the-warm-vm", func(t *testing.T) {
		got := spGet(spBoxes, "sp-warm", "{.status.pool} {.status.launch} {.status.warmPool} {.status.podUID}")
		if want := "sp-pool Warm " + warmPool + " " + warmUID; got != want {
			t.Fatalf("status %q, want %q", got, want)
		}
		uid := spGet(spBoxes, "sp-warm", "{.metadata.uid}")
		if out, err := spAs("", "", "get", "sandboxtemplates.extensions.agents.x-k8s.io/boxe-"+uid, "-o", "name"); err == nil {
			t.Errorf("a pooled Sandbox rendered its own template: %s", out)
		}
		if got, want := spGet(spBoxes, "sp-warm", "{.status.spiffeID} {.status.certificate.issued}"), "spiffe://"+td+"/ns/"+spNS+"/sandbox/sp-warm true"; got != want {
			t.Errorf("identity %q, want %q", got, want)
		}
		if got := spGet("pod", warm, `{.metadata.annotations.boxe\.dev/creator}`); got != spAlice {
			t.Errorf("pod creator stamp %q", got)
		}
		out, err := spCurl(warm)
		if err != nil || !strings.Contains(out, "BOXE-SP-ORIGIN") {
			t.Errorf("the claimed Guest has no egress under its class's policy: %v %s", err, out)
		}
	})

	// The pool makes another warm VM.
	warm2, warm2UID := spOneWarm(t, warmUID)
	t.Logf("pool refilled with %s", warm2)

	t.Run("override-starts-cold", func(t *testing.T) {
		spMust(t, spAlice, spBox("sp-cold", "{className: sp-warm, args: [sleep, infinity]}"), "create", "-f", "-")
		spReady(t, "sp-cold")
		uid := spGet(spBoxes, "sp-cold", "{.metadata.uid}")
		if got, want := spGet(spBoxes, "sp-cold", "{.status.pool}|{.status.launch}|{.status.warmPool}"), "|Cold|boxe-"+uid; got != want {
			t.Errorf("status %q, want %q", got, want)
		}
		if spGet(spBoxes, "sp-cold", "{.status.podUID}") == warm2UID {
			t.Error("a Sandbox with an override took the warm VM")
		}
		if pods := spWarmPods(); len(pods) != 1 || !strings.HasPrefix(pods[0], warm2+"="+warm2UID) {
			t.Errorf("warm pods %v, want %s untouched", pods, warm2)
		}
	})

	t.Run("label-change-reaches-a-claimed-warm-vm", func(t *testing.T) {
		// A change to the class's labels alone does not replace warm VMs:
		// agent-sandbox gives a VM its template's current labels when a
		// claim takes it, so policies select it by the class as it is.
		if out, err := crRun("", "--context", crCtx, "patch", "sandboxclasses.boxe.boxeai.github.io", "sp-warm", "--type=merge",
			"-p", `{"spec":{"labels":{"boxe.dev/profile":"sp-e2e","boxe.dev/rev":"two"}}}`); err != nil {
			t.Fatalf("patch class: %v %s", err, out)
		}
		gen := strings.TrimSpace(func() string {
			out, _ := crRun("", "--context", crCtx, "get", "sandboxclasses.boxe.boxeai.github.io", "sp-warm", "-o", "jsonpath={.metadata.generation}")
			return out
		}())
		crEventually(t, time.Minute, "pool rendered from the new class", func() bool {
			return spGet(spPools, "sp-pool", "{.status.class.generation}") == gen
		})
		spMust(t, spAlice, spBox("sp-relabel", "{className: sp-warm}"), "create", "-f", "-")
		spReady(t, "sp-relabel")
		if got := spGet(spBoxes, "sp-relabel", "{.status.podUID} {.status.launch}"); got != warm2UID+" Warm" {
			t.Errorf("status %q, want the warm VM booted before the label change (%s)", got, warm2UID)
		}
		crEventually(t, time.Minute, "the claimed pod carries the new label", func() bool {
			return spGet("pod", warm2, `{.metadata.labels.boxe\.dev/rev}`) == "two"
		})
	})

	t.Run("pool-follows-its-class", func(t *testing.T) {
		// A change to the pod replaces the warm VM; Sandboxes that took one
		// keep it.
		old, oldUID := spOneWarm(t, warm2UID)
		claimedPodUID := spGet(spBoxes, "sp-warm", "{.status.podUID}")
		if out, err := crRun("", "--context", crCtx, "patch", "sandboxclasses.boxe.boxeai.github.io", "sp-warm", "--type=merge",
			"-p", `{"spec":{"env":[{"name":"SP_REV","value":"two"}]}}`); err != nil {
			t.Fatalf("patch class: %v %s", err, out)
		}
		renewed, _ := spOneWarm(t, oldUID)
		if got := spGet("pod", renewed, `{.spec.containers[0].env[?(@.name=="SP_REV")].value}`); got != "two" {
			t.Errorf("the new warm VM is not of the new rendering: SP_REV=%q", got)
		}
		crEventually(t, 3*time.Minute, "the stale warm VM gone", func() bool {
			_, err := spAs("", "", "get", "pod", old, "-o", "name")
			return err != nil
		})
		if got := spGet(spBoxes, "sp-warm", "{.status.podUID} {.status.phase}"); got != claimedPodUID+" Ready" {
			t.Errorf("the claimed Sandbox changed with the class: %q", got)
		}
	})

	t.Run("pool-deletion", func(t *testing.T) {
		spMust(t, spAlice, "", "delete", spPools, "sp-pool", "--wait=true", "--timeout=2m")
		crEventually(t, 3*time.Minute, "warm VMs gone", func() bool { return len(spWarmPods()) == 0 })
		if got := spGet(spBoxes, "sp-warm", "{.status.phase}"); got != "Ready" {
			t.Errorf("sp-warm %q after its pool's deletion", got)
		}
		if out, err := spCurl(warm); err != nil || !strings.Contains(out, "BOXE-SP-ORIGIN") {
			t.Errorf("sp-warm lost egress with its pool: %v %s", err, out)
		}
	})
}
