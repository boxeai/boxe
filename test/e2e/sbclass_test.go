//go:build e2e

// End-to-end: SandboxClass and the typed boxe Sandbox on kind.
// Objects in test/e2e/sbclass/objects.yaml, namespace boxe-e2e-sbclass;
// users are impersonated by kubectl --as. It shows, from inside the Guests:
//
//   - a Sandbox of a NonRoot class runs as UID and GID 1000 with no
//     capabilities (CapEff 0) and no_new_privs, cannot mount, and its pod
//     has no service account token; a Root class's runs as UID 0 with its
//     added capability (NET_ADMIN) and without SYS_ADMIN;
//   - a NonRoot class with runAsUser and runAsGroup runs as that
//     UID and GID, still with CapEff 0 and no_new_privs, cannot change its
//     UID (SETUID dropped), and its disk is writable through fsGroup;
//   - a Sandbox's pod declares the Sandbox's own ports and no others
//     (sc-nr asks for 8080, sc-r for none);
//   - a Privileged class runs Docker in the Guest: dockerd answers and a
//     nested container runs (boxe-node registered the privileged pod, as
//     kind's Kata handler sets privileged_without_host_devices);
//   - the class labels select policies: an EgressPolicy selecting
//     boxe.dev/class: sc-nonroot lets that Sandbox reach the origin, and a
//     Sandbox of sc-root, with the same profile label, is denied;
//   - identity is unchanged: the SPIFFE ID is
//     spiffe://<td>/ns/<ns>/sandbox/<name>, boxe-node records its
//     certificate, and the pod carries the claim's creator stamp;
//   - an image outside the class's allowed list, and resources above its
//     max, are refused with condition Claimed False ImageNotAllowed or
//     ResourcesNotAllowed and no backend object or claim;
//   - the use grant is enforced: a user without use on a class is refused
//     at admission (boxe-sandbox-class-use), one with it is not;
//   - nobody but agent-sandbox's controller may put boxe.dev/class on a
//     pod (boxe-class-label), and a cluster admin may write neither a
//     template nor a claim that would carry it there (boxe-backend-writer).
//
// BOXE_E2E_KEEP=1 keeps the namespace and classes.
//
//	go test -tags e2e ./test/e2e/ -run SandboxClass -count=1 -v
package e2e

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	scNS  = "boxe-e2e-sbclass"
	scRes = "sandboxes.boxe.boxeai.github.io"
)

func scAs(user, stdin string, args ...string) (string, error) {
	a := []string{"--context", crCtx, "-n", scNS}
	if user != "" {
		a = append(a, "--as="+user)
	}
	return crRun(stdin, append(a, args...)...)
}

func scMust(t *testing.T, user, stdin string, args ...string) string {
	t.Helper()
	out, err := scAs(user, stdin, args...)
	if err != nil {
		t.Fatalf("as %q: kubectl %s: %v\n%s", user, strings.Join(args, " "), err, out)
	}
	return out
}

func scGet(name, path string) string {
	out, _ := scAs("", "", "get", scRes, name, "-o", "jsonpath="+path)
	return strings.TrimSpace(out)
}

// scBox is a boxe Sandbox named name with spec.
func scBox(name, spec string) string {
	return fmt.Sprintf("apiVersion: boxe.boxeai.github.io/v1alpha1\nkind: Sandbox\nmetadata: {name: %s}\nspec: %s\n", name, spec)
}

// scReady waits for Sandbox name to be Ready and returns its pod.
func scReady(t *testing.T, name string) string {
	t.Helper()
	crEventually(t, 6*time.Minute, "Sandbox "+name+" Ready", func() bool {
		if r := scGet(name, `{.status.conditions[?(@.type=="Claimed")].status}`); r == "False" {
			t.Fatalf("Sandbox %s: %s", name, scGet(name, `{.status.conditions[?(@.type=="Claimed")].message}`))
		}
		return scGet(name, "{.status.phase}") == "Ready"
	})
	return scGet(name, "{.status.pod}")
}

func scExec(pod string, cmd ...string) (string, error) {
	return scAs("", "", append([]string{"exec", pod, "-c", "main", "--"}, cmd...)...)
}

// Isolated: its own namespace and SandboxClasses.
func TestSandboxClass(t *testing.T) {
	parallelSuite(t, guestMiB(3, 256)+guestMiB(1, 2048), scNS)
	for _, pre := range [][]string{
		{"get", "crd", "sandboxclasses.boxe.boxeai.github.io"},
		{"get", "validatingadmissionpolicy", "boxe-sandbox-class-use"},
		{"get", "validatingadmissionpolicy", "boxe-class-label"},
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
		_, _ = crRun("", "--context", crCtx, "delete", "namespace", scNS, "--ignore-not-found", "--wait=false")
		_, _ = crRun("", "--context", crCtx, "delete", "sandboxclasses.boxe.boxeai.github.io", "sc-nonroot", "sc-root", "sc-docker", "sc-locked", "sc-uid", "--ignore-not-found")
	})
	e2eCreateTeamNS(t, scNS)
	if out, err := crRun("", "--context", crCtx, "apply", "-f", "test/e2e/sbclass/objects.yaml"); err != nil {
		t.Fatalf("apply: %v\n%s", err, out)
	}
	scMust(t, "", "", "wait", "--for=condition=Ready", "pod/sc-origin", "--timeout=3m")
	waitServiceEndpoints(t, scNS, 2*time.Minute)
	for _, c := range []string{"sc-nonroot", "sc-root", "sc-docker", "sc-locked", "sc-uid"} {
		crEventually(t, time.Minute, "class "+c+" Accepted", func() bool {
			out, _ := crRun("", "--context", crCtx, "get", "sandboxclasses.boxe.boxeai.github.io", c, "-o", `jsonpath={.status.conditions[?(@.type=="Accepted")].status}`)
			return strings.TrimSpace(out) == "True"
		})
	}

	t.Run("use-grant", func(t *testing.T) {
		// bob may create Sandboxes but use no class; alice may use
		// sc-nonroot and sc-locked, not sc-docker.
		for _, c := range []struct{ user, class string }{{"sc-bob", "sc-nonroot"}, {"sc-alice", "sc-docker"}, {"sc-bob", "sc-locked"}} {
			out, err := scAs(c.user, scBox("sc-u", "{className: "+c.class+"}"), "create", "--dry-run=server", "-f", "-")
			crRefused(t, "boxe-sandbox-class-use", out, err)
			if !strings.Contains(out, "you may not use SandboxClass "+c.class+" in namespace "+scNS) {
				t.Errorf("%s/%s: %s", c.user, c.class, out)
			}
		}
		if out, err := scAs("sc-alice", scBox("sc-u", "{className: sc-locked}"), "create", "--dry-run=server", "-f", "-"); err != nil {
			t.Errorf("alice's granted class refused: %v %s", err, out)
		}
	})

	t.Run("out-of-bounds", func(t *testing.T) {
		for _, c := range []struct{ name, spec, reason string }{
			{"sc-img", "{className: sc-locked, image: 'python:3.12-alpine'}", "ImageNotAllowed"},
			{"sc-big", "{className: sc-locked, resources: {memory: 1Gi}}", "ResourcesNotAllowed"},
			{"sc-env", "{className: sc-locked, env: [{name: SSL_CERT_FILE, value: /x}]}", "EnvNotAllowed"},
		} {
			scMust(t, "sc-alice", scBox(c.name, c.spec), "create", "-f", "-")
			crEventually(t, time.Minute, c.name+" "+c.reason, func() bool {
				return scGet(c.name, `{.status.conditions[?(@.type=="Claimed")].reason}`) == c.reason
			})
			uid := scGet(c.name, "{.metadata.uid}")
			if got := scGet(c.name, "{.status.phase}"); got != "Failed" {
				t.Errorf("%s: phase %q", c.name, got)
			}
			t.Logf("%s: %s", c.name, scGet(c.name, `{.status.conditions[?(@.type=="Claimed")].message}`))
			for _, res := range []string{"sandboxclaims.extensions.agents.x-k8s.io/" + c.name, "sandboxtemplates.extensions.agents.x-k8s.io/boxe-" + uid,
				"sandboxwarmpools.extensions.agents.x-k8s.io/boxe-" + uid} {
				if out, err := scAs("", "", "get", res, "-o", "name"); err == nil {
					t.Errorf("%s: %s exists: %s", c.name, res, out)
				}
			}
		}
	})

	t.Run("label-guard", func(t *testing.T) {
		y := `apiVersion: extensions.agents.x-k8s.io/v1beta1
kind: SandboxTemplate
metadata: {name: sc-forged}
spec:
  podTemplate:
    metadata: {labels: {boxe.dev/class: sc-nonroot}}
    spec: {containers: [{name: main, image: x}]}
`
		out, err := scAs("", y, "create", "--dry-run=server", "-f", "-")
		crRefused(t, "boxe-backend-writer", out, err)
		// agent-sandbox copies a claim's additionalPodMetadata labels onto
		// the claimed pod: a claim on a warm pool of an unlabelled template
		// would otherwise put its pod in any class. Refused to a cluster
		// admin, with the label or without.
		claim := func(labels string) string {
			return `apiVersion: extensions.agents.x-k8s.io/v1beta1
kind: SandboxClaim
metadata: {name: sc-forged}
spec:
  warmPoolRef: {name: sc-unlabelled}
  additionalPodMetadata: {labels: {` + labels + `}}
`
		}
		out, err = scAs("", claim("boxe.dev/class: sc-nonroot"), "create", "--dry-run=server", "-f", "-")
		crRefused(t, "boxe-backend-writer", out, err)
		out, err = scAs("", claim("app: x"), "create", "--dry-run=server", "-f", "-")
		crRefused(t, "boxe-backend-writer", out, err)
		pod := `apiVersion: v1
kind: Pod
metadata: {name: sc-forged, labels: {boxe.dev/class: sc-nonroot}}
spec: {containers: [{name: main, image: x}]}
`
		out, err = scAs("", pod, "create", "--dry-run=server", "-f", "-")
		crRefused(t, "boxe-class-label", out, err)
	})

	// Four running Guests, created together (cold starts in parallel).
	scMust(t, "", scBox("sc-nr", "{className: sc-nonroot, ports: [8080], args: [sleep, infinity]}"), "create", "-f", "-")
	scMust(t, "", scBox("sc-id", "{className: sc-uid, args: [sleep, infinity]}"), "create", "-f", "-")
	scMust(t, "", scBox("sc-r", "{className: sc-root, args: [sleep, infinity]}"), "create", "-f", "-")
	scMust(t, "", scBox("sc-d", "{className: sc-docker}"), "create", "-f", "-")

	t.Run("nonroot", func(t *testing.T) {
		pod := scReady(t, "sc-nr")
		out, err := scExec(pod, "sh", "-c", `echo "uid=$(id -u) gid=$(id -g)"; awk '/^(CapPrm|CapEff|NoNewPrivs):/ {print $1 $2}' /proc/self/status`)
		if err != nil {
			t.Fatalf("exec: %v %s", err, out)
		}
		t.Logf("NonRoot Guest: %s", out)
		for _, want := range []string{"uid=1000 gid=1000", "CapPrm:0000000000000000", "CapEff:0000000000000000", "NoNewPrivs:1"} {
			if !strings.Contains(out, want) {
				t.Errorf("NonRoot Guest lacks %q: %s", want, out)
			}
		}
		if out, err := scExec(pod, "sh", "-c", "mkdir -p /tmp/m && mount -t tmpfs none /tmp/m"); err == nil {
			t.Errorf("NonRoot Guest mounted a tmpfs: %s", out)
		}
		// The rendered pod: Kata, no token, the class label, the trust
		// bundle.
		got := strings.TrimSpace(scMust(t, "", "", "get", "pod", pod, "-o",
			`jsonpath={.spec.runtimeClassName} {.spec.automountServiceAccountToken} {.metadata.labels.boxe\.dev/class} {.metadata.labels.boxe\.dev/profile} {.spec.containers[0].ports[0].containerPort}`))
		if got != "kata-qemu false sc-nonroot sc-e2e 8080" {
			t.Errorf("pod %q", got)
		}
		if out, _ := scExec(pod, "sh", "-c", "ls /var/run/secrets/kubernetes.io/serviceaccount 2>&1; test -s \"$SSL_CERT_FILE\" && echo trust-ok"); !strings.Contains(out, "trust-ok") || strings.Contains(out, "token") {
			t.Errorf("token or trust: %s", out)
		}
		// Identity unchanged.
		if got, want := scGet("sc-nr", "{.status.spiffeID} {.status.certificate.issued} {.status.class.name}"), "spiffe://"+td+"/ns/"+scNS+"/sandbox/sc-nr true sc-nonroot"; got != want {
			t.Errorf("status %q, want %q", got, want)
		}
		creator := scGet("sc-nr", `{.metadata.annotations.boxe\.dev/creator}`)
		if got := strings.TrimSpace(scMust(t, "", "", "get", "pod", pod, "-o", `jsonpath={.metadata.annotations.boxe\.dev/creator}`)); got != creator || got == "" {
			t.Errorf("pod stamp %q, Sandbox's %q", got, creator)
		}
		// Selected by its class label: the origin answers.
		if got := scGet("sc-nr", "{.status.egressPolicies[*].name}={.status.egressPolicies[*].accepted}"); got != "sc-nonroot=True" {
			t.Errorf("egress policies %q", got)
		}
		crEventually(t, time.Minute, "the origin answers sc-nr", func() bool {
			out, err := scExec(pod, "wget", "-q", "-T", "10", "-O", "-", "http://sc-origin."+scNS+".svc.cluster.local/")
			return err == nil && strings.Contains(out, "BOXE-SC-ORIGIN")
		})
	})

	t.Run("root", func(t *testing.T) {
		pod := scReady(t, "sc-r")
		out, err := scExec(pod, "sh", "-c", `echo "uid=$(id -u) cap=$(awk '/^CapEff/ {print $2}' /proc/self/status)"`)
		if err != nil {
			t.Fatalf("exec: %v %s", err, out)
		}
		t.Logf("Root Guest: %s", out)
		var uid int
		var capHex string
		if _, err := fmt.Sscanf(strings.TrimSpace(out), "uid=%d cap=%s", &uid, &capHex); err != nil {
			t.Fatalf("parse %q: %v", out, err)
		}
		caps, err := strconv.ParseUint(capHex, 16, 64)
		if err != nil {
			t.Fatal(err)
		}
		const netAdmin, sysAdmin = 12, 21
		if uid != 0 || caps&(1<<netAdmin) == 0 || caps&(1<<sysAdmin) != 0 {
			t.Errorf("Root Guest uid %d CapEff %s: want 0, NET_ADMIN, no SYS_ADMIN", uid, capHex)
		}
		// No ports asked for, none declared.
		if got := strings.TrimSpace(scMust(t, "", "", "get", "pod", pod, "-o", "jsonpath={.spec.containers[0].ports}")); got != "" {
			t.Errorf("sc-r declares ports %s, asked for none", got)
		}
		// Same profile label, other class: no policy selects it.
		if got := scGet("sc-r", "{.status.egressPolicies}"); got != "" {
			t.Errorf("sc-r selected by %s", got)
		}
		if out, err := scExec(pod, "wget", "-q", "-T", "10", "-O", "-", "http://sc-origin."+scNS+".svc.cluster.local/"); err == nil {
			t.Errorf("a Sandbox no policy selects reached the origin: %s", out)
		}
	})

	// The class's own UID and GID, and nothing more.
	t.Run("nonroot-uid", func(t *testing.T) {
		pod := scReady(t, "sc-id")
		out, err := scExec(pod, "sh", "-c", `echo "uid=$(id -u) gid=$(id -g)"; awk '/^(CapPrm|CapEff|NoNewPrivs):/ {print $1 $2}' /proc/self/status; `+
			`touch /work/f && stat -c 'disk=%g' /work/f; `+
			`python3 -c 'import os; os.setuid(0)' 2>&1 | tail -1`)
		if err != nil {
			t.Fatalf("exec: %v %s", err, out)
		}
		t.Logf("NonRoot 4242:4343 Guest: %s", out)
		for _, want := range []string{"uid=4242 gid=4343", "CapPrm:0000000000000000", "CapEff:0000000000000000", "NoNewPrivs:1", "disk=4343", "PermissionError"} {
			if !strings.Contains(out, want) {
				t.Errorf("Guest lacks %q: %s", want, out)
			}
		}
		got := strings.TrimSpace(scMust(t, "", "", "get", "pod", pod, "-o",
			`jsonpath={.spec.securityContext.runAsUser} {.spec.securityContext.runAsGroup} {.spec.securityContext.fsGroup} {.spec.containers[0].securityContext.capabilities.drop}`))
		if got != `4242 4343 4343 ["ALL"]` {
			t.Errorf("pod %q", got)
		}
		if out, err := scExec(pod, "sh", "-c", "test -s \"$SSL_CERT_FILE\" && echo trust-ok"); !strings.Contains(out, "trust-ok") {
			t.Errorf("trust bundle unreadable as 4242: %v %s", err, out)
		}
	})

	t.Run("privileged-docker", func(t *testing.T) {
		pod := scReady(t, "sc-d")
		if got := strings.TrimSpace(scMust(t, "", "", "get", "pod", pod, "-o", "jsonpath={.spec.containers[0].securityContext.privileged}")); got != "true" {
			t.Fatalf("privileged %q", got)
		}
		crEventually(t, 2*time.Minute, "dockerd in the Guest", func() bool {
			_, err := scExec(pod, "docker", "info", "--format", "{{.ServerVersion}}")
			return err == nil
		})
		// An image from the Guest's own files: no registry needed.
		out, err := scExec(pod, "sh", "-ec", "tar -C / -c bin lib sbin | docker import - boxe-e2e/local:1 >/dev/null && "+
			"docker run --rm --network none boxe-e2e/local:1 /bin/sh -c 'echo nested-ok'")
		if err != nil || !strings.Contains(out, "nested-ok") {
			t.Fatalf("nested container: %v %s", err, out)
		}
		if got := scGet("sc-d", "{.status.spiffeID}"); got != "spiffe://"+td+"/ns/"+scNS+"/sandbox/sc-d" {
			t.Errorf("SPIFFE ID %q", got)
		}
	})

	// Changing the class does not touch a rendered Sandbox.
	t.Run("class-change", func(t *testing.T) {
		uid := scGet("sc-nr", "{.metadata.uid}")
		before := strings.TrimSpace(scMust(t, "", "", "get", "sandboxtemplates.extensions.agents.x-k8s.io", "boxe-"+uid, "-o", "jsonpath={.metadata.resourceVersion}"))
		if out, err := crRun("", "--context", crCtx, "patch", "sandboxclasses.boxe.boxeai.github.io", "sc-nonroot", "--type=merge", "-p", `{"spec":{"env":[{"name":"SC_CHANGED","value":"1"}]}}`); err != nil {
			t.Fatalf("patch class: %v %s", err, out)
		}
		time.Sleep(5 * time.Second)
		after := strings.TrimSpace(scMust(t, "", "", "get", "sandboxtemplates.extensions.agents.x-k8s.io", "boxe-"+uid, "-o", "jsonpath={.metadata.resourceVersion}"))
		if before != after || scGet("sc-nr", "{.status.phase}") != "Ready" {
			t.Errorf("a class change touched a rendered Sandbox: template %s -> %s, phase %s", before, after, scGet("sc-nr", "{.status.phase}"))
		}
	})
}
