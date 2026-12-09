//go:build e2e

// CA rotation end to end, for the Sandbox CA, from inside Kata Guests through
// the real Egress Gateway: the gateway verifies every Sandbox Certificate
// against ClusterTrustBundle boxe.dev:sandbox-identity:primary, which
// boxe-ca-rotate keeps (internal/carotation).
//
//  1. Guest A gets its certificate from the current CA (CA1).
//  2. cert-manager issues a new root (its source Secret is deleted, so it
//     issues again). A rotation run adds it, inactive: the bundle holds both
//     roots, CA1 still signs, A keeps working.
//  3. After the age-in a run activates it. Guest B, created now, gets a
//     certificate from CA2 and works; A, on CA1, still works.
//  4. After the age-out a run removes CA1. The negative case: once the
//     gateways have loaded the new bundle and are restarted (a connection
//     made before keeps working: the bundle is checked at the handshake),
//     A's certificate, still unexpired, is refused, because its root left
//     the bundle; B keeps working. So the overlap is what kept A working
//     through the rotation.
//
// The rotation runs are Jobs the test starts with a short age-in and
// age-out, as the boxe-ca-rotate service account, while the CronJob is
// suspended. A rotation already under way is finished first with those
// ages, so Sandboxes older than the test whose certificate came from a
// retired root lose egress until boxe-node renews it. The cluster ends on
// the new Sandbox CA, as after any rotation.
// Needs internet access to example.com. Namespace boxe-e2e-carot
// (BOXE_E2E_KEEP=1 keeps it).
//
//	go test -tags e2e ./test/e2e/ -run TestCARotation -count=1 -v
package e2e

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

const (
	carNS     = "boxe-e2e-carot"
	carSys    = "boxe-system"
	carPool   = "boxe-identity-ca"
	carSource = "boxe-identity-ca-source"
	carBundle = "boxe.dev:sandbox-identity:primary"
	// The rotate Job's ages. The test waits on the gateways themselves for
	// propagation, so the ages only need to outlast one rotate Job run (the
	// "before the age-in ends" check).
	carAgeIn  = 30 * time.Second
	carAgeOut = 30 * time.Second
)

func carKubectlTry(stdin string, args ...string) (string, error) {
	cmd := exec.Command("kubectl", append([]string{"--context", "kind-boxe"}, args...)...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func carKubectl(t *testing.T, stdin string, args ...string) string {
	t.Helper()
	out, err := carKubectlTry(stdin, args...)
	if err != nil {
		t.Fatalf("kubectl %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return out
}

func carEventually(t *testing.T, timeout time.Duration, what string, cond func() (bool, string)) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	last := ""
	for {
		ok, detail := cond()
		if ok {
			t.Logf("ok: %s", what)
			return
		}
		last = detail
		if time.Now().After(deadline) {
			t.Fatalf("timed out after %s waiting for %s; last: %s", timeout, what, last)
		}
		time.Sleep(3 * time.Second)
	}
}

type carPoolState struct {
	Active string
	CAs    []string
}

func carReadPool(t *testing.T) carPoolState {
	t.Helper()
	b64 := carKubectl(t, "", "-n", carSys, "get", "secret", carPool, "-o", `jsonpath={.data.pool\.json}`)
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		t.Fatal(err)
	}
	var p struct {
		ActiveForSigning string
		CAs              []struct{ ID string }
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatal(err)
	}
	s := carPoolState{Active: p.ActiveForSigning}
	for _, c := range p.CAs {
		s.CAs = append(s.CAs, c.ID)
	}
	return s
}

func carBundleRoots(t *testing.T) int {
	t.Helper()
	return strings.Count(carKubectl(t, "", "get", "clustertrustbundle", carBundle, "-o", "jsonpath={.spec.trustBundle}"), "BEGIN CERTIFICATE")
}

// carRotate runs one rotation step for the Sandbox CA as a Job, with the
// test's ages, and fails the test if the run fails.
// carGatewayRoots waits until every boxe-egress pod's mounted Sandbox CA
// bundle holds want roots.
func carGatewayRoots(t *testing.T, want string) {
	t.Helper()
	carEventually(t, 3*time.Minute, "every gateway holds "+want+" Sandbox CA root(s)", func() (bool, string) {
		pods := strings.Fields(carKubectl(t, "", "-n", carSys, "get", "pods", "-l", "app.kubernetes.io/name=boxe-egress", "-o", "name"))
		var counts []string
		ok := len(pods) > 0
		for _, p := range pods {
			n, err := carKubectlTry("", "-n", carSys, "exec", p, "-c", "envoy", "--", "sh", "-c", "grep -c BEGIN /var/run/boxe-id/sandbox-ca.pem")
			n = strings.TrimSpace(n)
			counts = append(counts, p+"="+n)
			ok = ok && err == nil && n == want
		}
		return ok, strings.Join(counts, " ")
	})
}

func carRotate(t *testing.T, image string, n int) {
	t.Helper()
	name := fmt.Sprintf("e2e-carot-%d-%d", time.Now().Unix(), n)
	job := fmt.Sprintf(`apiVersion: batch/v1
kind: Job
metadata: {name: %s, namespace: %s, labels: {app.kubernetes.io/name: e2e-carot}}
spec:
  backoffLimit: 0
  ttlSecondsAfterFinished: 600
  template:
    spec:
      serviceAccountName: boxe-ca-rotate
      restartPolicy: Never
      nodeSelector: {kubernetes.io/hostname: boxe-control-plane}
      securityContext: {runAsNonRoot: true, seccompProfile: {type: RuntimeDefault}}
      containers:
      - name: rotate
        image: %s
        args: [rotate, --config=/etc/boxe-ca/config.json, --ca=sandbox-identity]
        securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
        volumeMounts: [{name: config, mountPath: /etc/boxe-ca, readOnly: true}]
      volumes: [{name: config, configMap: {name: e2e-carot}}]
`, name, carSys, image)
	carKubectl(t, job, "apply", "-f", "-")
	out, err := carKubectlTry("", "-n", carSys, "wait", "--for=condition=Complete", "job/"+name, "--timeout=120s")
	logs, _ := carKubectlTry("", "-n", carSys, "logs", "job/"+name)
	t.Logf("rotation run %d: %s", n, strings.TrimSpace(logs))
	if err != nil {
		t.Fatalf("rotation run %d did not complete: %v\n%s", n, err, out)
	}
}

// carCurl is one HTTPS request from a Guest through the Egress Gateway; it
// returns the HTTP status, or "000" when the connection failed.
func carCurl(sandbox string) string {
	// Stdout only: kubectl exec reports curl's exit status on stderr.
	out, _ := exec.Command("kubectl", "--context", "kind-boxe", "-n", carNS, "exec", sandbox, "-c", "main", "--",
		"curl", "-s", "-o", "/dev/null", "-m", "10", "-w", "%{http_code}", "https://example.com/").Output()
	return strings.TrimSpace(string(out))
}

func carSandbox(t *testing.T, name string) {
	t.Helper()
	carKubectl(t, fmt.Sprintf(`apiVersion: boxe.boxeai.github.io/v1alpha1
kind: Sandbox
metadata: {name: %s, namespace: %s}
spec:
  className: e2e-carot
  args: [sleep, infinity]
`, name, carNS), "apply", "-f", "-")
	carKubectl(t, "", "-n", carNS, "wait", "--for=condition=Ready", "sandbox.boxe.boxeai.github.io/"+name, "--timeout=300s")
	carEventually(t, 2*time.Minute, name+" reaches example.com", func() (bool, string) {
		code := carCurl(name)
		return code == "200", code
	})
}

// Disruptive, runs alone: suspends the CronJob boxe-ca-rotate and rotates the cluster's Sandbox CA.
func TestCARotation(t *testing.T) {
	image := strings.TrimSpace(carKubectl(t, "", "-n", carSys, "get", "cronjob", "boxe-ca-rotate", "-o",
		"jsonpath={.spec.jobTemplate.spec.template.spec.containers[0].image}"))

	// The CronJob stays out of the way while the test steps the rotation.
	carKubectl(t, "", "-n", carSys, "patch", "cronjob", "boxe-ca-rotate", "-p", `{"spec":{"suspend":true}}`)
	t.Cleanup(func() {
		_, _ = carKubectlTry("", "-n", carSys, "patch", "cronjob", "boxe-ca-rotate", "-p", `{"spec":{"suspend":false}}`)
		_, _ = carKubectlTry("", "-n", carSys, "delete", "configmap", "e2e-carot", "--ignore-not-found")
		if os.Getenv("BOXE_E2E_KEEP") == "" {
			_, _ = carKubectlTry("", "delete", "namespace", carNS, "--ignore-not-found", "--wait=false")
			_, _ = carKubectlTry("", "delete", "sandboxclass.boxe.boxeai.github.io", "e2e-carot", "--ignore-not-found")
		}
	})
	cfg, _ := json.Marshal(map[string]any{"namespace": carSys, "cas": []map[string]string{{
		"name": "sandbox-identity", "sourceSecret": carSource, "poolSecret": carPool,
		"ageIn": carAgeIn.String(), "ageOut": carAgeOut.String(),
	}}})
	carKubectl(t, "", "-n", carSys, "create", "configmap", "e2e-carot", "--from-literal=config.json="+string(cfg))

	e2eCreateTeamNS(t, carNS)
	carKubectl(t, fmt.Sprintf(`apiVersion: v1
kind: Namespace
metadata: {name: %[1]s, labels: {boxe.dev/team: "true"}}
---
apiVersion: boxe.boxeai.github.io/v1alpha1
kind: SandboxClass
metadata: {name: e2e-carot}
spec:
  runtimeClassName: kata-qemu
  image: {default: "curlimages/curl:8.17.0"}
  resources:
    default: {cpu: 500m, memory: 512Mi}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: use-e2e-carot, namespace: %[1]s}
rules:
- {apiGroups: [boxe.boxeai.github.io], resources: [sandboxclasses], resourceNames: [e2e-carot], verbs: [use]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: use-e2e-carot, namespace: %[1]s}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: use-e2e-carot}
subjects: [{apiGroup: rbac.authorization.k8s.io, kind: Group, name: "system:authenticated"}]
---
apiVersion: boxe.boxeai.github.io/v1alpha1
kind: EgressPolicy
metadata: {name: e2e-carot, namespace: %[1]s}
spec:
  sandboxSelector: {matchLabels: {boxe.dev/class: e2e-carot}}
  rules:
  - https:
      hosts: [example.com]
      routes: [{methods: [GET]}]
`, carNS), "apply", "-f", "-")

	// A rotation already under way (an upgrade from init-Job pools starts
	// one) is finished first, with the test's short ages.
	for n := 0; len(carReadPool(t).CAs) != 1; n++ {
		if n > 8 {
			t.Fatalf("the Sandbox CA pool did not settle to one CA: %+v", carReadPool(t))
		}
		carRotate(t, image, 100+n)
		if len(carReadPool(t).CAs) != 1 {
			time.Sleep(carAgeIn)
		}
	}

	// 1. A on the current CA.
	before := carReadPool(t)
	carSandbox(t, "car-a")

	// 2. A new root from cert-manager joins, inactive.
	oldCrt := carKubectl(t, "", "-n", carSys, "get", "secret", carSource, "-o", `jsonpath={.data.tls\.crt}`)
	carKubectl(t, "", "-n", carSys, "delete", "secret", carSource)
	carEventually(t, 2*time.Minute, "cert-manager issues a new Sandbox CA root", func() (bool, string) {
		crt, err := carKubectlTry("", "-n", carSys, "get", "secret", carSource, "-o", `jsonpath={.data.tls\.crt}`)
		return err == nil && crt != "" && crt != oldCrt, strings.TrimSpace(crt)
	})
	carRotate(t, image, 1)
	addedAt := time.Now()
	added := carReadPool(t)
	if added.Active != before.Active || len(added.CAs) != 2 || carBundleRoots(t) != 2 {
		t.Fatalf("after the add: pool %+v, bundle %d roots; want both roots trusted and %s still signing", added, carBundleRoots(t), before.Active)
	}
	newCA := added.CAs[1]
	if code := carCurl("car-a"); code != "200" {
		t.Fatalf("A failed with the new root added: %s", code)
	}
	carRotate(t, image, 2) // before the age-in ends: no change
	if p := carReadPool(t); p.Active != before.Active {
		t.Fatalf("activated before the age-in ended: %+v", p)
	}
	if time.Since(addedAt) >= carAgeIn {
		t.Fatalf("the second rotate ran %s after the add, past the %s age-in: the no-change check proved nothing", time.Since(addedAt).Round(time.Second), carAgeIn)
	}

	// 3. After the age-in the new CA signs; B gets a certificate from it.
	// The age-in is what lets every gateway trust the new root before it
	// signs: wait for them to hold both roots, then for the age-in.
	carGatewayRoots(t, "2")
	time.Sleep(time.Until(addedAt.Add(carAgeIn + 2*time.Second)))
	carRotate(t, image, 3)
	activatedAt := time.Now()
	if p := carReadPool(t); p.Active != newCA || len(p.CAs) != 2 || carBundleRoots(t) != 2 {
		t.Fatalf("after the age-in: pool %+v; want %s signing, both trusted", p, newCA)
	}
	carSandbox(t, "car-b")
	if code := carCurl("car-a"); code != "200" {
		t.Fatalf("A (old CA) failed after the new CA started signing: %s", code)
	}

	// 4. After the age-out the old root leaves; A's certificate is refused.
	time.Sleep(time.Until(activatedAt.Add(carAgeOut + 2*time.Second)))
	carRotate(t, image, 4)
	if p := carReadPool(t); p.Active != newCA || len(p.CAs) != 1 || carBundleRoots(t) != 1 {
		t.Fatalf("after the age-out: pool %+v, bundle %d roots; want only %s", p, carBundleRoots(t), newCA)
	}
	// The bundle is checked at the TLS handshake: a gateway connection A's
	// Tunnel made before Envoy loaded the new bundle keeps carrying its
	// CONNECTs until it closes or A's certificate expires. Wait for every
	// gateway to hold only the new root, then restart them, so A must
	// handshake again with its old certificate.
	carGatewayRoots(t, "1")
	carKubectl(t, "", "-n", carSys, "rollout", "restart", "deploy/boxe-egress")
	carKubectl(t, "", "-n", carSys, "rollout", "status", "deploy/boxe-egress", "--timeout=300s")
	carEventually(t, 3*time.Minute, "the gateway refuses A's certificate once its root left the bundle", func() (bool, string) {
		code := carCurl("car-a")
		return code == "000", code
	})
	if code := carCurl("car-b"); code != "200" {
		t.Fatalf("B (new CA) failed after the old root was removed: %s", code)
	}
}
