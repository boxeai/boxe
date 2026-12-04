//go:build e2e

// The Guest trust bundle, from inside Kata Guests: a class-made Sandbox pod
// has no init container; its /etc/boxe/trust/ca-bundle.pem is exactly the
// public roots (every boxe.dev/public-roots ClusterTrustBundle) plus the
// interception roots, and boxe-mitm.pem the interception roots alone;
// inspected HTTPS works through the Egress Gateway. A public root published
// later is in the bundle of a Sandbox started after the next rotation run,
// and, with kata-qemu, in a running Guest's file within minutes; withdrawn,
// it leaves both.
// The negative case: with no Guest bundle (the CronJob suspended and the
// bundle deleted), a Sandbox pod cannot mount its trust volume and never
// starts; once the job publishes the bundle it does.
//
// It also rotates the interception CA with a 60 s age-in and a 120 s
// age-out: the new root is in the Guest bundle before it signs, and once it
// signs a Sandbox started after it and a new process in one started before
// it complete inspected TLS. Sandboxes elsewhere on the cluster whose
// processes loaded the old root lose inspected TLS after the short age-out.
//
// It suspends the CronJob boxe-ca-rotate and runs the job itself, so it
// runs alone. Needs internet access to example.com. Namespace
// boxe-e2e-gtrust (BOXE_E2E_KEEP=1 keeps it).
//
//	go test -tags e2e ./test/e2e/ -run TestGuestTrust -count=1 -v
package e2e

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"
)

const gtNS = "boxe-e2e-gtrust"

// gtFingerprints is the sorted SHA-256 of every certificate in a PEM bundle.
func gtFingerprints(bundle string) []string {
	var out []string
	rest := []byte(bundle)
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if b.Type == "CERTIFICATE" {
			h := sha256.Sum256(b.Bytes)
			out = append(out, hex.EncodeToString(h[:]))
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func gtBundles(t *testing.T, signer string) string {
	t.Helper()
	return carKubectl(t, "", "get", "clustertrustbundles", "-o",
		fmt.Sprintf(`jsonpath={range .items[?(@.spec.signerName=="%s")]}{.spec.trustBundle}{"\n"}{end}`, signer))
}

// gtRotate runs the rotation job once, from the CronJob's own template.
func gtRotate(t *testing.T, wantOK bool) {
	t.Helper()
	name := fmt.Sprintf("e2e-gtrust-%d", time.Now().UnixNano())
	carKubectl(t, "", "-n", carSys, "create", "job", name, "--from=cronjob/boxe-ca-rotate")
	_, err := carKubectlTry("", "-n", carSys, "wait", "--for=condition=Complete", "job/"+name, "--timeout=90s")
	logs, _ := carKubectlTry("", "-n", carSys, "logs", "job/"+name)
	t.Logf("rotation run: %s", strings.TrimSpace(logs))
	if wantOK && err != nil {
		t.Fatalf("rotation run failed: %v", err)
	}
}

func gtSandbox(t *testing.T, name string, wait bool) {
	t.Helper()
	carKubectl(t, fmt.Sprintf(`apiVersion: boxe.samueltorres.github.io/v1alpha1
kind: Sandbox
metadata: {name: %s, namespace: %s}
spec:
  className: e2e-gtrust
  args: [sleep, infinity]
`, name, gtNS), "apply", "-f", "-")
	if !wait {
		return
	}
	if out, err := carKubectlTry("", "-n", gtNS, "wait", "--for=condition=Ready", "sandbox.boxe.samueltorres.github.io/"+name, "--timeout=300s"); err != nil {
		st, _ := carKubectlTry("", "-n", gtNS, "get", "sandbox.boxe.samueltorres.github.io/"+name, "-o", "jsonpath={.status}")
		pods, _ := carKubectlTry("", "-n", gtNS, "get", "pods,sandboxclaims", "-o", "wide")
		ev, _ := carKubectlTry("", "-n", gtNS, "get", "events", "--sort-by=.lastTimestamp")
		t.Fatalf("Sandbox %s not Ready: %v %s\nstatus: %s\n%s\n%s", name, err, out, st, pods, ev)
	}
}

func gtExec(t *testing.T, sandbox, cmd string) string {
	t.Helper()
	return carKubectl(t, "", "-n", gtNS, "exec", sandbox, "-c", "main", "--", "sh", "-c", cmd)
}

// Disruptive, runs alone: suspends the CronJob boxe-ca-rotate, deletes the Guest trust bundle and rotates the interception CA.
func TestGuestTrust(t *testing.T) {
	carKubectl(t, "", "-n", carSys, "patch", "cronjob", "boxe-ca-rotate", "-p", `{"spec":{"suspend":true}}`)
	t.Cleanup(func() {
		_, _ = carKubectlTry("", "delete", "clustertrustbundle", "boxe.dev:public-roots:e2e-gtrust", "--ignore-not-found")
		_, _ = carKubectlTry("", "-n", carSys, "patch", "cronjob", "boxe-ca-rotate", "-p", `{"spec":{"suspend":false}}`)
		if os.Getenv("BOXE_E2E_KEEP") == "" {
			_, _ = carKubectlTry("", "delete", "namespace", gtNS, "--ignore-not-found", "--wait=false")
			_, _ = carKubectlTry("", "delete", "sandboxclass.boxe.samueltorres.github.io", "e2e-gtrust", "--ignore-not-found")
		}
	})
	carKubectl(t, fmt.Sprintf(`apiVersion: v1
kind: Namespace
metadata: {name: %[1]s}
---
apiVersion: boxe.samueltorres.github.io/v1alpha1
kind: SandboxClass
metadata: {name: e2e-gtrust}
spec:
  runtimeClassName: kata-qemu
  image: {default: "curlimages/curl:8.17.0"}
  resources:
    default: {cpu: 500m, memory: 512Mi}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: use-e2e-gtrust, namespace: %[1]s}
rules:
- {apiGroups: [boxe.samueltorres.github.io], resources: [sandboxclasses], resourceNames: [e2e-gtrust], verbs: [use]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: use-e2e-gtrust, namespace: %[1]s}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: use-e2e-gtrust}
subjects: [{apiGroup: rbac.authorization.k8s.io, kind: Group, name: "system:authenticated"}]
---
apiVersion: boxe.samueltorres.github.io/v1alpha1
kind: EgressPolicy
metadata: {name: e2e-gtrust, namespace: %[1]s}
spec:
  sandboxSelector: {matchLabels: {boxe.dev/class: e2e-gtrust}}
  rules:
  - https:
      hosts: [example.com]
      routes: [{methods: [GET]}]
`, gtNS), "apply", "-f", "-")
	if _, err := carKubectlTry("", "wait", "--for=condition=Accepted", "sandboxclass.boxe.samueltorres.github.io/e2e-gtrust", "--timeout=60s"); err != nil {
		class, _ := carKubectlTry("", "get", "sandboxclass.boxe.samueltorres.github.io/e2e-gtrust", "-o", "yaml")
		pods, _ := carKubectlTry("", "-n", carSys, "get", "pods", "-l", "app.kubernetes.io/name=boxe-controller", "-o", "wide")
		logs, _ := carKubectlTry("", "-n", carSys, "logs", "deploy/boxe-controller", "--tail=60")
		t.Fatalf("SandboxClass e2e-gtrust not Accepted: %v\n%s\n%s\n%s", err, class, pods, logs)
	}
	gtRotate(t, true)

	t.Run("the bundle is the public roots plus the interception roots, with no init container", func(t *testing.T) {
		gtSandbox(t, "gt-a", true)
		if ic := carKubectl(t, "", "-n", gtNS, "get", "pod", "gt-a", "-o", "jsonpath={.spec.initContainers}"); strings.TrimSpace(ic) != "" {
			t.Fatalf("the Sandbox pod has init containers: %s", ic)
		}
		want := gtFingerprints(gtBundles(t, "boxe.dev/public-roots") + gtBundles(t, "boxe.dev/egress-mitm"))
		got := gtFingerprints(gtExec(t, "gt-a", "cat /etc/boxe/trust/ca-bundle.pem"))
		if !slices.Equal(got, want) {
			t.Fatalf("the Guest bundle holds %d roots, want the %d public and interception roots", len(got), len(want))
		}
		if m := gtFingerprints(gtExec(t, "gt-a", "cat /etc/boxe/trust/boxe-mitm.pem")); !slices.Equal(m, gtFingerprints(gtBundles(t, "boxe.dev/egress-mitm"))) {
			t.Fatalf("boxe-mitm.pem is not the interception bundle")
		}
		out := gtExec(t, "gt-a", "curl -sS -m 20 -v -o /dev/null -w 'status=%{http_code}' https://example.com/ 2>&1")
		if !strings.Contains(out, "status=200") || !strings.Contains(out, "egress-mitm") {
			t.Fatalf("inspected HTTPS through the gateway:\n%s", out)
		}
	})

	t.Run("a public root published later reaches a new Sandbox", func(t *testing.T) {
		ca := newE2ECA(t)
		carKubectl(t, fmt.Sprintf(`apiVersion: certificates.k8s.io/v1
kind: ClusterTrustBundle
metadata: {name: "boxe.dev:public-roots:e2e-gtrust"}
spec:
  signerName: boxe.dev/public-roots
  trustBundle: |
%s`, indent(ca, "    ")), "apply", "-f", "-")
		gtRotate(t, true)
		fp := gtFingerprints(ca)[0]
		if !slices.Contains(gtFingerprints(gtBundles(t, "boxe.dev/guest-trust")), fp) {
			t.Fatal("the Guest bundle lacks the new public root after a rotation run")
		}
		gtSandbox(t, "gt-b", true)
		if !slices.Contains(gtFingerprints(gtExec(t, "gt-b", "cat /etc/boxe/trust/ca-bundle.pem")), fp) {
			t.Fatal("a Sandbox started after the run lacks the new public root")
		}
		// With kata-qemu the file in a running Guest follows the bundle.
		inRunning := func() (bool, string) {
			got := gtFingerprints(gtExec(t, "gt-a", "cat /etc/boxe/trust/ca-bundle.pem"))
			return slices.Contains(got, fp), fmt.Sprintf("%d roots", len(got))
		}
		carEventually(t, 2*time.Minute, "a running Guest's bundle gains the new public root", inRunning)
		carKubectl(t, "", "delete", "clustertrustbundle", "boxe.dev:public-roots:e2e-gtrust")
		gtRotate(t, true)
		if slices.Contains(gtFingerprints(gtBundles(t, "boxe.dev/guest-trust")), fp) {
			t.Fatal("the Guest bundle keeps a public root that was withdrawn")
		}
		carEventually(t, 2*time.Minute, "a running Guest's bundle loses the withdrawn root", func() (bool, string) {
			in, d := inRunning()
			return !in, d
		})
	})

	// The interception CA rotates with short ages: the new root is in the
	// Guest bundle before it signs; once it signs, a Sandbox started after
	// it, and a new process in a Guest started before it (the file follows
	// with kata-qemu), complete inspected TLS.
	t.Run("the interception CA rotates", func(t *testing.T) {
		const cm = "e2e-gtrust-mitm"
		cfg := fmt.Sprintf(`{"namespace":%q,"cas":[{"name":"egress-mitm","sourceSecret":"boxe-egress-mitm-ca-source","poolSecret":"boxe-egress-mitm-ca","ageIn":"30s","ageOut":"30s"}]}`, carSys)
		carKubectl(t, "", "-n", carSys, "create", "configmap", cm, "--from-literal=config.json="+cfg)
		t.Cleanup(func() { _, _ = carKubectlTry("", "-n", carSys, "delete", "configmap", cm, "--ignore-not-found") })
		image := strings.TrimSpace(carKubectl(t, "", "-n", carSys, "get", "cronjob", "boxe-ca-rotate", "-o",
			"jsonpath={.spec.jobTemplate.spec.template.spec.containers[0].image}"))
		step := func() {
			t.Helper()
			name := fmt.Sprintf("e2e-gtrust-mitm-%d", time.Now().UnixNano())
			carKubectl(t, fmt.Sprintf(`apiVersion: batch/v1
kind: Job
metadata: {name: %s, namespace: %s}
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
        args: [rotate, --config=/etc/boxe-ca/config.json, --ca=egress-mitm]
        securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
        volumeMounts: [{name: config, mountPath: /etc/boxe-ca, readOnly: true}]
      volumes: [{name: config, configMap: {name: %s}}]
`, name, carSys, image, cm), "apply", "-f", "-")
			if out, err := carKubectlTry("", "-n", carSys, "wait", "--for=condition=Complete", "job/"+name, "--timeout=120s"); err != nil {
				logs, _ := carKubectlTry("", "-n", carSys, "logs", "job/"+name)
				t.Fatalf("rotation run failed: %v %s\n%s", err, out, logs)
			}
		}
		pool := func() []string {
			return gtFingerprints(gtBundles(t, "boxe.dev/egress-mitm"))
		}
		// Finish any rotation under way first, with these ages.
		for n := 0; len(pool()) != 1; n++ {
			if n > 8 {
				t.Fatalf("the interception pool did not settle: %d roots", len(pool()))
			}
			step()
			if len(pool()) != 1 {
				time.Sleep(30 * time.Second)
			}
		}
		// boxe-certminter caches each host's leaf for 15 minutes, longer than
		// this test's age-out (the install's is 30 minutes): restart the
		// gateways so no leaf of a root the settling removed is served.
		restartEgress := func() {
			t.Helper()
			carKubectl(t, "", "-n", carSys, "rollout", "restart", "deploy/boxe-egress")
			carKubectl(t, "", "-n", carSys, "rollout", "status", "deploy/boxe-egress", "--timeout=300s")
		}
		restartEgress()
		gtSandbox(t, "gt-m1", true)
		before := pool()
		old := strings.TrimSpace(carKubectl(t, "", "-n", carSys, "get", "secret", "boxe-egress-mitm-ca-source", "-o", `jsonpath={.data.tls\.crt}`))
		carKubectl(t, "", "-n", carSys, "delete", "secret", "boxe-egress-mitm-ca-source")
		carEventually(t, 2*time.Minute, "cert-manager issues a new interception root", func() (bool, string) {
			crt, err := carKubectlTry("", "-n", carSys, "get", "secret", "boxe-egress-mitm-ca-source", "-o", `jsonpath={.data.tls\.crt}`)
			return err == nil && crt != "" && strings.TrimSpace(crt) != old, ""
		})
		step() // added: trusted, not signing
		addedAt := time.Now()
		after := pool()
		if len(after) != 2 {
			t.Fatalf("after the add the interception bundle holds %d roots, want 2", len(after))
		}
		var added string
		for _, fp := range after {
			if !slices.Contains(before, fp) {
				added = fp
			}
		}
		if !slices.Contains(gtFingerprints(gtBundles(t, "boxe.dev/guest-trust")), added) {
			t.Fatal("the Guest bundle lacks the new interception root before it signs")
		}
		time.Sleep(time.Until(addedAt.Add(32 * time.Second))) // the age-in
		step()                                                // activated: the new root signs
		// Restarted gateways mount the pool as it is now and hold no cached
		// leaf, so example.com's leaf is the new root's.
		restartEgress()
		gtSandbox(t, "gt-m2", true)
		for _, sb := range []string{"gt-m2", "gt-m1"} {
			carEventually(t, 2*time.Minute, sb+" completes inspected TLS under the new root", func() (bool, string) {
				out, err := carKubectlTry("", "-n", gtNS, "exec", sb, "-c", "main", "--", "curl", "-sS", "-m", "15", "-o", "/dev/null", "-w", "%{http_code}", "https://example.com/")
				return err == nil && strings.TrimSpace(out) == "200", out
			})
		}
	})

	t.Run("no Guest bundle, no Sandbox pod", func(t *testing.T) {
		t.Cleanup(func() {
			if _, err := carKubectlTry("", "get", "clustertrustbundle", "boxe.dev:guest-trust:primary"); err != nil {
				gtRotate(t, false)
			}
		})
		carKubectl(t, "", "delete", "clustertrustbundle", "boxe.dev:guest-trust:primary")
		gtSandbox(t, "gt-c", false)
		// Once the kubelet has failed to mount the bundle, the container
		// cannot have started.
		carEventually(t, 3*time.Minute, "the kubelet reports the Guest bundle missing", func() (bool, string) {
			ev, err := carKubectlTry("", "-n", gtNS, "get", "events", "--field-selector", "involvedObject.name=gt-c,reason=FailedMount", "-o", "jsonpath={.items[*].message}")
			return err == nil && strings.Contains(ev, "matched zero ClusterTrustBundles"), ev
		})
		phase := strings.TrimSpace(carKubectl(t, "", "-n", gtNS, "get", "pod", "gt-c", "-o", "jsonpath={.status.containerStatuses[0].state.running}"))
		if phase != "" {
			t.Fatalf("the main container runs without a Guest bundle: %s", phase)
		}
		events := carKubectl(t, "", "-n", gtNS, "get", "events", "--field-selector", "involvedObject.name=gt-c,reason=FailedMount", "-o", "jsonpath={.items[*].message}")
		if !strings.Contains(events, "matched zero ClusterTrustBundles") {
			t.Fatalf("no FailedMount for the Guest bundle; events: %s", events)
		}
		gtRotate(t, true)
		carKubectl(t, "", "-n", gtNS, "wait", "--for=condition=Ready", "sandbox.boxe.samueltorres.github.io/gt-c", "--timeout=300s")
	})
}

// newE2ECA is a self-signed CA certificate, PEM.
func newE2ECA(t *testing.T) string {
	t.Helper()
	out, err := exec.Command("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
		"-keyout", os.DevNull, "-subj", "/CN=boxe-e2e-gtrust", "-days", "1").Output()
	if err != nil {
		t.Fatalf("openssl: %v", err)
	}
	return string(out)
}

func indent(s, prefix string) string {
	var b strings.Builder
	for _, l := range strings.Split(strings.TrimRight(s, "\n"), "\n") {
		b.WriteString(prefix + l + "\n")
	}
	return b.String()
}
