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
// It also rotates the interception CA with a 30 s age-in and a 30 s
// age-out: the new root is in the Guest bundle before it signs, and once it
// signs a Sandbox started after it and a new process in one started before
// it complete inspected TLS. In a base-image Sandbox started before the
// rotation, the system store follows the bundle (a new process that reads
// only the system store trusts the new root, and the retired root leaves
// the store), and so does a nested container already running as a user
// other than root (the projected files are root's only; it reads
// boxe-guest-init's copy): a new process in it trusts the new root through
// the trust variables (a nested container with its own mount under
// /dev/boxe gets neither the bundle nor the variables). The negative cases:
// the roots each had loaded before the rotation, kept as a copy, fail the
// new root's leaf, and a nested container with BOXE_NESTED_TRUST=off, whose
// only roots are its image's, fails inspected TLS. Sandboxes elsewhere on the cluster whose
// processes loaded the old root lose inspected TLS after the short age-out.
//
// It suspends the CronJob boxe-ca-rotate and runs the job itself, so it
// runs alone. Needs the base image (make sandbox-base-image) and internet
// access to example.com and Docker Hub. Namespace boxe-e2e-gtrust
// (BOXE_E2E_KEEP=1 keeps it).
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
	gtSandboxOf(t, name, "e2e-gtrust", wait)
}

func gtSandboxOf(t *testing.T, name, class string, wait bool) {
	t.Helper()
	carKubectl(t, fmt.Sprintf(`apiVersion: boxe.boxeai.github.io/v1alpha1
kind: Sandbox
metadata: {name: %s, namespace: %s}
spec:
  className: %s
  args: [sleep, infinity]
`, name, gtNS, class), "apply", "-f", "-")
	if !wait {
		return
	}
	if out, err := carKubectlTry("", "-n", gtNS, "wait", "--for=condition=Ready", "sandbox.boxe.boxeai.github.io/"+name, "--timeout=300s"); err != nil {
		st, _ := carKubectlTry("", "-n", gtNS, "get", "sandbox.boxe.boxeai.github.io/"+name, "-o", "jsonpath={.status}")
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
			_, _ = carKubectlTry("", "delete", "sandboxclass.boxe.boxeai.github.io", "e2e-gtrust", "e2e-gtrust-docker", "--ignore-not-found")
		}
	})
	e2eCreateTeamNS(t, gtNS)
	carKubectl(t, fmt.Sprintf(`apiVersion: v1
kind: Namespace
metadata: {name: %[1]s, labels: {boxe.dev/team: "true"}}
---
apiVersion: boxe.boxeai.github.io/v1alpha1
kind: SandboxClass
metadata: {name: e2e-gtrust}
spec:
  runtimeClassName: kata-qemu
  image: {default: "curlimages/curl:8.17.0"}
  resources:
    default: {cpu: 500m, memory: 512Mi}
---
apiVersion: boxe.boxeai.github.io/v1alpha1
kind: SandboxClass
metadata: {name: e2e-gtrust-docker}
spec:
  runtimeClassName: kata-qemu
  image: {default: "localhost:5001/boxe/sandbox-base:dev"}
  resources:
    default: {cpu: "1", memory: 2Gi}
  security: {level: Privileged}
  disk: {mountPath: /var/lib/boxe/docker-store, size: 4Gi}
  readyCommand: [boxe-guest-ready]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: use-e2e-gtrust, namespace: %[1]s}
rules:
- {apiGroups: [boxe.boxeai.github.io], resources: [sandboxclasses], resourceNames: [e2e-gtrust, e2e-gtrust-docker], verbs: [use]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: use-e2e-gtrust, namespace: %[1]s}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: use-e2e-gtrust}
subjects: [{apiGroup: rbac.authorization.k8s.io, kind: Group, name: "system:authenticated"}]
---
apiVersion: boxe.boxeai.github.io/v1alpha1
kind: EgressPolicy
metadata: {name: e2e-gtrust, namespace: %[1]s}
spec:
  sandboxSelector: {matchLabels: {boxe.dev/class: e2e-gtrust}}
  rules:
  - https:
      hosts: [example.com]
      routes: [{methods: [GET]}]
---
apiVersion: boxe.boxeai.github.io/v1alpha1
kind: EgressPolicy
metadata: {name: e2e-gtrust-docker, namespace: %[1]s}
spec:
  sandboxSelector: {matchLabels: {boxe.dev/class: e2e-gtrust-docker}}
  rules:
  - https:
      hosts: [example.com]
      routes: [{methods: [GET]}]
  # docker pull from Docker Hub: registry API, token service, blob CDNs
  - https:
      hosts: [registry-1.docker.io, auth.docker.io, production.cloudflare.docker.com, production.cloudfront.docker.com]
`, gtNS), "apply", "-f", "-")
	if _, err := carKubectlTry("", "wait", "--for=condition=Accepted", "sandboxclass.boxe.boxeai.github.io/e2e-gtrust", "sandboxclass.boxe.boxeai.github.io/e2e-gtrust-docker", "--timeout=60s"); err != nil {
		class, _ := carKubectlTry("", "get", "sandboxclass.boxe.boxeai.github.io/e2e-gtrust", "-o", "yaml")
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
	// with kata-qemu), complete inspected TLS. In a base-image Guest started
	// before it, so do a new process that reads only the system store and a
	// new process in a nested container already running; what each had
	// loaded before does not.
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
		gtSandboxOf(t, "gt-d", "e2e-gtrust-docker", true)
		// Its 2 GiB would leave no room in the VM's Kata memory for the
		// next case's Sandbox.
		t.Cleanup(func() {
			_, _ = carKubectlTry("", "-n", gtNS, "delete", "sandbox.boxe.boxeai.github.io", "gt-d", "--wait=true", "--timeout=120s")
		})
		// The system store only (no trust variables), a frozen copy of the
		// Guest's trust (the negative case), and a new process in the
		// nested container "long", started now: its loop runs curl every
		// 3 s with the variables the runc shim gave it, each a new process
		// (the image sets its own CURL_CA_BUNDLE, which the shim leaves, so
		// the loop drops it and curl reads SSL_CERT_FILE). It runs as the
		// image's user, UID 100: in a root-level Guest the projected files
		// are readable by root only, so it reads boxe-guest-init's copy.
		storeCurl := "env -i PATH=/usr/bin:/bin curl -sS -m 15 -o /dev/null -w '%{http_code}' https://example.com/"
		frozenCurl := func(file string) string {
			return "mkdir -p /tmp/no-capath && curl -sS -m 15 --cacert " + file + " --capath /tmp/no-capath -o /dev/null https://example.com/ 2>&1; echo rc=$?"
		}
		nestedStatus := func() string {
			out, _ := carKubectlTry("", "-n", gtNS, "exec", "gt-d", "-c", "main", "--", "docker", "exec", "long", "cat", "/tmp/status")
			return strings.TrimSpace(out)
		}
		carEventually(t, 2*time.Minute, "gt-d reaches example.com through the system store", func() (bool, string) {
			out, err := carKubectlTry("", "-n", gtNS, "exec", "gt-d", "-c", "main", "--", "sh", "-c", storeCurl)
			return err == nil && strings.TrimSpace(out) == "200", out
		})
		carEventually(t, 2*time.Minute, "dockerd in gt-d answers", func() (bool, string) {
			out, err := carKubectlTry("", "-n", gtNS, "exec", "gt-d", "-c", "main", "--", "sh", "-c", "docker info >/dev/null 2>&1 && echo up || { ps; tail -20 /var/log/dockerd.log; }")
			return err == nil && strings.TrimSpace(out) == "up", out
		})
		gtExec(t, "gt-d", `docker pull -q curlimages/curl:8.17.0 >/dev/null && docker run -d --name long --entrypoint sh curlimages/curl:8.17.0 -c 'while :; do env -u CURL_CA_BUNDLE curl -sS -m 10 -o /dev/null -w "%{http_code}" https://example.com/ >/tmp/status.new 2>&1; mv /tmp/status.new /tmp/status; sleep 3; done'`)
		if uid := strings.TrimSpace(gtExec(t, "gt-d", "docker exec long id -u")); uid == "0" || uid == "" {
			t.Fatalf("the nested container runs as UID %q, want the image's non-root user", uid)
		}
		carEventually(t, time.Minute, "a non-root nested container reaches example.com before the rotation", func() (bool, string) {
			s := nestedStatus()
			return s == "200", s
		})
		// The negative case: without the shim's bundle a nested container
		// has only its image's roots, which do not verify the gateway.
		if out := gtExec(t, "gt-d", `docker run --rm -e BOXE_NESTED_TRUST=off --entrypoint sh curlimages/curl:8.17.0 -c 'curl -sS -m 15 -o /dev/null https://example.com/ 2>&1; echo rc=$?'`); !strings.Contains(out, "rc=60") {
			t.Fatalf("a nested container without the bundle (BOXE_NESTED_TRUST=off) still verifies the gateway:\n%s", out)
		}
		// A nested container that mounts something under /dev/boxe itself
		// gets neither the bundle nor variables naming it: no variable may
		// name a file that is not there.
		if out := gtExec(t, "gt-d", `echo x >/tmp/other.pem && docker run --rm -v /tmp/other.pem:/dev/boxe/other.pem --entrypoint sh curlimages/curl:8.17.0 -c 'test -e /dev/boxe/ca-bundle.pem && echo bundle; echo vars=$(env | grep -c =/dev/boxe/ca-bundle.pem)'`); strings.Contains(out, "bundle\n") || !strings.Contains(out, "vars=0") {
			t.Fatalf("a nested container with its own mount under /dev/boxe got the bundle or variables naming it:\n%s", out)
		}
		gtExec(t, "gt-d", "cp /etc/ssl/certs/ca-certificates.crt /tmp/store-before.pem && docker exec long cp /dev/boxe/ca-bundle.pem /tmp/bundle-before.pem")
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
		activatedAt := time.Now()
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
		// gt-d started before the new root: its system store and its
		// nested container follow the bundle.
		storeFPs := func() []string {
			return gtFingerprints(gtExec(t, "gt-d", "cat /etc/ssl/certs/ca-certificates.crt"))
		}
		nestedFPs := func() []string {
			return gtFingerprints(gtExec(t, "gt-d", "docker exec long cat /dev/boxe/ca-bundle.pem"))
		}
		carEventually(t, 3*time.Minute, "gt-d's system store gains the new root", func() (bool, string) {
			return slices.Contains(storeFPs(), added), ""
		})
		carEventually(t, 2*time.Minute, "a new process in gt-d reading only the system store completes inspected TLS under the new root", func() (bool, string) {
			out, err := carKubectlTry("", "-n", gtNS, "exec", "gt-d", "-c", "main", "--", "sh", "-c", storeCurl)
			return err == nil && strings.TrimSpace(out) == "200", out
		})
		carEventually(t, 2*time.Minute, "a new process in gt-d's running nested container completes inspected TLS under the new root", func() (bool, string) {
			s := nestedStatus()
			return s == "200", s
		})
		if !slices.Contains(nestedFPs(), added) {
			t.Fatal("the nested container's bundle lacks the new root")
		}
		// The negative case: what gt-d and its nested container had loaded
		// before the rotation does not trust the new root's leaf.
		if out := gtExec(t, "gt-d", frozenCurl("/tmp/store-before.pem")); !strings.Contains(out, "rc=60") {
			t.Fatalf("the system store as it was before the rotation still verifies the gateway:\n%s", out)
		}
		if out := gtExec(t, "gt-d", "docker exec long sh -c '"+frozenCurl("/tmp/bundle-before.pem")+"'"); !strings.Contains(out, "rc=60") {
			t.Fatalf("the nested container's bundle as it was before the rotation still verifies the gateway:\n%s", out)
		}
		// After the age-out the retired root leaves the store and the
		// nested container's bundle.
		time.Sleep(time.Until(activatedAt.Add(32 * time.Second)))
		step() // retired root removed
		if p := pool(); len(p) != 1 || p[0] != added {
			t.Fatalf("after the age-out the interception bundle holds %d roots, want only the new one", len(p))
		}
		carEventually(t, 3*time.Minute, "the retired root leaves gt-d's system store and its nested container's bundle", func() (bool, string) {
			s, n := storeFPs(), nestedFPs()
			return !slices.Contains(s, before[0]) && !slices.Contains(n, before[0]) && slices.Contains(s, added), ""
		})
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
		carKubectl(t, "", "-n", gtNS, "wait", "--for=condition=Ready", "sandbox.boxe.boxeai.github.io/gt-c", "--timeout=300s")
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
