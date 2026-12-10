//go:build e2e

// The Sandbox pod admission policy (deploy/charts/boxe/templates/boxe-sandbox-pod.yaml)
// on kind:
//
//   - the policy and its binding are installed, the binding reads
//     boxe-system/boxe-install as its parameter, and the API server
//     type-checked every expression without a warning;
//   - a Sandbox pod under runc, one that mounts its service account token,
//     one with an HTTP readiness probe and one with a TCP readiness probe
//     are each refused at admission with the rule's message;
//   - a compliant Sandbox is admitted, runs under kata-qemu and gets its
//     identity;
//   - a pod created with Sandbox markers (boxe.ai/class) under runc is refused,
//     and a pod without Sandbox markers is not affected;
//   - a pod created by hand with a controller owner reference to a Sandbox
//     that has no pod, which would bind as that Sandbox, is refused for a
//     user who may create pods in the namespace and for a cluster admin
//     (boxe-sandbox-owner); the same pod from boxe-controller is admitted.
//
// The dry runs of a Sandbox pod are made as boxe-controller (kubectl --as),
// the only writer boxe-sandbox-owner lets give a pod a Sandbox owner.
//
// TestThreatMatrix's red modes kata and token show the layers under it,
// with the binding removed by paBypass (a cleanup puts it back).
//
// Namespace boxe-e2e-podadm; BOXE_E2E_KEEP=1 keeps it.
//
//	go test -tags e2e ./test/e2e/ -run 'TestSandboxPodAdmission$' -count=1 -v -timeout 15m
package e2e

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"sigs.k8s.io/yaml"
)

const (
	paNS     = "boxe-e2e-podadm"
	paPolicy = "boxe-sandbox-pod"
	paDenied = "ValidatingAdmissionPolicy '" + paPolicy + "' with binding '" + paPolicy + "' denied request"
)

// paPod builds a Sandbox Pod YAML named name; probe is the agent
// container's readinessProbe (YAML flow), and replace edits the pod spec text.
func paPod(name, probe string, replace ...string) string {
	spec := `  runtimeClassName: kata-qemu
  automountServiceAccountToken: false
  nodeSelector: {kubernetes.io/hostname: boxe-worker}
  tolerations:
  - {key: boxe.ai/sandbox-node, operator: Exists}
  enableServiceLinks: false
  terminationGracePeriodSeconds: 0
  containers:
  - name: agent
    image: python:3.13-alpine
    command: [python3, -m, http.server, "8080"]
    resources: {limits: {memory: 256Mi}}
    readinessProbe: ` + probe + "\n"
	spec = strings.NewReplacer(replace...).Replace(spec)
	return fmt.Sprintf(`apiVersion: v1
kind: Pod
metadata:
  name: %s
  namespace: %s
  labels: {boxe.ai/class: e2e, boxe.ai/profile: e2e-podadm}
spec:
%s`, name, paNS, spec)
}

const paExecProbe = `{exec: {command: [sh, -c, "true"]}, periodSeconds: 2}`

// paSandboxPod attaches a boxe.ai/v1alpha1 Sandbox controller owner reference
// (with the given uid) to a Pod YAML.
func paSandboxPod(t *testing.T, podYAML, uid string) string {
	t.Helper()
	var pod map[string]any
	if err := yaml.Unmarshal([]byte(podYAML), &pod); err != nil {
		t.Fatal(err)
	}
	meta, _ := pod["metadata"].(map[string]any)
	meta["ownerReferences"] = []any{map[string]any{
		"apiVersion":         "boxe.ai/v1alpha1",
		"kind":               "Sandbox",
		"name":               meta["name"],
		"uid":                uid,
		"controller":         true,
		"blockOwnerDeletion": true,
	}}
	b, err := yaml.Marshal(pod)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// paBoxeController is boxe-controller, which creates every Sandbox's pod.
const paBoxeController = "system:serviceaccount:boxe-system:boxe-controller"

// paDryRun creates manifest with a server-side dry run as boxe-controller: what
// admission says of a pod it would create, nothing created.
func paDryRun(manifest string) (string, error) {
	return g4Kubectl(manifest, "create", "--as="+paBoxeController, "--dry-run=server", "-f", "-")
}

// paRequireInstalled fails unless the policy and binding are installed as
// deploy/charts/boxe/templates/boxe-sandbox-pod.yaml has them.
func paRequireInstalled(t *testing.T) {
	t.Helper()
	ref, err := dlTry("get", "validatingadmissionpolicybinding", paPolicy, "-o",
		`jsonpath={.spec.policyName} {.spec.validationActions} {.spec.paramRef.namespace}/{.spec.paramRef.name} {.spec.paramRef.parameterNotFoundAction}`)
	if err != nil {
		t.Fatalf("binding %s not installed (make deploy): %v\n%s", paPolicy, err, ref)
	}
	if want := paPolicy + ` ["Deny"] boxe-system/boxe-install Deny`; ref != want {
		t.Fatalf("binding %s: %q, want %q", paPolicy, ref, want)
	}
}

// paBypass removes the policy's binding until the test ends, for the red
// runs that show the layers under admission. The cleanup that puts it back
// is registered before the binding is deleted, and waits until a runc
// Sandbox pod is refused again.
func paBypass(t *testing.T, ns string) {
	t.Helper()
	paRequireInstalled(t)
	probe := strings.Replace(paSandboxPod(t, paPod("pa-bypass-probe", paExecProbe, "  runtimeClassName: kata-qemu\n", ""), "0b5e7c3a-9d2f-4a1b-8c6e-3f4a5b6c7d08"), "namespace: "+paNS, "namespace: "+ns, 1)
	t.Cleanup(func() {
		if out, err := g4Kubectl("", "apply", "-f", installManifest("boxe-sandbox-pod.yaml")); err != nil {
			t.Errorf("RESTORE FAILED: run make deploy: %v\n%s", err, out)
			return
		}
		dlEventually(t, time.Minute, "the admission policy is back", func() (bool, string) {
			out, err := paDryRun(probe)
			return err != nil && strings.Contains(out, paDenied), out
		})
		t.Logf("admission policy %s restored", paPolicy)
	})
	dlKubectl(t, "delete", "validatingadmissionpolicybinding", paPolicy, "--wait=true")
	dlEventually(t, time.Minute, "the admission policy is bypassed", func() (bool, string) {
		out, err := paDryRun(probe)
		return err == nil, out
	})
	t.Logf("RED RUN: admission policy %s bypassed (binding deleted) until the test ends", paPolicy)
}

// Isolated: it works in its own namespace and only reads the admission
// policy (paBypass, which removes its binding, is TestThreatMatrix's red mode).
func TestSandboxPodAdmission(t *testing.T) {
	parallelSuite(t, guestMiB(1, 256), paNS)
	e := &env{t: t, env: dockerEnv(t)}
	paRequireInstalled(t)
	dlKubectl(t, "delete", "namespace", paNS, "--ignore-not-found", "--wait=true", "--timeout=180s")
	e2eCreateSandboxNS(t, paNS)
	t.Cleanup(func() {
		if os.Getenv("BOXE_E2E_KEEP") == "" {
			_, _ = dlTry("delete", "namespace", paNS, "--ignore-not-found", "--wait=false")
		}
	})
	// The namespace's default service account (the ServiceAccount admission
	// plugin needs it before any pod is admitted).
	dlEventually(t, time.Minute, "service account default", func() (bool, string) {
		out, err := dlTry("-n", paNS, "get", "serviceaccount", "default")
		return err == nil, out
	})

	t.Run("installed-and-type-checked", func(t *testing.T) {
		dlEventually(t, time.Minute, "the policy's type-checking status", func() (bool, string) {
			out, _ := dlTry("get", "validatingadmissionpolicy", paPolicy, "-o", `jsonpath={.status.observedGeneration}/{.metadata.generation}`)
			g := strings.Split(out, "/")
			return len(g) == 2 && g[0] != "" && g[0] == g[1], out
		})
		if w := dlKubectl(t, "get", "validatingadmissionpolicy", paPolicy, "-o", `jsonpath={.status.typeChecking.expressionWarnings}`); strings.TrimSpace(w) != "" {
			t.Errorf("type-checking warnings: %s", w)
		}
		if rc := dlKubectl(t, "-n", dlInstallNS, "get", "configmap", "boxe-install", "-o", "jsonpath={.data.sandboxRuntimeClasses}"); rc != "kata-qemu" {
			t.Errorf("boxe-install sandboxRuntimeClasses %q, want kata-qemu", rc)
		}
	})

	refused := []struct{ name, sbx, pod, want string }{
		{"runc", "pa-runc", paPod("pa-runc", paExecProbe, "  runtimeClassName: kata-qemu\n", ""),
			"a Sandbox pod must run under one of the install's sandboxRuntimeClasses [kata-qemu] (ConfigMap boxe-system/boxe-install), not the node's default runtime (no runtimeClassName)"},
		{"token", "pa-token", paPod("pa-token", paExecProbe, "automountServiceAccountToken: false", "automountServiceAccountToken: true"),
			"a Sandbox pod must set automountServiceAccountToken: false (no Kubernetes credentials in the Guest)"},
		{"http-probe", "pa-http", paPod("pa-http", `{httpGet: {path: /, port: 8080}, periodSeconds: 2}`),
			"a Sandbox pod may use exec probes only (the kubelet cannot connect into a Sandbox): agent readinessProbe httpGet"},
		{"tcp-probe", "pa-tcp", paPod("pa-tcp", `{tcpSocket: {port: 8080}, periodSeconds: 2}`),
			"a Sandbox pod may use exec probes only (the kubelet cannot connect into a Sandbox): agent readinessProbe tcpSocket"},
	}
	for _, c := range refused {
		t.Run("refused-"+c.name, func(t *testing.T) {
			uid := e2eEnsureManualSandbox(t, paNS, c.sbx)
			ownedPod := paSandboxPod(t, c.pod, uid)
			// Dry run as boxe-controller, then create for real.
			out, err := paDryRun(ownedPod)
			t.Logf("dry run of the Sandbox's pod: %s", strings.TrimSpace(out))
			if err == nil || !strings.Contains(out, paDenied) || !strings.Contains(out, c.want) {
				t.Fatalf("admitted or refused otherwise (%v): %s\nwant: %s", err, out, c.want)
			}
			out, err = g4Kubectl(ownedPod, append(asBoxeController, "create", "-f", "-")...)
			if err == nil || !strings.Contains(out, paDenied) || !strings.Contains(out, c.want) {
				t.Fatalf("live create admitted or refused otherwise (%v): %s\nwant: %s", err, out, c.want)
			}
			if out, err := dlTry("-n", paNS, "get", "pod", c.sbx); err == nil {
				t.Errorf("Sandbox %s has a pod: %s", c.sbx, out)
			}
		})
	}

	t.Run("admitted-compliant-sandbox", func(t *testing.T) {
		p := paPod("pa-ok", paExecProbe)
		if out, err := paDryRun(paSandboxPod(t, p, "0b5e7c3a-9d2f-4a1b-8c6e-3f4a5b6c7d08")); err != nil {
			t.Fatalf("dry run refused: %v\n%s", err, out)
		}
		e2eApplyBackendYAML(t, p)
		dlEventually(t, 3*time.Minute, "pod pa-ok exists", func() (bool, string) {
			out, err := dlTry("-n", paNS, "get", "pod", "pa-ok")
			return err == nil, out
		})
		e.waitPodReady(paNS, "pa-ok", 5*time.Minute)
		if rc := e.jsonpath("pod", "pa-ok", paNS, "{.spec.runtimeClassName}"); rc != "kata-qemu" {
			t.Errorf("pa-ok runs under %q", rc)
		}
		if fenced := e.jsonpath("pod", "pa-ok", paNS, "{.metadata.labels['boxe\\.ai/fenced']}"); fenced != "true" {
			t.Errorf("pa-ok boxe.ai/fenced = %q, want true", fenced)
		}
	})

	t.Run("refused-impersonating-pod", func(t *testing.T) {
		// Created for real (no dry run): a pod with a Sandbox's class label
		// but no owner, under runc, submitted as boxe-controller so
		// boxe-sandbox-pod itself denies it.
		pod := fmt.Sprintf(`apiVersion: v1
kind: Pod
metadata:
  name: pa-impostor
  namespace: %s
  labels: {boxe.ai/class: e2e, boxe.ai/profile: e2e-podadm}
spec:
  automountServiceAccountToken: false
  containers: [{name: c, image: python:3.13-alpine, command: [sleep, "60"], resources: {limits: {memory: 64Mi}}}]
`, paNS)
		out, err := g4Kubectl(pod, append(asBoxeController, "create", "-f", "-")...)
		t.Logf("create: %s", strings.TrimSpace(out))
		if err == nil || !strings.Contains(out, paDenied) || !strings.Contains(out, "not the node's default runtime") {
			t.Fatalf("impersonating pod admitted or refused otherwise (%v): %s", err, out)
		}
	})

	t.Run("plain-pod-unaffected", func(t *testing.T) {
		pod := fmt.Sprintf(`apiVersion: v1
kind: Pod
metadata: {name: pa-plain, namespace: %s, labels: {boxe.ai/credential-client: "true"}}
spec:
  containers:
  - name: c
    image: python:3.13-alpine
    readinessProbe: {httpGet: {path: /, port: 8080}}
    livenessProbe: {tcpSocket: {port: 8080}}
    resources: {limits: {memory: 64Mi}}
`, paNS)
		if out, err := g4Kubectl(pod, "create", "--dry-run=server", "-f", "-"); err != nil {
			t.Fatalf("a pod without Sandbox markers was refused: %v\n%s", err, out)
		}
	})

	t.Run("refused-pod-owned-by-a-podless-sandbox", func(t *testing.T) {
		// A Sandbox that has no pod, and a compliant pod of its name with a
		// controller owner reference to it by UID: what the binding would take
		// for its pod.
		const name = "pa-podless"
		uid := e2eEnsureManualSandbox(t, paNS, name)
		base := strings.Replace(paPod(name, paExecProbe), "  labels: {boxe.ai/class: e2e, boxe.ai/profile: e2e-podadm}\n", "", 1)
		pod := paSandboxPod(t, base, uid)
		// A user who may create pods in the namespace, and a cluster admin:
		// refused, for real (no dry run).
		dlKubectl(t, "-n", paNS, "create", "rolebinding", "pa-pod-writer", "--clusterrole=edit", "--user=pa-mallory")
		for _, who := range []string{"pa-mallory", ""} {
			args := []string{"create", "-f", "-"}
			if who != "" {
				args = append(args, "--as="+who)
			}
			out, err := g4Kubectl(pod, args...)
			t.Logf("create as %q: %s", who, strings.TrimSpace(out))
			if err == nil || !strings.Contains(out, "ValidatingAdmissionPolicy 'boxe-sandbox-owner'") ||
				!strings.Contains(out, "only boxe-controller may give a pod an owner reference to Sandbox "+name) {
				t.Fatalf("as %q: a pod owned by Sandbox %s admitted or refused otherwise (%v): %s", who, name, err, out)
			}
		}
		if out, err := dlTry("-n", paNS, "get", "pod", name); err == nil {
			t.Fatalf("Sandbox %s has a pod: %s", name, out)
		}
		// The same pod from boxe-controller passes admission.
		if out, err := paDryRun(pod); err != nil {
			t.Errorf("boxe-controller refused: %v\n%s", err, out)
		}
	})
}
