//go:build e2e

// The Sandbox pod admission policy (deploy/charts/boxe/templates/boxe-sandbox-pod.yaml,
// docs/dev/contracts/sandbox-pod-admission.md) on kind:
//
//   - the policy and its binding are installed, the binding reads
//     boxe-system/boxe-install as its parameter, and the API server
//     type-checked every expression without a warning;
//   - a Sandbox under runc, one that mounts its service account token, one
//     with an HTTP readiness probe and one with a TCP readiness probe each
//     get no pod: the pod agent-sandbox would create is refused with the
//     rule's message (shown by a server-side dry run of that pod, and on the
//     Sandbox, where agent-sandbox reports it). Their templates are written
//     as boxe-controller (asBoxeController), standing in for a renderer
//     that got the pod wrong: the policy does not trust it;
//   - a compliant Sandbox is admitted, runs under kata-qemu and gets its
//     Sandbox Certificate;
//   - a pod created by hand with a Sandbox's labels (no owner) is refused;
//     a pod without Sandbox markers is not affected;
//   - a pod created by hand with a controller owner reference to a Sandbox
//     that has no pod, which would bind as that Sandbox, is refused for a
//     user who may create pods in the namespace and for a cluster admin
//     (boxe-sandbox-owner); the same pod from agent-sandbox's controller is
//     admitted.
//
// The dry runs of the pod agent-sandbox would create are made as
// agent-sandbox's controller (kubectl --as), the only writer
// boxe-sandbox-owner lets give a pod a Sandbox owner.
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

// paSandbox is the agent-sandbox Sandbox agent-sandbox makes for a claim
// (paBackend writes it as one); probe is the agent container's
// readinessProbe (YAML flow), and replace edits the pod spec text.
func paSandbox(name, probe string, replace ...string) string {
	spec := `      runtimeClassName: kata-qemu
      automountServiceAccountToken: false
      nodeSelector: {kubernetes.io/hostname: boxe-worker}
      tolerations:
      - {key: boxe.dev/sandbox-node, operator: Exists}
      - {key: boxe.dev/not-enforcing, operator: Exists}
      enableServiceLinks: false
      terminationGracePeriodSeconds: 0
      containers:
      - name: agent
        image: python:3.13-alpine
        command: [python3, -m, http.server, "8080"]
        resources: {limits: {memory: 256Mi}}
        readinessProbe: ` + probe + "\n"
	spec = strings.NewReplacer(replace...).Replace(spec)
	return fmt.Sprintf(`apiVersion: agents.x-k8s.io/v1beta1
kind: Sandbox
metadata: {name: %s, namespace: %s}
spec:
  podTemplate:
    metadata: {labels: {boxe.dev/profile: e2e-podadm}}
    spec:
%s`, name, paNS, spec)
}

const paExecProbe = `{exec: {command: [sh, -c, "true"]}, periodSeconds: 2}`

// paBackend turns a paSandbox manifest into what makes agent-sandbox create
// that Sandbox: a SandboxTemplate with its pod template, an empty warm pool
// and a claim, all of its name. agent-sandbox then creates the Sandbox and
// its pod of the same name, cold. Apply it with asBoxeController.
func paBackend(t *testing.T, sandbox string) string {
	t.Helper()
	var s map[string]any
	if err := yaml.Unmarshal([]byte(sandbox), &s); err != nil {
		t.Fatal(err)
	}
	meta, _ := s["metadata"].(map[string]any)
	tmpl, _ := s["spec"].(map[string]any)["podTemplate"].(map[string]any)
	name, ns := meta["name"], meta["namespace"]
	md := map[string]any{"name": name, "namespace": ns}
	var docs []string
	for _, o := range []map[string]any{
		{"apiVersion": "extensions.agents.x-k8s.io/v1beta1", "kind": "SandboxTemplate", "metadata": md,
			"spec": map[string]any{"networkPolicyManagement": "Unmanaged", "podTemplate": tmpl}},
		{"apiVersion": "extensions.agents.x-k8s.io/v1beta1", "kind": "SandboxWarmPool", "metadata": md,
			"spec": map[string]any{"replicas": 0, "sandboxTemplateRef": map[string]any{"name": name}}},
		{"apiVersion": "extensions.agents.x-k8s.io/v1beta1", "kind": "SandboxClaim", "metadata": md,
			"spec": map[string]any{"warmPoolRef": map[string]any{"name": name}}},
	} {
		b, err := yaml.Marshal(o)
		if err != nil {
			t.Fatal(err)
		}
		docs = append(docs, string(b))
	}
	return strings.Join(docs, "---\n")
}

// paApply writes sandbox's backend (paBackend) as boxe-controller.
func paApply(t *testing.T, sandbox string) {
	t.Helper()
	if out, err := g4Kubectl(paBackend(t, sandbox), append(asBoxeController, "apply", "-f", "-")...); err != nil {
		t.Fatalf("apply: %v\n%s", err, out)
	}
}

// paSandboxPod is the pod agent-sandbox creates for a Sandbox manifest: its
// pod template, named after the Sandbox, with a Sandbox controller owner
// reference and the name-hash label. uid is the Sandbox's UID, or any.
func paSandboxPod(t *testing.T, sandbox, uid string) string {
	t.Helper()
	var s map[string]any
	if err := yaml.Unmarshal([]byte(sandbox), &s); err != nil {
		t.Fatal(err)
	}
	meta, _ := s["metadata"].(map[string]any)
	tmpl, _ := s["spec"].(map[string]any)["podTemplate"].(map[string]any)
	pmeta, _ := tmpl["metadata"].(map[string]any)
	if pmeta == nil {
		pmeta = map[string]any{}
	}
	labels, _ := pmeta["labels"].(map[string]any)
	if labels == nil {
		labels = map[string]any{}
	}
	labels["agents.x-k8s.io/sandbox-name-hash"] = "e2e"
	pod := map[string]any{
		"apiVersion": "v1", "kind": "Pod",
		"metadata": map[string]any{
			"name": meta["name"], "namespace": meta["namespace"], "labels": labels,
			"ownerReferences": []any{map[string]any{"apiVersion": "agents.x-k8s.io/v1beta1", "kind": "Sandbox",
				"name": meta["name"], "uid": uid, "controller": true}},
		},
		"spec": tmpl["spec"],
	}
	b, err := yaml.Marshal(pod)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// paAgentSandbox is agent-sandbox's controller, which creates every
// Sandbox's pod.
const paAgentSandbox = "system:serviceaccount:agent-sandbox-system:agent-sandbox-controller"

// paDryRun creates manifest with a server-side dry run as agent-sandbox's
// controller: what admission says of a pod it would create, nothing
// created.
func paDryRun(manifest string) (string, error) {
	return g4Kubectl(manifest, "create", "--as="+paAgentSandbox, "--dry-run=server", "-f", "-")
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
	probe := strings.Replace(paSandboxPod(t, paSandbox("pa-bypass-probe", paExecProbe, "      runtimeClassName: kata-qemu\n", ""), "0b5e7c3a-9d2f-4a1b-8c6e-3f4a5b6c7d08"), "namespace: "+paNS, "namespace: "+ns, 1)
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

// paSandboxRefusal waits until agent-sandbox reports, on the Sandbox's
// status or its Events, that admission refused its pod, and returns that
// text.
func paSandboxRefusal(t *testing.T, ns, name string) string {
	t.Helper()
	var found string
	dlEventually(t, 2*time.Minute, "Sandbox "+name+" reports its pod refused by "+paPolicy, func() (bool, string) {
		status, _ := dlTry("-n", ns, "get", "sandboxes.agents.x-k8s.io", name, "-o", `jsonpath={range .status.conditions[*]}{.type}={.status} {.reason}: {.message}{"\n"}{end}`)
		events, _ := dlTry("-n", ns, "get", "events", "--field-selector", "involvedObject.name="+name, "-o", `jsonpath={range .items[*]}{.reason}: {.message}{"\n"}{end}`)
		for _, l := range strings.Split(status+"\n"+events, "\n") {
			if strings.Contains(l, paPolicy) {
				found = l
				return true, ""
			}
		}
		return false, "status:\n" + status + "\nevents:\n" + events
	})
	return found
}

// Isolated: it works in its own namespace and only reads the admission
// policy (paBypass, which removes its binding, is TestThreatMatrix's red mode).
func TestSandboxPodAdmission(t *testing.T) {
	parallelSuite(t, guestMiB(1, 256), paNS)
	e := &env{t: t, env: dockerEnv(t)}
	paRequireInstalled(t)
	dlKubectl(t, "delete", "namespace", paNS, "--ignore-not-found", "--wait=true", "--timeout=180s")
	e2eCreateTeamNS(t, paNS)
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

	refused := []struct{ name, sbx, sandbox, want string }{
		{"runc", "pa-runc", paSandbox("pa-runc", paExecProbe, "      runtimeClassName: kata-qemu\n", ""),
			"a Sandbox pod must run under one of the install's sandboxRuntimeClasses [kata-qemu] (ConfigMap boxe-system/boxe-install), not the node's default runtime (no runtimeClassName)"},
		{"token", "pa-token", paSandbox("pa-token", paExecProbe, "automountServiceAccountToken: false", "automountServiceAccountToken: true"),
			"a Sandbox pod must set automountServiceAccountToken: false (no Kubernetes credentials in the Guest)"},
		{"http-probe", "pa-http", paSandbox("pa-http", `{httpGet: {path: /, port: 8080}, periodSeconds: 2}`),
			"a Sandbox pod may use exec probes only (the kubelet cannot connect into a Sandbox): agent readinessProbe httpGet"},
		{"tcp-probe", "pa-tcp", paSandbox("pa-tcp", `{tcpSocket: {port: 8080}, periodSeconds: 2}`),
			"a Sandbox pod may use exec probes only (the kubelet cannot connect into a Sandbox): agent readinessProbe tcpSocket"},
	}
	for _, c := range refused {
		t.Run("refused-"+c.name, func(t *testing.T) {
			// The pod as agent-sandbox would create it, dry run.
			out, err := paDryRun(paSandboxPod(t, c.sandbox, "0b5e7c3a-9d2f-4a1b-8c6e-3f4a5b6c7d08"))
			t.Logf("dry run of the Sandbox's pod: %s", strings.TrimSpace(out))
			if err == nil || !strings.Contains(out, paDenied) || !strings.Contains(out, c.want) {
				t.Fatalf("admitted or refused otherwise (%v): %s\nwant: %s", err, out, c.want)
			}
			// The Sandbox itself: made, but agent-sandbox gets no pod.
			paApply(t, c.sandbox)
			name := c.sbx
			got := paSandboxRefusal(t, paNS, name)
			t.Logf("Sandbox %s reports: %s", name, got)
			if !strings.Contains(got, c.want) {
				t.Errorf("Sandbox %s reports %q, want the rule's message %q", name, got, c.want)
			}
			if out, err := dlTry("-n", paNS, "get", "pod", name); err == nil {
				t.Errorf("Sandbox %s has a pod: %s", name, out)
			}
		})
	}

	t.Run("admitted-compliant-sandbox", func(t *testing.T) {
		s := paSandbox("pa-ok", paExecProbe)
		if out, err := paDryRun(paSandboxPod(t, s, "0b5e7c3a-9d2f-4a1b-8c6e-3f4a5b6c7d08")); err != nil {
			t.Fatalf("dry run refused: %v\n%s", err, out)
		}
		paApply(t, s)
		dlEventually(t, 3*time.Minute, "pod pa-ok exists", func() (bool, string) {
			out, err := dlTry("-n", paNS, "get", "pod", "pa-ok")
			return err == nil, out
		})
		e.waitPodReady(paNS, "pa-ok", 5*time.Minute)
		if rc := e.jsonpath("pod", "pa-ok", paNS, "{.spec.runtimeClassName}"); rc != "kata-qemu" {
			t.Errorf("pa-ok runs under %q", rc)
		}
		dlEventually(t, 2*time.Minute, "pa-ok's Sandbox Certificate", func() (bool, string) {
			out, _ := dlTry("-n", paNS, "get", "events", "--field-selector", "involvedObject.name=pa-ok,reason=SandboxCertificateIssued", "-o", "name")
			return strings.TrimSpace(out) != "", out
		})
	})

	t.Run("refused-impersonating-pod", func(t *testing.T) {
		// Created for real (no dry run): a pod with a claimed Sandbox's
		// labels and annotation but no owner, under runc.
		pod := fmt.Sprintf(`apiVersion: v1
kind: Pod
metadata:
  name: pa-impostor
  namespace: %s
  labels: {agents.x-k8s.io/claim-uid: 7d6c5b4a-0000-4000-8000-000000000001, boxe.dev/profile: e2e-podadm}
  annotations: {agents.x-k8s.io/claim-name: someone-else}
spec:
  automountServiceAccountToken: false
  containers: [{name: c, image: python:3.13-alpine, command: [sleep, "60"], resources: {limits: {memory: 64Mi}}}]
`, paNS)
		out, err := g4Kubectl(pod, "create", "-f", "-")
		t.Logf("create: %s", strings.TrimSpace(out))
		if err == nil || !strings.Contains(out, paDenied) || !strings.Contains(out, "not the node's default runtime") {
			t.Fatalf("impersonating pod admitted or refused otherwise (%v): %s", err, out)
		}
	})

	t.Run("plain-pod-unaffected", func(t *testing.T) {
		pod := fmt.Sprintf(`apiVersion: v1
kind: Pod
metadata: {name: pa-plain, namespace: %s, labels: {boxe.dev/credential-client: "true"}}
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
		// A Sandbox whose own pod admission refuses (runc), so it has none,
		// and a compliant pod of its name with a controller owner reference
		// to it by UID: what the binding would take for its pod.
		const name = "pa-podless"
		sbx := paSandbox(name, paExecProbe, "      runtimeClassName: kata-qemu\n", "")
		paApply(t, sbx)
		t.Logf("Sandbox %s reports: %s", name, paSandboxRefusal(t, paNS, name))
		uid := strings.TrimSpace(dlKubectl(t, "-n", paNS, "get", "sandboxes.agents.x-k8s.io", name, "-o", "jsonpath={.metadata.uid}"))
		pod := paSandboxPod(t, paSandbox(name, paExecProbe), uid)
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
				!strings.Contains(out, "only the agent-sandbox controller may give a pod an owner reference to Sandbox "+name) {
				t.Fatalf("as %q: a pod owned by Sandbox %s admitted or refused otherwise (%v): %s", who, name, err, out)
			}
		}
		if out, err := dlTry("-n", paNS, "get", "pod", name); err == nil {
			t.Fatalf("Sandbox %s has a pod: %s", name, out)
		}
		// The same pod from agent-sandbox's controller passes admission.
		if out, err := paDryRun(pod); err != nil {
			t.Errorf("agent-sandbox's controller refused: %v\n%s", err, out)
		}
	})
}
