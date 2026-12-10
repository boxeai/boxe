//go:build e2e

package e2e

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"sigs.k8s.io/yaml"

	"github.com/boxeai/boxe/internal/sandboxrender"
)

// asBoxeController are kubectl flags that write a manifest as
// boxe-controller. Only boxe-controller may give a Pod a boxe.ai/ owner
// reference (boxe-sandbox-owner) or class label (boxe-class-label), and it is
// how a boxe Sandbox reaches a pod. A fixture that needs a pod no
// SandboxClass can describe (a ConfigMap volume, a pinned node, a privileged
// container, a hand-made probe) creates an e2e Sandbox and writes its Pod as
// boxe-controller would, owned by that Sandbox. The admin kubeconfig may
// impersonate anyone; the group system:masters keeps RBAC out of the way for
// the rest of the manifest (namespaces, ConfigMaps, policies). Never write a
// production boxe Sandbox this way: the audit log would name boxe-controller
// as its creator.
var asBoxeController = []string{
	"--as=system:serviceaccount:boxe-system:boxe-controller",
	"--as-group=system:masters",
	"--as-group=system:authenticated",
}

var (
	e2eEgressAddrOnce sync.Once
	e2eEgressAddrVal  string
	e2eEgressAddrErr  string
)

// e2eEgressAddr returns <boxe-egress ClusterIP>:8443 from the live cluster.
func e2eEgressAddr(t *testing.T) string {
	t.Helper()
	e2eEgressAddrOnce.Do(func() {
		out, err := exec.Command("kubectl", "--context", ctx, "-n", agentNS, "get", "svc", "boxe-egress", "-o", "jsonpath={.spec.clusterIP}").CombinedOutput()
		ip := strings.TrimSpace(string(out))
		if err != nil || ip == "" || ip == "None" {
			e2eEgressAddrErr = "reading boxe-egress ClusterIP: " + ip
			if err != nil {
				e2eEgressAddrErr += " (" + err.Error() + ")"
			}
			return
		}
		e2eEgressAddrVal = net.JoinHostPort(ip, "8443")
	})
	if e2eEgressAddrErr != "" {
		t.Fatal(e2eEgressAddrErr)
	}
	return e2eEgressAddrVal
}

// e2eIsSandboxPod reports whether a decoded YAML document is a Sandbox Pod
// (a Pod carrying the boxe.ai/class label).
func e2eIsSandboxPod(obj map[string]any) bool {
	if obj == nil || obj["kind"] != "Pod" {
		return false
	}
	meta, _ := obj["metadata"].(map[string]any)
	labels, _ := meta["labels"].(map[string]any)
	v, ok := labels["boxe.ai/class"].(string)
	return ok && v != ""
}

// e2eDefaultNamespace extracts -n / --namespace from extraArgs, defaulting to
// "default".
func e2eDefaultNamespace(extraArgs ...string) string {
	for i := 0; i < len(extraArgs); i++ {
		a := extraArgs[i]
		if a == "-n" || a == "--namespace" {
			if i+1 < len(extraArgs) {
				return extraArgs[i+1]
			}
		}
		if strings.HasPrefix(a, "--namespace=") {
			return strings.TrimPrefix(a, "--namespace=")
		}
	}
	return "default"
}

// e2eEnsureManualSandbox creates (or reuses) a boxe.ai/v1alpha1 Sandbox ns/name
// backed by placeholder class "e2e-manual-pod" and returns its UID. Because that
// class does not exist, boxe-controller will never race to create its own Pod;
// once the owned Pod is applied below, boxe-controller binds it directly.
func e2eEnsureManualSandbox(t *testing.T, ns, name string) string {
	t.Helper()
	sbYAML := fmt.Sprintf("apiVersion: boxe.ai/v1alpha1\nkind: Sandbox\nmetadata:\n  name: %s\n  namespace: %s\nspec:\n  className: e2e-manual-pod\n", name, ns)
	args := append([]string{"--context", ctx}, asBoxeController...)
	args = append(args, "apply", "-f", "-")
	cmd := exec.Command("kubectl", args...)
	cmd.Dir = root
	cmd.Stdin = strings.NewReader(sbYAML)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("ensuring e2e Sandbox %s/%s: %v\n%s", ns, name, err, out)
	}
	out, err := exec.Command("kubectl", "--context", ctx, "-n", ns, "get", "sandboxes.boxe.ai", name, "-o", "jsonpath={.metadata.uid}").CombinedOutput()
	uid := strings.TrimSpace(string(out))
	if err != nil || uid == "" {
		t.Fatalf("reading UID of e2e Sandbox %s/%s: %v\n%s", ns, name, err, out)
	}
	return uid
}

// e2eInjectForwarder adds the boxe-forwarder native sidecar and its projected
// volume to every Sandbox Pod document in manifestYAML that does not already
// define one, matching what boxe-controller renders for SandboxClasses.
func e2eInjectForwarder(t *testing.T, manifestYAML string, defaultNS string) string {
	t.Helper()
	egressAddr := e2eEgressAddr(t)
	docs := strings.Split(manifestYAML, "\n---\n")
	for i, d := range docs {
		if strings.TrimSpace(d) == "" {
			continue
		}
		var obj map[string]any
		if err := yaml.Unmarshal([]byte(d), &obj); err != nil || !e2eIsSandboxPod(obj) {
			continue
		}
		meta, _ := obj["metadata"].(map[string]any)
		ps, _ := obj["spec"].(map[string]any)
		if meta == nil || ps == nil {
			continue
		}
		name, _ := meta["name"].(string)
		ns, _ := meta["namespace"].(string)
		if ns == "" {
			ns = defaultNS
		}
		if name != "" {
			uid := e2eEnsureManualSandbox(t, ns, name)
			meta["ownerReferences"] = []any{map[string]any{
				"apiVersion":         "boxe.ai/v1alpha1",
				"kind":               "Sandbox",
				"name":               name,
				"uid":                uid,
				"controller":         true,
				"blockOwnerDeletion": true,
			}}
		}
		var inits []any
		if existing, ok := ps["initContainers"].([]any); ok {
			inits = existing
		}
		hasFwd := false
		for _, c := range inits {
			if m, ok := c.(map[string]any); ok && m["name"] == sandboxrender.ContainerForwarder {
				hasFwd = true
				break
			}
		}
		var vols []any
		if existing, ok := ps["volumes"].([]any); ok {
			vols = existing
		}
		for _, v := range vols {
			if m, ok := v.(map[string]any); ok && m["name"] == sandboxrender.VolumeForwarder {
				hasFwd = true
				break
			}
		}
		if !hasFwd {
			fwd := map[string]any{
				"name":            sandboxrender.ContainerForwarder,
				"image":           "localhost:5001/boxe/boxe:dev",
				"imagePullPolicy": "IfNotPresent",
				"restartPolicy":   "Always",
				"args": []any{
					"forwarder",
					"--egress-addr=" + egressAddr,
					"--trust-domain=boxe.local",
					"--token-file=" + sandboxrender.ForwarderDir + "/token",
					"--ca-file=" + sandboxrender.ForwarderDir + "/ca.pem",
				},
				"env": []any{
					map[string]any{"name": "BOXE_EGRESS_ADDR", "value": egressAddr},
				},
				"securityContext": map[string]any{
					"runAsUser":                0,
					"runAsNonRoot":             false,
					"privileged":               false,
					"allowPrivilegeEscalation": false,
					"readOnlyRootFilesystem":   true,
					"capabilities":             map[string]any{"drop": []any{"ALL"}, "add": []any{"NET_ADMIN"}},
				},
				"resources": map[string]any{
					"requests": map[string]any{"cpu": "10m", "memory": "32Mi"},
					"limits":   map[string]any{"memory": "64Mi"},
				},
				"startupProbe": map[string]any{
					"exec":             map[string]any{"command": []any{"/app", "forwarder", "ready"}},
					"periodSeconds":    1,
					"failureThreshold": 30,
				},
				"readinessProbe": map[string]any{
					"exec":          map[string]any{"command": []any{"/app", "forwarder", "ready"}},
					"periodSeconds": 5,
				},
				"volumeMounts": []any{
					map[string]any{"name": sandboxrender.VolumeForwarder, "mountPath": sandboxrender.ForwarderDir, "readOnly": true},
				},
			}
			ps["initContainers"] = append([]any{fwd}, inits...)
			vols = append(vols, map[string]any{
				"name": sandboxrender.VolumeForwarder,
				"projected": map[string]any{
					"sources": []any{
						map[string]any{
							"serviceAccountToken": map[string]any{
								"audience":          sandboxrender.ForwarderAudience,
								"expirationSeconds": sandboxrender.ForwarderTokenExpirationSeconds,
								"path":              "token",
							},
						},
						map[string]any{
							"clusterTrustBundle": map[string]any{
								"signerName":    sandboxrender.SignerComponentIdentity,
								"labelSelector": map[string]any{},
								"path":          "ca.pem",
							},
						},
					},
				},
			})
			ps["volumes"] = vols
		}
		out, err := yaml.Marshal(obj)
		if err != nil {
			t.Fatalf("marshaling Sandbox Pod with forwarder: %v", err)
		}
		docs[i] = string(out)
	}
	return strings.Join(docs, "\n---\n")
}

// e2eApplyBackendFile reads path (relative to repo root or absolute), injects
// boxe-forwarder into Sandbox Pods (creating their owning e2e Sandboxes), and
// applies it as boxe-controller.
func e2eApplyBackendFile(t *testing.T, path string, extraArgs ...string) {
	t.Helper()
	if !filepath.IsAbs(path) {
		path = filepath.Join(root, path)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading %s: %v", path, err)
	}
	e2eApplyBackendYAML(t, string(b), extraArgs...)
}

// e2eApplyBackendYAML applies non-Sandbox documents first (so Namespaces,
// ConfigMaps, and Policies exist), then creates each Sandbox Pod's owning e2e
// Sandbox, injects boxe-forwarder, and applies the Pods as boxe-controller.
func e2eApplyBackendYAML(t *testing.T, manifest string, extraArgs ...string) {
	t.Helper()
	var nonSandbox, sandboxDocs []string
	for _, d := range strings.Split(manifest, "\n---\n") {
		if strings.TrimSpace(d) == "" {
			continue
		}
		var obj map[string]any
		if err := yaml.Unmarshal([]byte(d), &obj); err == nil && e2eIsSandboxPod(obj) {
			sandboxDocs = append(sandboxDocs, d)
			continue
		}
		nonSandbox = append(nonSandbox, d)
	}
	applyDocs := func(raw string) {
		if strings.TrimSpace(raw) == "" {
			return
		}
		args := append([]string{"--context", ctx}, asBoxeController...)
		args = append(args, extraArgs...)
		args = append(args, "apply", "-f", "-")
		cmd := exec.Command("kubectl", args...)
		cmd.Dir = root
		cmd.Stdin = strings.NewReader(raw)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("kubectl %s: %v\n%s", strings.Join(args, " "), err, out)
		}
	}
	if len(nonSandbox) > 0 {
		applyDocs(strings.Join(nonSandbox, "\n---\n"))
	}
	if len(sandboxDocs) > 0 {
		injected := e2eInjectForwarder(t, strings.Join(sandboxDocs, "\n---\n"), e2eDefaultNamespace(extraArgs...))
		applyDocs(injected)
	}
}
