//go:build e2e

package e2e

import (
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
// boxe-controller. Only boxe-controller may create agent-sandbox's
// SandboxTemplates, SandboxWarmPools and SandboxClaims (the
// boxe-backend-writer admission policy), and they are how a boxe Sandbox
// reaches a pod. A fixture that needs a pod no SandboxClass can describe (a
// ConfigMap volume, a pinned node, a privileged container, a hand-made
// probe) writes its template, an empty warm pool and a claim as
// boxe-controller would, and agent-sandbox makes the Sandbox and its pod
// from them exactly as for a boxe Sandbox. The admin kubeconfig may
// impersonate anyone; the group system:masters keeps RBAC out of the way
// for the rest of the manifest (namespaces, ConfigMaps, policies). Never
// write a boxe Sandbox this way: the audit log would name boxe-controller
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

// e2eInjectForwarder adds the boxe-forwarder native sidecar and its projected
// volume to every SandboxTemplate document in manifestYAML that does not
// already define one, matching what boxe-controller renders for SandboxClasses.
func e2eInjectForwarder(t *testing.T, manifestYAML string) string {
	t.Helper()
	egressAddr := e2eEgressAddr(t)
	docs := strings.Split(manifestYAML, "\n---\n")
	for i, d := range docs {
		if strings.TrimSpace(d) == "" {
			continue
		}
		var obj map[string]any
		if err := yaml.Unmarshal([]byte(d), &obj); err != nil || obj == nil {
			continue
		}
		if obj["kind"] != "SandboxTemplate" {
			continue
		}
		spec, _ := obj["spec"].(map[string]any)
		pt, _ := spec["podTemplate"].(map[string]any)
		ps, _ := pt["spec"].(map[string]any)
		if ps == nil {
			continue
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
		if hasFwd {
			continue
		}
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
		var vols []any
		if existing, ok := ps["volumes"].([]any); ok {
			vols = existing
		}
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
		out, err := yaml.Marshal(obj)
		if err != nil {
			t.Fatalf("marshaling SandboxTemplate with forwarder: %v", err)
		}
		docs[i] = string(out)
	}
	return strings.Join(docs, "\n---\n")
}

// e2eApplyBackendFile reads path (relative to repo root or absolute), injects
// boxe-forwarder into SandboxTemplates, and applies it as boxe-controller.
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

// e2eApplyBackendYAML injects boxe-forwarder into SandboxTemplates in manifest
// and applies it as boxe-controller.
func e2eApplyBackendYAML(t *testing.T, manifest string, extraArgs ...string) {
	t.Helper()
	injected := e2eInjectForwarder(t, manifest)
	args := append([]string{"--context", ctx}, asBoxeController...)
	args = append(args, extraArgs...)
	args = append(args, "apply", "-f", "-")
	cmd := exec.Command("kubectl", args...)
	cmd.Dir = root
	cmd.Stdin = strings.NewReader(injected)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("kubectl %s: %v\n%s", strings.Join(args, " "), err, out)
	}
}
