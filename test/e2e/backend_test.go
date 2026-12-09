//go:build e2e

package e2e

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
// write a boxe Sandbox this way: its creator stamp would name
// boxe-controller.
var asBoxeController = []string{
	"--as=system:serviceaccount:boxe-system:boxe-controller",
	"--as-group=system:masters",
	"--as-group=system:authenticated",
}
