// Package sandboxpod is what a Sandbox pod must be (P5.10,
// docs/dev/contracts/sandbox-pod-admission.md). The ValidatingAdmissionPolicy
// boxe-sandbox-pod (deploy/charts/boxe/templates/boxe-sandbox-pod.yaml) enforces it at
// admission; this package holds the one rule boxe-node and boxe-identity
// check again, so that a pod admitted without the policy (deleted,
// bypassed, or created before it) gets no Tunnel and no Sandbox
// Certificate: its RuntimeClass is one of the install's
// sandboxRuntimeClasses (internal/installsettings), and it is not in one
// of the SystemNamespaces, which the policy does not police.
//
// The package's tests run the policy itself in a kube-apiserver (envtest).
package sandboxpod

import (
	"slices"

	corev1 "k8s.io/api/core/v1"

	"github.com/samueltorres/boxe/internal/installsettings"
)

// The admission policy and its binding.
const (
	PolicyName  = "boxe-sandbox-pod"
	BindingName = "boxe-sandbox-pod"
)

// SystemNamespaces are left out of the admission policy (Q212, decided by
// the user on 2026-11-30): with boxe-install missing, the policy's
// parameterNotFoundAction Deny would otherwise refuse the cluster's own pods
// and boxe's components, which are what restore it. So a Sandbox pod there is
// not checked at admission, and boxe-node and boxe-identity refuse it
// outright (InSystemNamespace): no Sandbox runs in these namespaces.
// deploy/charts/boxe/templates/boxe-sandbox-pod.yaml's namespaceSelector names the same
// list (TestSystemNamespacesMatchThePolicy).
var SystemNamespaces = []string{"kube-system", installsettings.Namespace}

// InSystemNamespace reports whether the pod is in one of SystemNamespaces.
func InSystemNamespace(pod *corev1.Pod) bool {
	return pod != nil && slices.Contains(SystemNamespaces, pod.Namespace)
}

// RuntimeClass is the pod's spec.runtimeClassName, or "" when unset.
func RuntimeClass(pod *corev1.Pod) string {
	if pod == nil || pod.Spec.RuntimeClassName == nil {
		return ""
	}
	return *pod.Spec.RuntimeClassName
}

// RuntimeClassAllowed reports whether the pod names one of allowed. An unset
// runtimeClassName (the node's default runtime, runc) is never allowed, and
// an empty allowed set allows nothing.
func RuntimeClassAllowed(pod *corev1.Pod, allowed []string) bool {
	rc := RuntimeClass(pod)
	return rc != "" && slices.Contains(allowed, rc)
}

// Privileged reports whether any container of the pod (init and ephemeral
// ones too) asks for privileged: true. Inside a Kata VM that is root with
// every capability over the Guest only, while the runtime sets
// privileged_without_host_devices (D123); boxe-node checks that setting
// before it registers such a pod (internal/nodeagent).
func Privileged(pod *corev1.Pod) bool {
	if pod == nil {
		return false
	}
	priv := func(sc *corev1.SecurityContext) bool { return sc != nil && sc.Privileged != nil && *sc.Privileged }
	for _, c := range pod.Spec.InitContainers {
		if priv(c.SecurityContext) {
			return true
		}
	}
	for _, c := range pod.Spec.Containers {
		if priv(c.SecurityContext) {
			return true
		}
	}
	for _, c := range pod.Spec.EphemeralContainers {
		if priv(c.SecurityContext) {
			return true
		}
	}
	return false
}
