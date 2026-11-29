// Package sandboxpod is what a Sandbox pod must be (P5.10,
// docs/contracts/sandbox-pod-admission.md). The ValidatingAdmissionPolicy
// boxe-sandbox-pod (deploy/boxe/boxe-sandbox-pod.yaml) enforces it at
// admission; this package holds the one rule boxe-node and boxe-identity
// check again, so that a pod admitted without the policy (deleted,
// bypassed, or created before it) gets no Tunnel and no Sandbox
// Certificate: its RuntimeClass is one of the install's
// sandboxRuntimeClasses (internal/installsettings).
//
// The package's tests run the policy itself in a kube-apiserver (envtest).
package sandboxpod

import (
	"slices"

	corev1 "k8s.io/api/core/v1"
)

// The admission policy and its binding.
const (
	PolicyName  = "boxe-sandbox-pod"
	BindingName = "boxe-sandbox-pod"
)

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
