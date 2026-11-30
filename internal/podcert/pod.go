package podcert

import (
	"fmt"
	"strings"

	certsv1 "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"

	"github.com/samueltorres/boxe/internal/sandboxbinding"
)

// SandboxGroup is agent-sandbox's API group; a pod owned by one of its
// Sandboxes hosts a Guest.
const SandboxGroup = sandboxbinding.SandboxGroup

// CheckPod checks the live pod and node behind a request before signing.
//
//   - A Sandbox's pod is refused (reason SandboxPod): a podCertificate volume
//     would put a component private key in the Guest. The contract
//     (docs/dev/contracts/component-certificate.md, sandbox-binding step 1) names
//     the controller owner reference; any owner reference of kind Sandbox in
//     group agents.x-k8s.io is refused here, controller or not, and whether or
//     not the Sandbox still exists, since refusing more is the safe side.
//   - The pod and node must be the ones the request names (UIDs, node
//     binding, service account). kube-apiserver attests these for
//     kubelet-created requests; checking them again means a request created
//     some other way cannot name a pod or node that is not real.
//
// pod and node are the objects fetched by name from the request; nil means
// not found. It returns a *RequestError for a refusal.
func CheckPod(pcr *certsv1.PodCertificateRequest, pod *corev1.Pod, node *corev1.Node) error {
	deny := func(reason, format string, args ...any) error {
		return &RequestError{Type: certsv1.PodCertificateRequestConditionTypeDenied, Reason: reason, Message: fmt.Sprintf(format, args...)}
	}
	if pod == nil {
		return deny("PodNotFound", "pod %s/%s does not exist", pcr.Namespace, pcr.Spec.PodName)
	}
	for _, ref := range pod.OwnerReferences {
		group, _, _ := strings.Cut(ref.APIVersion, "/")
		if ref.Kind == "Sandbox" && group == SandboxGroup {
			return deny("SandboxPod", "pod %s/%s belongs to Sandbox %s; Sandboxes never get component certificates", pod.Namespace, pod.Name, ref.Name)
		}
	}
	if pod.UID != pcr.Spec.PodUID {
		return deny("PodMismatch", "pod %s/%s has UID %s, request names %s", pod.Namespace, pod.Name, pod.UID, pcr.Spec.PodUID)
	}
	if pod.Spec.NodeName != string(pcr.Spec.NodeName) {
		return deny("PodMismatch", "pod %s/%s is on node %q, request names %q", pod.Namespace, pod.Name, pod.Spec.NodeName, pcr.Spec.NodeName)
	}
	sa := pod.Spec.ServiceAccountName
	if sa == "" {
		sa = "default"
	}
	if sa != pcr.Spec.ServiceAccountName {
		return deny("PodMismatch", "pod %s/%s runs as service account %q, request names %q", pod.Namespace, pod.Name, sa, pcr.Spec.ServiceAccountName)
	}
	if node == nil {
		return deny("NodeNotFound", "node %s does not exist", pcr.Spec.NodeName)
	}
	if node.UID != pcr.Spec.NodeUID {
		return deny("NodeMismatch", "node %s has UID %s, request names %s", node.Name, node.UID, pcr.Spec.NodeUID)
	}
	return nil
}
