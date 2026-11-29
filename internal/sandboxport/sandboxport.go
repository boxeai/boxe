// Package sandboxport is the one definition of which ports of a Sandbox can
// be reached at all (D26): a TCP port declared by one of its pod's
// containers. boxe-node's ingress delivery (P4.3) and the Ingress Gateway
// (P4.4) both call Exposes, so the gateway's "unknown port" and the node's
// port_not_exposed always agree.
package sandboxport

import corev1 "k8s.io/api/core/v1"

// Exposes reports whether one of the pod's containers declares port as a TCP
// containerPort.
//
// DECISION(P4.3, D26): a port is known only if the Sandbox's pod template
// declares it (spec.containers[].ports, protocol TCP or unset). The template
// is set by whoever may create Sandboxes or SandboxTemplates, never by a
// claimer, so a claim cannot widen it. Init and ephemeral containers do not
// count.
func Exposes(pod *corev1.Pod, port uint16) bool {
	if pod == nil || port == 0 {
		return false
	}
	for _, c := range pod.Spec.Containers {
		for _, p := range c.Ports {
			if p.ContainerPort == int32(port) && (p.Protocol == "" || p.Protocol == corev1.ProtocolTCP) {
				return true
			}
		}
	}
	return false
}
