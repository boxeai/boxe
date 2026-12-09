// Package fence reconciles the per-namespace NetworkPolicy fence
// (boxe-fence) for Team namespaces and marks each namespace fenced once its
// policy is in place.
package fence

import (
	"slices"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apiequality "k8s.io/apimachinery/pkg/api/equality"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"

	"github.com/boxeai/boxe/internal/installsettings"
)

const (
	// LabelTeam marks a Kubernetes namespace as a boxe Team namespace to be
	// fenced by boxe-controller.
	LabelTeam = "boxe.dev/team"
	// LabelFenced marks a Team namespace as fenced (set by boxe-controller
	// only after boxe-fence exists), and marks every Sandbox pod (stamped at
	// pod creation and locked immutable by admission) so boxe-fence selects it.
	LabelFenced = "boxe.dev/fenced"
	// NetworkPolicyName is the single NetworkPolicy boxe-controller maintains
	// in each Team namespace.
	NetworkPolicyName = "boxe-fence"
	// FieldManager is boxe-controller's field manager on NetworkPolicies and
	// namespace patches.
	FieldManager = "boxe-controller"

	// EgressApp and IngressApp are the app.kubernetes.io/name labels of the
	// two gateways in the install namespace.
	EgressApp  = "boxe-egress"
	IngressApp = "boxe-ingress"
	// EgressPort is the TCP port boxe-egress listens on for Sandbox tunnels.
	EgressPort int32 = 8443

	partOfLabel = "app.kubernetes.io/part-of"
	partOfValue = "boxe"
)

// SystemNamespaces are never fenced by boxe-controller, even if labelled
// boxe.dev/team=true.
var SystemNamespaces = []string{
	"kube-system",
	"kube-public",
	"kube-node-lease",
	installsettings.Namespace,
	"agent-sandbox-system",
	"cert-manager",
}

// IsSystemNamespace reports whether name is a system namespace that must never
// be fenced.
func IsSystemNamespace(name string) bool {
	return slices.Contains(SystemNamespaces, name)
}

// WantFence reports whether boxe-controller must maintain boxe-fence in ns:
// non-system, not terminating, and labelled boxe.dev/team=true or already
// marked boxe.dev/fenced=true (so removing boxe.dev/team never drops the fence
// on a namespace that may still hold running Sandboxes).
func WantFence(ns *corev1.Namespace) bool {
	if ns == nil || ns.DeletionTimestamp != nil || IsSystemNamespace(ns.Name) {
		return false
	}
	return ns.Labels[LabelTeam] == "true" || ns.Labels[LabelFenced] == "true"
}

// DesiredNetworkPolicy returns the exact boxe-fence NetworkPolicy for a Team
// namespace: pods labelled boxe.dev/fenced=true may open TCP connections only
// to boxe-egress's port in installNamespace, and accept connections only from
// boxe-egress and boxe-ingress in installNamespace.
func DesiredNetworkPolicy(namespace, installNamespace string) *networkingv1.NetworkPolicy {
	if installNamespace == "" {
		installNamespace = installsettings.Namespace
	}
	tcp := corev1.ProtocolTCP
	port := intstr.FromInt32(EgressPort)
	nsSel := &metav1.LabelSelector{
		MatchLabels: map[string]string{"kubernetes.io/metadata.name": installNamespace},
	}
	return &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name:      NetworkPolicyName,
			Namespace: namespace,
			Labels:    map[string]string{partOfLabel: partOfValue},
		},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{
				MatchLabels: map[string]string{LabelFenced: "true"},
			},
			PolicyTypes: []networkingv1.PolicyType{
				networkingv1.PolicyTypeIngress,
				networkingv1.PolicyTypeEgress,
			},
			Egress: []networkingv1.NetworkPolicyEgressRule{
				{
					To: []networkingv1.NetworkPolicyPeer{
						{
							NamespaceSelector: nsSel.DeepCopy(),
							PodSelector: &metav1.LabelSelector{
								MatchLabels: map[string]string{"app.kubernetes.io/name": EgressApp},
							},
						},
					},
					Ports: []networkingv1.NetworkPolicyPort{
						{Protocol: &tcp, Port: &port},
					},
				},
			},
			Ingress: []networkingv1.NetworkPolicyIngressRule{
				{
					From: []networkingv1.NetworkPolicyPeer{
						{
							NamespaceSelector: nsSel.DeepCopy(),
							PodSelector: &metav1.LabelSelector{
								MatchLabels: map[string]string{"app.kubernetes.io/name": EgressApp},
							},
						},
						{
							NamespaceSelector: nsSel.DeepCopy(),
							PodSelector: &metav1.LabelSelector{
								MatchLabels: map[string]string{"app.kubernetes.io/name": IngressApp},
							},
						},
					},
				},
			},
		},
	}
}

// Equal reports whether have matches want's spec and part-of label.
func Equal(have, want *networkingv1.NetworkPolicy) bool {
	if have == nil || want == nil {
		return false
	}
	return have.Labels[partOfLabel] == partOfValue && apiequality.Semantic.DeepEqual(have.Spec, want.Spec)
}
