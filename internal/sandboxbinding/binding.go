// Package sandboxbinding maps a pod to its Sandbox, the Sandbox's identity,
// the labels policies select on and whether it has an identity at all. It is
// a pure function of one Pod and one Sandbox, shared by boxe-egress,
// boxe-identity and boxe-controller so they all compute the same result from
// the same objects.
package sandboxbinding

import (
	"net/netip"
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation"

	"github.com/boxeai/boxe/api/v1alpha1"
)

// State is a pod's binding state. Only Bound has an identity.
type State string

const (
	// NotSandbox: the pod is not a Sandbox's pod, or its Sandbox does not exist.
	NotSandbox State = "NotSandbox"
	// Bound: owned by a Sandbox of the pod's name in its namespace.
	Bound State = "Bound"
	// Ambiguous: the pod's owner references are malformed or contradictory.
	Ambiguous State = "Ambiguous"
)

// HasIdentity reports whether a pod in this state has a Sandbox identity.
func (s State) HasIdentity() bool { return s == Bound }

// SandboxGroup, KindSandbox, and selection labels the binding contract relies on.
const (
	SandboxGroup   = "boxe.ai"
	SandboxVersion = "v1alpha1"
	KindSandbox    = "Sandbox"

	// SelectionLabelPrefix is the only label prefix Egress Policies select on.
	SelectionLabelPrefix = "boxe.ai/"
	// LabelSandbox is the per-Sandbox selection label. Its value is the
	// binding's identity name; a pod's own label of this key never counts.
	LabelSandbox = "boxe.ai/sandbox"
	// LabelFenced is the network-fence marker stamped on every Sandbox pod
	// at creation; policies do not select on it.
	LabelFenced = "boxe.ai/fenced"
)

// SandboxGVR is the boxe Sandbox resource read by boxe-egress, boxe-identity,
// and boxe-controller.
var SandboxGVR = v1alpha1.GroupVersion.WithResource("sandboxes")

// Binding is the result of the algorithm for one pod. The identity fields
// (SandboxName through SPIFFEID) are set only when State.HasIdentity().
type Binding struct {
	State State

	Namespace    string
	SandboxName  string
	SandboxUID   types.UID
	PodName      string
	PodUID       types.UID
	IdentityName string
	SPIFFEID     string

	// Set in every state: the pod's boxe.ai/ labels, plus LabelSandbox
	// when the binding has an identity (see SelectionLabels).
	SelectionLabels map[string]string
	NodeName        string
	// PodIP is status.podIP when it is an IPv4 address, else empty.
	PodIP string
	// Active: deletionTimestamp unset and phase Pending or Running.
	Active bool
}

// Compute applies the binding algorithm. sandbox is the Sandbox in the pod's
// namespace named by the pod's controller owner reference, or nil when there is
// none or it does not exist. trustDomain is the install's trust domain, used
// only for SPIFFEID.
func Compute(pod *corev1.Pod, sandbox *metav1.ObjectMeta, trustDomain string) Binding {
	if pod == nil {
		return Binding{State: NotSandbox}
	}
	b := Binding{
		Namespace:       pod.Namespace,
		PodName:         pod.Name,
		PodUID:          pod.UID,
		SelectionLabels: SelectionLabels(pod.Labels, ""),
		NodeName:        pod.Spec.NodeName,
		PodIP:           ipv4(pod.Status.PodIP),
		Active: pod.DeletionTimestamp == nil &&
			(pod.Status.Phase == corev1.PodPending || pod.Status.Phase == corev1.PodRunning),
	}
	b.State = state(pod, sandbox)
	if !b.State.HasIdentity() {
		return b
	}
	b.SandboxName = sandbox.Name
	b.SandboxUID = sandbox.UID
	b.IdentityName = sandbox.Name
	b.SelectionLabels = SelectionLabels(pod.Labels, b.IdentityName)
	b.SPIFFEID = "spiffe://" + trustDomain + "/ns/" + b.Namespace + "/sandbox/" + b.IdentityName
	return b
}

// SandboxName returns the name of the Sandbox the pod's controller owner
// reference points at, for looking the Sandbox up, or "" if the pod has no
// single Sandbox controller. It does not decide the state; Compute does.
func SandboxName(pod *corev1.Pod) string {
	ref, ok, _ := sandboxController(pod)
	if ok {
		return ref.Name
	}
	return ""
}

func state(pod *corev1.Pod, sandbox *metav1.ObjectMeta) State {
	ref, ok, ambiguous := sandboxController(pod)
	if ambiguous {
		return Ambiguous
	}
	if !ok || sandbox == nil || sandbox.Namespace != pod.Namespace ||
		sandbox.Name != ref.Name || sandbox.UID == "" || sandbox.UID != ref.UID {
		return NotSandbox
	}
	return Bound
}

// sandboxController returns the pod's single controller owner reference when it
// is a boxe.ai/v1alpha1 Sandbox named after the pod. ambiguous is true when
// the pod carries multiple boxe.ai/ owner references, multiple controllers, or
// a malformed/non-controller Sandbox owner reference.
func sandboxController(pod *corev1.Pod) (ref metav1.OwnerReference, ok, ambiguous bool) {
	if pod == nil {
		return metav1.OwnerReference{}, false, false
	}
	var boxeRefs, ctrls []metav1.OwnerReference
	for _, r := range pod.OwnerReferences {
		if group(r.APIVersion) == SandboxGroup {
			boxeRefs = append(boxeRefs, r)
		}
		if r.Controller != nil && *r.Controller {
			ctrls = append(ctrls, r)
		}
	}
	if len(boxeRefs) == 0 {
		return metav1.OwnerReference{}, false, false
	}
	if len(boxeRefs) > 1 || len(ctrls) != 1 {
		return metav1.OwnerReference{}, false, true
	}
	r := boxeRefs[0]
	if r.Controller == nil || !*r.Controller || r.Kind != KindSandbox ||
		r.APIVersion != v1alpha1.GroupVersion.String() || r.Name != pod.Name || r.UID == "" {
		return metav1.OwnerReference{}, false, true
	}
	return r, true, false
}

func group(apiVersion string) string {
	gv, err := schema.ParseGroupVersion(apiVersion)
	if err != nil {
		return ""
	}
	return gv.Group
}

// SelectionLabels is what policies select on for a pod with these labels
// and this identity name: the labels whose key has the prefix
// SelectionLabelPrefix, without LabelSandbox or LabelFenced, plus
// LabelSandbox set to identityName when that is a valid label value (at most
// 63 characters). identityName is "" for a pod with no identity, which gets
// no LabelSandbox.
func SelectionLabels(labels map[string]string, identityName string) map[string]string {
	out := map[string]string{}
	for k, v := range labels {
		if strings.HasPrefix(k, SelectionLabelPrefix) && k != LabelSandbox && k != LabelFenced {
			out[k] = v
		}
	}
	if identityName != "" && len(validation.IsValidLabelValue(identityName)) == 0 {
		out[LabelSandbox] = identityName
	}
	return out
}

func ipv4(s string) string {
	a, err := netip.ParseAddr(s)
	if err != nil || !a.Is4() {
		return ""
	}
	return a.String()
}
