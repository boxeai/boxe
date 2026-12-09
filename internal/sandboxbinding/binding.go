// Package sandboxbinding maps a pod to its Sandbox, the Sandbox's identity,
// the labels policies select on and whether it has an identity at all. It is
// the whole of docs/dev/contracts/sandbox-binding.md: a pure function of one Pod
// and one Sandbox, shared by boxe-node, boxe-identity and boxe-egress so they
// all compute the same result from the same objects.
package sandboxbinding

import (
	"net/netip"
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation"
)

// State is a pod's binding state. Only Claimed and Direct have an identity.
type State string

const (
	// NotSandbox: the pod is not a Sandbox's pod, or its Sandbox does not exist.
	NotSandbox State = "NotSandbox"
	// Unclaimed: a warm-pool Sandbox nobody has claimed yet, or one whose
	// adoption is half-way.
	Unclaimed State = "Unclaimed"
	// Claimed: adopted by a SandboxClaim. The identity name is the claim's name.
	Claimed State = "Claimed"
	// Direct: a Sandbox created without a claim or a warm pool. The identity
	// name is the Sandbox's name.
	Direct State = "Direct"
	// Ambiguous: owners, labels and annotations contradict each other.
	Ambiguous State = "Ambiguous"
)

// HasIdentity reports whether a pod in this state has a Sandbox identity.
func (s State) HasIdentity() bool { return s == Claimed || s == Direct }

// The agent-sandbox API groups, kinds and keys the contract relies on.
const (
	SandboxGroup    = "agents.x-k8s.io"
	ExtensionsGroup = "extensions.agents.x-k8s.io"

	KindSandbox         = "Sandbox"
	KindSandboxClaim    = "SandboxClaim"
	KindSandboxWarmPool = "SandboxWarmPool"

	LabelClaimUID        = "agents.x-k8s.io/claim-uid"
	LabelWarmPoolSandbox = "agents.x-k8s.io/warm-pool-sandbox"
	AnnotationClaimName  = "agents.x-k8s.io/claim-name"
	// LabelLaunchType is agent-sandbox's record, on its Sandbox, of how a
	// claim got it: Warm (taken from a warm pool) or Cold.
	LabelLaunchType = "agents.x-k8s.io/launch-type"

	// SelectionLabelPrefix is the only label prefix Egress Policies select on.
	SelectionLabelPrefix = "boxe.dev/"
	// LabelSandbox is the per-Sandbox selection label. Its value is the
	// binding's identity name; a pod's own label of this key never counts.
	LabelSandbox = "boxe.dev/sandbox"
	// LabelFenced is the network-fence marker stamped on every Sandbox pod
	// at creation; policies do not select on it.
	LabelFenced = "boxe.dev/fenced"

	// Version is the agent-sandbox API version boxe reads and writes, as
	// deploy/agent-sandbox installs it.
	Version = "v1beta1"
)

// The agent-sandbox resources. They are named here and nowhere else in
// boxe, so that agent-sandbox stays a backend reached only through this
// package and the boxe Sandbox reconciler (docs/dev/design-decisions.md,
// "boxe owns its resource API as CRDs").
var (
	SandboxGVR  = schema.GroupVersionResource{Group: SandboxGroup, Version: Version, Resource: "sandboxes"}
	ClaimGVR    = schema.GroupVersionResource{Group: ExtensionsGroup, Version: Version, Resource: "sandboxclaims"}
	TemplateGVR = schema.GroupVersionResource{Group: ExtensionsGroup, Version: Version, Resource: "sandboxtemplates"}
	WarmPoolGVR = schema.GroupVersionResource{Group: ExtensionsGroup, Version: Version, Resource: "sandboxwarmpools"}
)

// Binding is the result of the algorithm for one pod. The identity fields
// (SandboxName through SPIFFEID) are set only when State.HasIdentity().
type Binding struct {
	State State

	Namespace   string
	SandboxName string
	SandboxUID  types.UID
	PodName     string
	PodUID      types.UID
	// ClaimName and ClaimUID are empty for Direct.
	ClaimName    string
	ClaimUID     types.UID
	IdentityName string
	SPIFFEID     string

	// Set in every state: the pod's boxe.dev/ labels, plus LabelSandbox
	// when the binding has an identity (see SelectionLabels).
	SelectionLabels map[string]string
	NodeName        string
	// PodIP is status.podIP when it is an IPv4 address, else empty.
	PodIP string
	// Active: deletionTimestamp unset and phase Pending or Running.
	Active bool
}

// Compute applies the contract's algorithm. sandbox is the Sandbox in the
// pod's namespace with the name the pod's controller owner reference gives,
// or nil when there is none or it does not exist. trustDomain is the
// install's trust domain, used only for SPIFFEID.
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
	if b.State == Claimed {
		claim, _ := sandboxOwners(sandbox)
		b.ClaimName, b.ClaimUID = claim[0].Name, claim[0].UID
		b.IdentityName = b.ClaimName
	}
	b.SelectionLabels = SelectionLabels(pod.Labels, b.IdentityName)
	// Claimed Sandboxes are named after their claim; Sandboxes created without one
	// get their own path segment so the two can never collide.
	segment := "/sandbox/"
	if b.State == Direct {
		segment = "/direct/"
	}
	b.SPIFFEID = "spiffe://" + trustDomain + "/ns/" + b.Namespace + segment + b.IdentityName
	return b
}

// SandboxName returns the name of the Sandbox the pod's controller owner
// reference points at, for looking the Sandbox up, or "" if the pod has no
// single Sandbox controller. It does not decide the state; Compute does.
func SandboxName(pod *corev1.Pod) string {
	if ref, ok := sandboxController(pod); ok {
		return ref.Name
	}
	return ""
}

func state(pod *corev1.Pod, sandbox *metav1.ObjectMeta) State {
	// Step 1: owning Sandbox.
	ref, ok := sandboxController(pod)
	if !ok || sandbox == nil || sandbox.Namespace != pod.Namespace ||
		sandbox.Name != ref.Name || sandbox.UID == "" || sandbox.UID != ref.UID {
		return NotSandbox
	}

	// Step 2: Sandbox owners.
	claims, pools := sandboxOwners(sandbox)
	_, hasClaimUID := pod.Labels[LabelClaimUID]
	_, hasWarm := pod.Labels[LabelWarmPoolSandbox]
	_, hasClaimName := pod.Annotations[AnnotationClaimName]
	switch {
	case len(claims) == 1 && len(pools) == 0:
		// Step 3: claimed.
		c := claims[0]
		switch {
		case !hasClaimUID:
			return Unclaimed
		case pod.Labels[LabelClaimUID] == string(c.UID) && c.UID != "" &&
			pod.Annotations[AnnotationClaimName] == c.Name && hasClaimName && !hasWarm:
			return Claimed
		default:
			return Ambiguous
		}
	case len(pools) == 1 && len(claims) == 0:
		if hasClaimUID || hasClaimName {
			return Ambiguous
		}
		return Unclaimed
	case len(pools) == 0 && len(claims) == 0:
		// Step 4: direct.
		if hasClaimUID || hasClaimName || hasWarm {
			return Ambiguous
		}
		return Direct
	default:
		return Ambiguous
	}
}

// sandboxController returns the pod's controller owner reference when the
// pod has exactly one, and it is a Sandbox in group agents.x-k8s.io named
// after the pod.
func sandboxController(pod *corev1.Pod) (metav1.OwnerReference, bool) {
	var ctrl []metav1.OwnerReference
	for _, r := range pod.OwnerReferences {
		if r.Controller != nil && *r.Controller {
			ctrl = append(ctrl, r)
		}
	}
	if len(ctrl) != 1 {
		return metav1.OwnerReference{}, false
	}
	r := ctrl[0]
	if r.Kind != KindSandbox || group(r.APIVersion) != SandboxGroup || r.Name != pod.Name {
		return metav1.OwnerReference{}, false
	}
	return r, true
}

// sandboxOwners collects the Sandbox's owner references, controller or not,
// of kind SandboxClaim and SandboxWarmPool in group extensions.agents.x-k8s.io.
func sandboxOwners(sandbox *metav1.ObjectMeta) (claims, pools []metav1.OwnerReference) {
	for _, r := range sandbox.OwnerReferences {
		if group(r.APIVersion) != ExtensionsGroup {
			continue
		}
		switch r.Kind {
		case KindSandboxClaim:
			claims = append(claims, r)
		case KindSandboxWarmPool:
			pools = append(pools, r)
		}
	}
	return claims, pools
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
// SelectionLabelPrefix, without LabelSandbox, plus LabelSandbox set to
// identityName when that is a valid label value (at most 63 characters).
// identityName is "" for a pod with no identity, which gets no LabelSandbox.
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
