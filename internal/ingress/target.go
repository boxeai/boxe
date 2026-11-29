package ingress

import (
	corev1 "k8s.io/api/core/v1"

	"github.com/samueltorres/boxe/internal/sandboxbinding"
)

// AnnotationCreator is the creator stamp (creator-stamp.md).
const AnnotationCreator = "boxe.dev/creator"

// Target is the Sandbox a hostname resolved to.
type Target struct {
	Binding sandboxbinding.Binding
	Pod     *corev1.Pod
	// Creator is the pod's creator stamp; empty when none (creator then
	// matches nobody).
	Creator string
}

// ResolveTarget finds the live Sandbox a hostname names, from the watch
// caches, and refuses a target without an identity before any policy is
// read (D8): a hostname of the claimed form resolves only to a pod in state
// Claimed whose claim has that name, one of the direct form only to a pod in
// state Direct with that name. Unclaimed and Ambiguous pods (a warm-pool
// Sandbox, an adoption half-way) are sandbox_not_claimed and
// binding_ambiguous; anything else is sandbox_not_found.
func ResolveTarget(c Cluster, h Host, trustDomain string) (Target, Reason) {
	var pods []*corev1.Pod
	if h.Direct {
		if p := c.Pod(h.Namespace, h.Name); p != nil {
			pods = []*corev1.Pod{p}
		}
	} else {
		pods = c.PodsByClaimName(h.Namespace, h.Name)
	}
	want := sandboxbinding.Claimed
	if h.Direct {
		want = sandboxbinding.Direct
	}
	var found []Target
	inactive, unclaimed, ambiguous := false, false, false
	for _, p := range pods {
		var b sandboxbinding.Binding
		if name := sandboxbinding.SandboxName(p); name != "" {
			b = sandboxbinding.Compute(p, c.Sandbox(p.Namespace, name), trustDomain)
		} else {
			b = sandboxbinding.Compute(p, nil, trustDomain)
		}
		switch {
		case b.State == want && b.IdentityName == h.Name && b.Namespace == h.Namespace:
			if !b.Active {
				inactive = true
				continue
			}
			found = append(found, Target{Binding: b, Pod: p})
		case b.State == sandboxbinding.Unclaimed:
			unclaimed = true
		case b.State == sandboxbinding.Ambiguous:
			ambiguous = true
		}
	}
	switch {
	case len(found) == 1:
		t := found[0]
		t.Creator = t.Pod.Annotations[AnnotationCreator]
		return t, ""
	case len(found) > 1:
		// Two live pods claiming one identity: no contract state allows it.
		return Target{}, ReasonBindingAmbiguous
	case ambiguous:
		return Target{}, ReasonBindingAmbiguous
	case unclaimed:
		return Target{}, ReasonSandboxNotClaimed
	case inactive:
		return Target{}, ReasonPodNotActive
	}
	return Target{}, ReasonSandboxNotFound
}
