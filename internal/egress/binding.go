package egress

import (
	"github.com/boxeai/boxe/internal/sandboxbinding"
)

// Why a tunnel's pod no longer binds as the Sandbox it authenticated as.
const (
	revokedPod     = "pod_revoked"
	revokedBinding = "binding_revoked"
)

// liveBinding is the binding, now, of the pod a tunnel authenticated as: the
// same pod (by UID), still active, still owned by the same Sandbox (by UID)
// and still with the same SPIFFE ID. revoked is "" when all of that holds,
// else revokedPod or revokedBinding, and the binding is then not to be used.
func liveBinding(c Cluster, trustDomain, podUID, sandboxUID, spiffeID string) (b sandboxbinding.Binding, revoked string) {
	pod, ok := c.PodByUID(podUID)
	if !ok {
		return b, revokedPod
	}
	sbx, ok := c.Sandbox(pod.Namespace, sandboxbinding.SandboxName(pod))
	b = sandboxbinding.Compute(pod, sbx, trustDomain)
	switch {
	case !b.Active:
		return b, revokedPod
	case !ok || string(sbx.UID) != sandboxUID || !b.State.HasIdentity() || b.SPIFFEID != spiffeID:
		return b, revokedBinding
	}
	return b, ""
}

// identified calls yield with the binding of every pod in the cache that is
// not being deleted and has a Sandbox identity.
func (w *Watcher) identified(yield func(sandboxbinding.Binding)) {
	for _, obj := range w.pods.GetStore().List() {
		pod, ok := podOf(obj)
		if !ok || pod.DeletionTimestamp != nil {
			continue
		}
		name := sandboxbinding.SandboxName(pod)
		if name == "" {
			continue
		}
		sbx, _ := w.Sandbox(pod.Namespace, name)
		if b := sandboxbinding.Compute(pod, sbx, w.TrustDomain); b.State.HasIdentity() {
			yield(b)
		}
	}
}
