package egress

import (
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// liveBinding holds only while the tunnel's pod is the same pod, active, of
// the same Sandbox, with the same SPIFFE ID.
func TestLiveBinding(t *testing.T) {
	const spiffe = "spiffe://" + td + "/ns/research/sandbox/build-7"
	for _, tc := range []struct {
		desc                     string
		change                   func(w *world)
		podUID, sbxUID, spiffeID string
		want                     string
	}{
		{"unchanged", func(*world) {}, "pod-uid", "sbx-uid", spiffe, ""},
		{"another pod UID", func(*world) {}, "other-pod", "sbx-uid", spiffe, revokedPod},
		{"pod being deleted", func(w *world) {
			w.cluster.pods["research/build-7"].DeletionTimestamp = &metav1.Time{Time: now}
		}, "pod-uid", "sbx-uid", spiffe, revokedPod},
		{"pod finished", func(w *world) {
			w.cluster.pods["research/build-7"].Status.Phase = corev1.PodSucceeded
		}, "pod-uid", "sbx-uid", spiffe, revokedPod},
		{"Sandbox gone", func(w *world) { delete(w.cluster.sandboxes, "research/build-7") }, "pod-uid", "sbx-uid", spiffe, revokedBinding},
		{"Sandbox replaced", func(*world) {}, "pod-uid", "older-sbx", spiffe, revokedBinding},
		{"claim released", func(w *world) {
			w.cluster.sandboxes["research/build-7"].OwnerReferences = nil
		}, "pod-uid", "sbx-uid", spiffe, revokedBinding},
		{"another identity", func(*world) {}, "pod-uid", "sbx-uid", "spiffe://" + td + "/ns/research/sandbox/other", revokedBinding},
	} {
		w := newWorld(t)
		tc.change(w)
		b, revoked := liveBinding(w.cluster, td, tc.podUID, tc.sbxUID, tc.spiffeID)
		if revoked != tc.want {
			t.Errorf("%s: revoked %q, want %q", tc.desc, revoked, tc.want)
		}
		if revoked == "" && (b.SPIFFEID != spiffe || b.SelectionLabels["boxe.ai/profile"] != "coding") {
			t.Errorf("%s: binding %+v", tc.desc, b)
		}
	}
}
