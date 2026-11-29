package sandboxpod

import (
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/utils/ptr"
)

func TestRuntimeClassAllowed(t *testing.T) {
	on := func(rc *string) *corev1.Pod { return &corev1.Pod{Spec: corev1.PodSpec{RuntimeClassName: rc}} }
	allowed := []string{"kata-qemu", "kata-clh"}
	for _, c := range []struct {
		pod     *corev1.Pod
		allowed []string
		want    bool
	}{
		{on(ptr.To("kata-qemu")), allowed, true},
		{on(ptr.To("kata-clh")), allowed, true},
		{on(nil), allowed, false},
		{on(ptr.To("")), append(allowed, ""), false},
		{on(ptr.To("gvisor")), allowed, false},
		{on(ptr.To("kata-qemu")), nil, false},
		{nil, allowed, false},
	} {
		if got := RuntimeClassAllowed(c.pod, c.allowed); got != c.want {
			t.Errorf("%q in %v: %v, want %v", RuntimeClass(c.pod), c.allowed, got, c.want)
		}
	}
}
