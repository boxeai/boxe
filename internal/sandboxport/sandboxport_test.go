package sandboxport

import (
	"testing"

	corev1 "k8s.io/api/core/v1"
)

func TestExposes(t *testing.T) {
	pod := &corev1.Pod{Spec: corev1.PodSpec{
		InitContainers: []corev1.Container{{Ports: []corev1.ContainerPort{{ContainerPort: 7000}}}},
		Containers: []corev1.Container{
			{Ports: []corev1.ContainerPort{{ContainerPort: 8080}, {ContainerPort: 53, Protocol: corev1.ProtocolUDP}}},
			{Ports: []corev1.ContainerPort{{ContainerPort: 9000, Protocol: corev1.ProtocolTCP}}},
		},
	}}
	for port, want := range map[uint16]bool{8080: true, 9000: true, 53: false, 7000: false, 8081: false, 0: false} {
		if got := Exposes(pod, port); got != want {
			t.Errorf("port %d: %v, want %v", port, got, want)
		}
	}
	if Exposes(nil, 8080) {
		t.Error("nil pod exposes a port")
	}
}
