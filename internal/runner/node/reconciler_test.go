package node

import (
	"slices"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/boxeai/boxe/internal/runner/image"
	"github.com/boxeai/boxe/internal/runner/podspec"
)

func TestIsAuthorizedAnchorPod(t *testing.T) {
	tr := true
	valid := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "sbx-1",
			Namespace: "research",
			Labels:    map[string]string{labelClass: "default"},
			Annotations: map[string]string{
				podspec.AnnotationVMSpec: `{"image":"alpine:3.21","vcpus":1,"memory_mib":512}`,
			},
			OwnerReferences: []metav1.OwnerReference{
				{APIVersion: sandboxAPIVersion, Kind: sandboxKind, Name: "sbx-1", Controller: &tr},
			},
		},
	}
	if !IsAuthorizedAnchorPod(valid) {
		t.Fatal("expected valid Anchor Pod to be authorized")
	}

	noClass := valid.DeepCopy()
	delete(noClass.Labels, labelClass)
	if IsAuthorizedAnchorPod(noClass) {
		t.Fatal("Pod without boxe.ai/class must be ignored")
	}

	noOwner := valid.DeepCopy()
	noOwner.OwnerReferences = nil
	if IsAuthorizedAnchorPod(noOwner) {
		t.Fatal("Pod without Sandbox ownerReference must be ignored")
	}

	noSpec := valid.DeepCopy()
	delete(noSpec.Annotations, podspec.AnnotationVMSpec)
	if IsAuthorizedAnchorPod(noSpec) {
		t.Fatal("Pod without boxe.ai/vm-spec annotation must be ignored")
	}
}

func TestMergeCommandAndEnv(t *testing.T) {
	meta := image.Meta{
		Entrypoint: []string{"/entrypoint"},
		Cmd:        []string{"default-arg"},
		Env:        []string{"A=1", "B=2"},
	}
	if got := mergeCommand(meta, nil, nil); !slices.Equal(got, []string{"/entrypoint", "default-arg"}) {
		t.Fatalf("default cmd = %v", got)
	}
	if got := mergeCommand(meta, nil, []string{"custom"}); !slices.Equal(got, []string{"/entrypoint", "custom"}) {
		t.Fatalf("args override = %v", got)
	}
	if got := mergeCommand(meta, []string{"/bin/sh", "-c"}, []string{"echo hi"}); !slices.Equal(got, []string{"/bin/sh", "-c", "echo hi"}) {
		t.Fatalf("cmd+args override = %v", got)
	}
	if got := mergeEnv(meta.Env, []string{"B=20", "C=3"}); !slices.Equal(got, []string{"A=1", "B=20", "C=3"}) {
		t.Fatalf("mergeEnv = %v", got)
	}
}
