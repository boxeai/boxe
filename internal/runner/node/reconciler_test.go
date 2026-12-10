package node

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/boxeai/boxe/api/v1alpha1"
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

func TestSweepOrphanDirs(t *testing.T) {
	dir := t.TempDir()
	jailerFC := filepath.Join(dir, "jailer", "firecracker")
	imagesDir := filepath.Join(dir, "images")
	for _, d := range []string{
		filepath.Join(jailerFC, "img-orphan-1", "root"),
		filepath.Join(jailerFC, "sandbox-keep-1", "root"),
		filepath.Join(imagesDir, ".layout-abc123-xyz"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{
		filepath.Join(imagesDir, ".in-abc123-1.tar"),
		filepath.Join(imagesDir, "abc123.ext4"),
		filepath.Join(imagesDir, "abc123.meta.json"),
	} {
		if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	r := &Reconciler{
		cfg: Config{
			DataDir: dir,
			Log:     slog.New(slog.NewTextHandler(io.Discard, nil)),
		},
	}
	r.sweepOrphanDirs()

	for _, gone := range []string{
		filepath.Join(jailerFC, "img-orphan-1"),
		filepath.Join(imagesDir, ".layout-abc123-xyz"),
		filepath.Join(imagesDir, ".in-abc123-1.tar"),
	} {
		if _, err := os.Stat(gone); !os.IsNotExist(err) {
			t.Errorf("expected orphan %s to be removed, stat err=%v", gone, err)
		}
	}
	for _, kept := range []string{
		filepath.Join(jailerFC, "sandbox-keep-1"),
		filepath.Join(imagesDir, "abc123.ext4"),
		filepath.Join(imagesDir, "abc123.meta.json"),
	} {
		if _, err := os.Stat(kept); err != nil {
			t.Errorf("expected live artifact %s to be preserved, stat err=%v", kept, err)
		}
	}
}

func TestCheckRuntimeCompatible(t *testing.T) {
	nodeRT := v1alpha1.SandboxSnapshotRuntime{Firecracker: "v1.18.0", GuestKernel: "6.1", Arch: "x86_64"}
	if err := checkRuntimeCompatible(&nodeRT, nodeRT); err != nil {
		t.Fatalf("identical runtime rejected: %v", err)
	}
	if err := checkRuntimeCompatible(nil, nodeRT); err == nil {
		t.Fatal("nil snapshot runtime should fail")
	}
	diffFC := nodeRT
	diffFC.Firecracker = "v1.17.0"
	if err := checkRuntimeCompatible(&diffFC, nodeRT); err == nil {
		t.Fatal("mismatched firecracker version should fail")
	}
	diffArch := nodeRT
	diffArch.Arch = "aarch64"
	if err := checkRuntimeCompatible(&diffArch, nodeRT); err == nil {
		t.Fatal("mismatched arch should fail")
	}
}

func TestRunnerMetricsAndReady(t *testing.T) {
	reg := prometheus.NewRegistry()
	m := NewMetrics(reg)
	r := &Reconciler{cfg: Config{Metrics: m}}
	if err := r.Ready(); err == nil {
		t.Fatal("expected Ready() error before sync")
	}
	r.ready.Store(true)
	if err := r.Ready(); err != nil {
		t.Fatalf("expected Ready() nil after sync, got %v", err)
	}
	r.recordVMLaunch("ok", 0)
	r.recordSnapshot("ok")
	fams, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	names := make(map[string]bool)
	for _, f := range fams {
		names[f.GetName()] = true
	}
	for _, want := range []string{
		"boxe_runner_vms_active",
		"boxe_runner_vm_launches_total",
		"boxe_runner_snapshots_total",
		"boxe_runner_vm_boot_duration_seconds",
	} {
		if !names[want] {
			t.Errorf("missing prometheus metric %q", want)
		}
	}
}
