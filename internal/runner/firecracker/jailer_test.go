package firecracker

import (
	"slices"
	"testing"
)

func TestJailerSpecPathsAndArgs(t *testing.T) {
	spec := JailerSpec{
		ID:             "gate1-vm",
		JailerBin:      "/var/lib/boxe-runner/bin/v1.18.0/jailer",
		FirecrackerBin: "/var/lib/boxe-runner/bin/v1.18.0/firecracker",
		ChrootBaseDir:  "/var/lib/boxe-runner/jailer",
		UID:            10001,
		GID:            10001,
		NetNSPath:      "/var/run/netns/fc-gate1",
	}
	if got, want := spec.ChrootRoot(), "/var/lib/boxe-runner/jailer/firecracker/gate1-vm/root"; got != want {
		t.Fatalf("ChrootRoot() = %q, want %q", got, want)
	}
	if got, want := spec.APISockHostPath(), "/var/lib/boxe-runner/jailer/firecracker/gate1-vm/root/run/firecracker.socket"; got != want {
		t.Fatalf("APISockHostPath() = %q, want %q", got, want)
	}
	if got, want := spec.VsockHostPath(), "/var/lib/boxe-runner/jailer/firecracker/gate1-vm/root/run/v.sock"; got != want {
		t.Fatalf("VsockHostPath() = %q, want %q", got, want)
	}
	args, err := spec.Args()
	if err != nil {
		t.Fatalf("Args: %v", err)
	}
	want := []string{
		"--id", "gate1-vm",
		"--exec-file", "/var/lib/boxe-runner/bin/v1.18.0/firecracker",
		"--uid", "10001",
		"--gid", "10001",
		"--chroot-base-dir", "/var/lib/boxe-runner/jailer",
		"--netns", "/var/run/netns/fc-gate1",
		"--", "--api-sock", "/run/firecracker.socket",
	}
	if !slices.Equal(args, want) {
		t.Fatalf("Args() = %v, want %v", args, want)
	}
	if slices.Contains(args, "--no-seccomp") {
		t.Fatal("jailer args must never pass --no-seccomp")
	}

	rootSpec := spec
	rootSpec.UID = 0
	if _, err := rootSpec.Args(); err == nil {
		t.Fatal("UID=0 must be refused")
	}
	badID := spec
	badID.ID = "bad_underscore"
	if _, err := badID.Args(); err == nil {
		t.Fatal("underscore in jailer ID must be refused")
	}
}
