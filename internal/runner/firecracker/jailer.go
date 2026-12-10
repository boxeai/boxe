package firecracker

import (
	"fmt"
	"path/filepath"
)

const (
	// ChrootAPISock is the API socket path inside the jailer chroot.
	ChrootAPISock = "/run/firecracker.socket"
	// ChrootVsockPath is the hybrid vsock UDS path inside the jailer chroot.
	ChrootVsockPath = "/run/v.sock"
	// ChrootKernelPath is the Guest kernel path inside the jailer chroot.
	ChrootKernelPath = "/vmlinux"
	// ChrootRootfsPath is the Guest rootfs path inside the jailer chroot.
	ChrootRootfsPath = "/rootfs.ext4"
)

// JailerSpec describes the jailed Firecracker invocation for one VM.
type JailerSpec struct {
	ID             string
	JailerBin      string
	FirecrackerBin string
	ChrootBaseDir  string
	UID            uint32
	GID            uint32
	NetNSPath      string // optional host netns path for --netns
}

// ValidateID checks Firecracker jailer's --id constraints ([a-zA-Z0-9-], 1..64).
func ValidateID(id string) error {
	if id == "" || len(id) > 64 {
		return fmt.Errorf("invalid jailer id %q: length must be 1..64", id)
	}
	for _, r := range id {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-') {
			return fmt.Errorf("invalid jailer id %q: disallowed character %q", id, r)
		}
	}
	return nil
}

// ChrootRoot returns the host path to the jailer chroot root directory:
// <ChrootBaseDir>/<basename(FirecrackerBin)>/<ID>/root.
func (s JailerSpec) ChrootRoot() string {
	return filepath.Join(s.ChrootBaseDir, filepath.Base(s.FirecrackerBin), s.ID, "root")
}

// VMDir returns the host path to the jailer's per-VM parent directory
// (<ChrootBaseDir>/<basename(FirecrackerBin)>/<ID>).
func (s JailerSpec) VMDir() string {
	return filepath.Join(s.ChrootBaseDir, filepath.Base(s.FirecrackerBin), s.ID)
}

// APISockHostPath returns the host path of the Firecracker API socket inside
// the chroot.
func (s JailerSpec) APISockHostPath() string {
	return filepath.Join(s.ChrootRoot(), "run", "firecracker.socket")
}

// VsockHostPath returns the host path of the hybrid vsock UDS inside the
// chroot.
func (s JailerSpec) VsockHostPath() string {
	return filepath.Join(s.ChrootRoot(), "run", "v.sock")
}

// Args builds the command-line arguments passed to the jailer binary.
// Firecracker seccomp BPF filtering (level 2) stays enabled by default.
func (s JailerSpec) Args() ([]string, error) {
	if err := ValidateID(s.ID); err != nil {
		return nil, err
	}
	if s.FirecrackerBin == "" || s.ChrootBaseDir == "" {
		return nil, fmt.Errorf("FirecrackerBin and ChrootBaseDir are required")
	}
	if s.UID == 0 || s.GID == 0 {
		return nil, fmt.Errorf("jailer UID and GID must be non-root (got %d:%d)", s.UID, s.GID)
	}
	args := []string{
		"--id", s.ID,
		"--exec-file", s.FirecrackerBin,
		"--uid", fmt.Sprintf("%d", s.UID),
		"--gid", fmt.Sprintf("%d", s.GID),
		"--chroot-base-dir", s.ChrootBaseDir,
	}
	if s.NetNSPath != "" {
		args = append(args, "--netns", s.NetNSPath)
	}
	args = append(args, "--", "--api-sock", ChrootAPISock)
	return args, nil
}
