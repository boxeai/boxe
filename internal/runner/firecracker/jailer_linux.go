//go:build linux

package firecracker

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// PrepareChroot creates the jailer chroot root layout, clones (XFS FICLONE
// with copy fallback) kernelSrc and rootfsSrc into the chroot, and sets
// ownership to UID:GID so the jailed non-root Firecracker process can open
// them.
func (s JailerSpec) PrepareChroot(kernelSrc, rootfsSrc string) error {
	if err := ValidateID(s.ID); err != nil {
		return err
	}
	if s.UID == 0 || s.GID == 0 {
		return fmt.Errorf("jailer UID and GID must be non-root (got %d:%d)", s.UID, s.GID)
	}
	root := s.ChrootRoot()
	runDir := filepath.Join(root, "run")
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		return fmt.Errorf("mkdir chroot run dir: %w", err)
	}
	// Remove any stale sockets from an aborted attempt.
	_ = os.Remove(s.APISockHostPath())
	_ = os.Remove(s.VsockHostPath())

	kernelDst := filepath.Join(root, "vmlinux")
	rootfsDst := filepath.Join(root, "rootfs.ext4")
	if err := cloneOrCopyFile(kernelSrc, kernelDst, 0o444); err != nil {
		return fmt.Errorf("stage kernel into chroot: %w", err)
	}
	if err := cloneOrCopyFile(rootfsSrc, rootfsDst, 0o600); err != nil {
		return fmt.Errorf("stage rootfs into chroot: %w", err)
	}

	uid, gid := int(s.UID), int(s.GID)
	for _, p := range []string{root, runDir, kernelDst, rootfsDst} {
		if err := os.Chown(p, uid, gid); err != nil {
			return fmt.Errorf("chown %s to %d:%d: %w", p, uid, gid, err)
		}
	}
	return nil
}

func (s JailerSpec) safeChrootPath(relName string) (string, error) {
	root := filepath.Clean(s.ChrootRoot())
	dst := filepath.Clean(filepath.Join(root, relName))
	if dst == root || !strings.HasPrefix(dst, root+string(filepath.Separator)) {
		return "", fmt.Errorf("path %q escapes chroot root", relName)
	}
	return dst, nil
}

// StageFile clones (or copies) src into <ChrootRoot>/<relName> and sets
// ownership to UID:GID so the jailed non-root Firecracker process can access it.
func (s JailerSpec) StageFile(src, relName string, mode os.FileMode) (string, error) {
	if err := ValidateID(s.ID); err != nil {
		return "", err
	}
	if s.UID == 0 || s.GID == 0 {
		return "", fmt.Errorf("jailer UID and GID must be non-root (got %d:%d)", s.UID, s.GID)
	}
	dst, err := s.safeChrootPath(relName)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return "", fmt.Errorf("mkdir %s: %w", filepath.Dir(dst), err)
	}
	if err := cloneOrCopyFile(src, dst, mode); err != nil {
		return "", fmt.Errorf("stage %s: %w", relName, err)
	}
	if err := os.Chown(dst, int(s.UID), int(s.GID)); err != nil {
		return "", fmt.Errorf("chown %s: %w", dst, err)
	}
	return dst, nil
}

// CreateSparseFile creates a sparse file of sizeBytes at <ChrootRoot>/<relName>
// owned by UID:GID.
func (s JailerSpec) CreateSparseFile(relName string, sizeBytes int64, mode os.FileMode) (string, error) {
	if err := ValidateID(s.ID); err != nil {
		return "", err
	}
	if s.UID == 0 || s.GID == 0 {
		return "", fmt.Errorf("jailer UID and GID must be non-root (got %d:%d)", s.UID, s.GID)
	}
	dst, err := s.safeChrootPath(relName)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return "", fmt.Errorf("mkdir %s: %w", filepath.Dir(dst), err)
	}
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return "", fmt.Errorf("create sparse %s: %w", relName, err)
	}
	if err := f.Truncate(sizeBytes); err != nil {
		_ = f.Close()
		return "", fmt.Errorf("truncate %s: %w", relName, err)
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	if err := os.Chown(dst, int(s.UID), int(s.GID)); err != nil {
		return "", fmt.Errorf("chown %s: %w", dst, err)
	}
	return dst, nil
}

// CleanupChroot removes the per-VM jailer directory after the VM stops.
func (s JailerSpec) CleanupChroot() error {
	if err := ValidateID(s.ID); err != nil {
		return err
	}
	return os.RemoveAll(s.VMDir())
}

// ReflinkOrCopy XFS-reflinks src to dst (falling back to a copy on filesystems
// without FICLONE) with permissions mode.
func ReflinkOrCopy(src, dst string, mode os.FileMode) error {
	return cloneOrCopyFile(src, dst, mode)
}

func cloneOrCopyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()

	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if err := unix.IoctlFileClone(int(out.Fd()), int(in.Fd())); err == nil {
		return out.Close()
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}
