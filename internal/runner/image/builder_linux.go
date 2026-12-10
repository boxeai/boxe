//go:build linux

package image

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/boxeai/boxe/internal/runner/firecracker"
	"github.com/boxeai/boxe/internal/runner/systemd"
)

const (
	builderStatusSize = 4096
)

func builderBootArgs() string {
	console := "ttyS0"
	if runtime.GOARCH == "arm64" {
		console = "ttyAMA0"
	}
	return "console=" + console + " reboot=k panic=1 pci=off root=/dev/vda ro init=/sbin/builder-init"
}

func (s *Store) runBuilderVM(ctx context.Context, digestHex, inputTar string, inputTarBytes int64, finalExt4Path string) error {
	if s.cfg.KernelPath == "" || s.cfg.BuilderRootfs == "" {
		return errors.New("image builder requires KernelPath and BuilderRootfs")
	}

	var suffix [6]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return fmt.Errorf("generate builder id: %w", err)
	}
	buildID := fmt.Sprintf("img-%s-%s", digestHex[:12], hex.EncodeToString(suffix[:]))
	spec := firecracker.JailerSpec{
		ID:             buildID,
		JailerBin:      filepath.Join(s.cfg.DataDir, "bin", s.cfg.FirecrackerVer, "jailer"),
		FirecrackerBin: filepath.Join(s.cfg.DataDir, "bin", s.cfg.FirecrackerVer, "firecracker"),
		ChrootBaseDir:  filepath.Join(s.cfg.DataDir, "jailer"),
		UID:            s.cfg.JailerUID,
		GID:            s.cfg.JailerGID,
	}
	jailerArgs, err := spec.Args()
	if err != nil {
		return err
	}
	if err := spec.PrepareChroot(s.cfg.KernelPath, s.cfg.BuilderRootfs); err != nil {
		return fmt.Errorf("prepare builder chroot: %w", err)
	}
	defer func() { _ = spec.CleanupChroot() }()

	if _, err := spec.StageFile(inputTar, "input.tar", 0o444); err != nil {
		return fmt.Errorf("stage builder input.tar: %w", err)
	}
	outBytes := OutputExt4SizeBytes(inputTarBytes)
	outChrootHost, err := spec.CreateSparseFile("output.ext4", outBytes, 0o600)
	if err != nil {
		return fmt.Errorf("create builder output.ext4: %w", err)
	}
	statusChrootHost, err := spec.CreateSparseFile("status.raw", builderStatusSize, 0o600)
	if err != nil {
		return fmt.Errorf("create builder status.raw: %w", err)
	}

	mgr, err := systemd.NewManager(ctx)
	if err != nil {
		return err
	}
	defer mgr.Close()

	memMaxBytes := uint64(s.cfg.BuilderMemMiB+256) * 1024 * 1024
	if _, err := mgr.StartVMService(ctx, systemd.VMUnitSpec{
		ID:             buildID,
		ExecPath:       spec.JailerBin,
		Args:           jailerArgs,
		VCPUs:          s.cfg.BuilderVCPUs,
		MemoryMaxBytes: memMaxBytes,
	}); err != nil {
		return fmt.Errorf("start builder VM %s: %w", buildID, err)
	}
	defer func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		_ = mgr.StopVMService(stopCtx, buildID)
		cancel()
	}()

	fc := firecracker.NewClient(spec.APISockHostPath())
	waitCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := fc.WaitReady(waitCtx); err != nil {
		return err
	}
	if err := fc.PutMachineConfig(ctx, firecracker.MachineConfig{
		VCPUCount:  s.cfg.BuilderVCPUs,
		MemSizeMiB: s.cfg.BuilderMemMiB,
	}); err != nil {
		return err
	}
	if err := fc.PutBootSource(ctx, firecracker.BootSource{
		KernelImagePath: firecracker.ChrootKernelPath,
		BootArgs:        builderBootArgs(),
	}); err != nil {
		return err
	}
	// /dev/vda: read-only builder rootfs
	if err := fc.PutDrive(ctx, firecracker.Drive{
		DriveID:      "rootfs",
		PathOnHost:   firecracker.ChrootRootfsPath,
		IsRootDevice: true,
		IsReadOnly:   true,
	}); err != nil {
		return err
	}
	// /dev/vdb: read-only OCI layout tar
	if err := fc.PutDrive(ctx, firecracker.Drive{
		DriveID:    "input",
		PathOnHost: "/input.tar",
		IsReadOnly: true,
	}); err != nil {
		return err
	}
	// /dev/vdc: writable ext4 output image
	if err := fc.PutDrive(ctx, firecracker.Drive{
		DriveID:    "output",
		PathOnHost: "/output.ext4",
		IsReadOnly: false,
	}); err != nil {
		return err
	}
	// /dev/vdd: 4 KiB JSON status block
	if err := fc.PutDrive(ctx, firecracker.Drive{
		DriveID:    "status",
		PathOnHost: "/status.raw",
		IsReadOnly: false,
	}); err != nil {
		return err
	}
	// No network interface and no vsock: builder microVM is completely isolated.
	if err := fc.StartInstance(ctx); err != nil {
		return err
	}

	// Wait for builder systemd unit to exit (reboot -f).
	if err := waitUnitExit(ctx, mgr, buildID, 5*time.Minute); err != nil {
		return err
	}

	if err := checkBuilderStatus(statusChrootHost); err != nil {
		return err
	}

	// Atomically move the converted ext4 out of the jailer chroot into the
	// node's XFS image cache (same filesystem -> O(1) rename).
	if err := os.Chmod(outChrootHost, 0o644); err != nil {
		return fmt.Errorf("chmod output.ext4: %w", err)
	}
	if err := os.Rename(outChrootHost, finalExt4Path); err != nil {
		return fmt.Errorf("commit converted ext4 to %s: %w", finalExt4Path, err)
	}
	return nil
}

func waitUnitExit(ctx context.Context, mgr *systemd.Manager, id string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		st, err := mgr.UnitStatus(ctx, id)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if systemd.IsUnitNotFound(err) {
				// Transient unit already exited and was garbage-collected by systemd.
				return nil
			}
			if time.Now().After(deadline) {
				return fmt.Errorf("builder VM %s status check failed: %w", id, err)
			}
		} else if st.ActiveState == "inactive" || st.ActiveState == "failed" {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("builder VM %s timed out after %s (state=%s/%s)", id, timeout, st.ActiveState, st.SubState)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func checkBuilderStatus(path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read builder status: %w", err)
	}
	trimmed := bytes.TrimRight(raw, "\x00\r\n ")
	if len(trimmed) == 0 {
		return errors.New("builder microVM exited without writing status")
	}
	line := strings.SplitN(string(trimmed), "\n", 2)[0]
	var res struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
	}
	if err := json.Unmarshal([]byte(line), &res); err != nil {
		return fmt.Errorf("parse builder status %q: %w", line, err)
	}
	if !res.OK {
		return fmt.Errorf("builder microVM failed: %s", res.Error)
	}
	return nil
}
