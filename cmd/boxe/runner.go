package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/boxeai/boxe/internal/runner/firecracker"
	"github.com/boxeai/boxe/internal/runner/systemd"
)

const (
	defaultRunnerDataDir  = "/var/lib/boxe-runner"
	defaultFirecrackerVer = "v1.18.0"
	defaultJailerUID      = 10001
	defaultJailerGID      = 10001
	defaultGuestAgentPort = 5000
	defaultMemOverheadMiB = 128
	defaultGuestBootArgs  = "console=ttyS0 reboot=k panic=1 pci=off root=/dev/vda rw init=/sbin/init"
)

func runRunner(ctx context.Context, args []string, log *slog.Logger) error {
	if len(args) > 0 {
		switch args[0] {
		case "vm-start":
			return runRunnerVMStart(ctx, args[1:], log)
		case "vm-stop":
			return runRunnerVMStop(ctx, args[1:], log)
		case "vm-ping":
			return runRunnerVMPing(ctx, args[1:], log)
		}
	}
	return runRunnerDaemon(ctx, args, log)
}

func runRunnerDaemon(ctx context.Context, args []string, log *slog.Logger) error {
	fs := flag.NewFlagSet("runner", flag.ContinueOnError)
	dataDir := fs.String("data-dir", defaultRunnerDataDir, "node XFS data directory for Firecracker binaries, jailer chroots, and images")
	fcVersion := fs.String("firecracker-version", defaultFirecrackerVer, "pinned Firecracker binary version directory under <data-dir>/bin")
	if err := fs.Parse(args); err != nil {
		return usageError(err.Error() + "\n")
	}

	mgr, err := systemd.NewManager(ctx)
	if err != nil {
		return err
	}
	defer mgr.Close()

	fcBin := filepath.Join(*dataDir, "bin", *fcVersion, "firecracker")
	chrootBase := filepath.Join(*dataDir, "jailer")

	adopt := func() {
		units, err := mgr.ListVMServices(ctx)
		if err != nil {
			log.Error("list host VM services", "err", err)
			return
		}
		for _, u := range units {
			if u.ActiveState != "active" {
				log.Info("skipping inactive VM service", "unit", u.UnitName, "vm_id", u.VMID, "state", u.ActiveState, "sub_state", u.SubState)
				continue
			}
			spec := firecracker.JailerSpec{
				ID:             u.VMID,
				FirecrackerBin: fcBin,
				ChrootBaseDir:  chrootBase,
			}
			apiCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
			info, err := firecracker.NewClient(spec.APISockHostPath()).GetInstanceInfo(apiCtx)
			cancel()
			if err != nil {
				log.Warn("failed to probe surviving VM API socket", "unit", u.UnitName, "vm_id", u.VMID, "main_pid", u.MainPID, "err", err)
				continue
			}
			log.Info("adopted_vm",
				"unit", u.UnitName,
				"vm_id", u.VMID,
				"main_pid", u.MainPID,
				"cgroup", u.ControlGroup,
				"fc_state", info.State,
				"vmm_version", info.VMMVersion,
			)
		}
	}

	log.Info("boxe-runner started", "data_dir", *dataDir, "firecracker_version", *fcVersion, "pid", os.Getpid())
	adopt()

	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			// Never stop host boxe-vm-*.service units on runner shutdown: VMs must
			// survive DaemonSet rollouts and restarts.
			log.Info("boxe-runner shutting down (leaving host VM services running)")
			return nil
		case <-ticker.C:
			adopt()
		}
	}
}

func runRunnerVMStart(ctx context.Context, args []string, log *slog.Logger) error {
	fs := flag.NewFlagSet("runner vm-start", flag.ContinueOnError)
	id := fs.String("id", "", "VM identifier (alphanumeric and '-', 1..64 chars)")
	dataDir := fs.String("data-dir", defaultRunnerDataDir, "node XFS data directory")
	fcVersion := fs.String("firecracker-version", defaultFirecrackerVer, "pinned Firecracker binary version")
	kernelPath := fs.String("kernel", "", "path to Guest kernel image")
	rootfsPath := fs.String("rootfs", "", "path to Guest ext4 rootfs image")
	vcpus := fs.Int("vcpus", 1, "vCPU count and host CPUQuota")
	memMiB := fs.Int("mem-mib", 512, "Guest RAM in MiB")
	uid := fs.Uint("uid", defaultJailerUID, "non-root UID for jailer")
	gid := fs.Uint("gid", defaultJailerGID, "non-root GID for jailer")
	waitPing := fs.Duration("wait-ping", 30*time.Second, "wait for Guest vsock ping (0 to skip)")
	if err := fs.Parse(args); err != nil {
		return usageError(err.Error() + "\n")
	}
	if *id == "" || *kernelPath == "" || *rootfsPath == "" {
		return usageError("usage: boxe runner vm-start --id <id> --kernel <path> --rootfs <path>\n")
	}

	spec := firecracker.JailerSpec{
		ID:             *id,
		JailerBin:      filepath.Join(*dataDir, "bin", *fcVersion, "jailer"),
		FirecrackerBin: filepath.Join(*dataDir, "bin", *fcVersion, "firecracker"),
		ChrootBaseDir:  filepath.Join(*dataDir, "jailer"),
		UID:            uint32(*uid),
		GID:            uint32(*gid),
	}
	jailerArgs, err := spec.Args()
	if err != nil {
		return err
	}
	if err := spec.PrepareChroot(*kernelPath, *rootfsPath); err != nil {
		return err
	}

	mgr, err := systemd.NewManager(ctx)
	if err != nil {
		return err
	}
	defer mgr.Close()

	memMaxBytes := uint64(*memMiB+defaultMemOverheadMiB) * 1024 * 1024
	unitName, err := mgr.StartVMService(ctx, systemd.VMUnitSpec{
		ID:             *id,
		ExecPath:       spec.JailerBin,
		Args:           jailerArgs,
		VCPUs:          *vcpus,
		MemoryMaxBytes: memMaxBytes,
	})
	if err != nil {
		return err
	}

	fc := firecracker.NewClient(spec.APISockHostPath())
	waitCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := fc.WaitReady(waitCtx); err != nil {
		return err
	}
	if err := fc.PutMachineConfig(ctx, firecracker.MachineConfig{VCPUCount: *vcpus, MemSizeMiB: *memMiB}); err != nil {
		return err
	}
	if err := fc.PutBootSource(ctx, firecracker.BootSource{KernelImagePath: firecracker.ChrootKernelPath, BootArgs: defaultGuestBootArgs}); err != nil {
		return err
	}
	if err := fc.PutDrive(ctx, firecracker.Drive{DriveID: "rootfs", PathOnHost: firecracker.ChrootRootfsPath, IsRootDevice: true, IsReadOnly: false}); err != nil {
		return err
	}
	if err := fc.PutVsock(ctx, firecracker.VsockConfig{GuestCID: 3, UDSPath: firecracker.ChrootVsockPath}); err != nil {
		return err
	}
	if err := fc.StartInstance(ctx); err != nil {
		return err
	}

	if *waitPing > 0 {
		if err := waitGuestVsockPing(ctx, spec.VsockHostPath(), *waitPing); err != nil {
			return err
		}
	}

	st, err := mgr.UnitStatus(ctx, *id)
	if err != nil {
		return err
	}
	log.Info("started_vm",
		"unit", unitName,
		"vm_id", *id,
		"main_pid", st.MainPID,
		"cgroup", st.ControlGroup,
		"api_sock", spec.APISockHostPath(),
		"vsock", spec.VsockHostPath(),
	)
	return nil
}

func runRunnerVMStop(ctx context.Context, args []string, log *slog.Logger) error {
	fs := flag.NewFlagSet("runner vm-stop", flag.ContinueOnError)
	id := fs.String("id", "", "VM identifier")
	dataDir := fs.String("data-dir", defaultRunnerDataDir, "node XFS data directory")
	fcVersion := fs.String("firecracker-version", defaultFirecrackerVer, "pinned Firecracker binary version")
	if err := fs.Parse(args); err != nil {
		return usageError(err.Error() + "\n")
	}
	if *id == "" {
		return usageError("usage: boxe runner vm-stop --id <id>\n")
	}

	mgr, err := systemd.NewManager(ctx)
	if err != nil {
		return err
	}
	defer mgr.Close()
	if err := mgr.StopVMService(ctx, *id); err != nil {
		return err
	}
	spec := firecracker.JailerSpec{
		ID:             *id,
		FirecrackerBin: filepath.Join(*dataDir, "bin", *fcVersion, "firecracker"),
		ChrootBaseDir:  filepath.Join(*dataDir, "jailer"),
	}
	if err := spec.CleanupChroot(); err != nil {
		return err
	}
	log.Info("stopped_vm", "vm_id", *id)
	return nil
}

func runRunnerVMPing(ctx context.Context, args []string, log *slog.Logger) error {
	fs := flag.NewFlagSet("runner vm-ping", flag.ContinueOnError)
	id := fs.String("id", "", "VM identifier")
	dataDir := fs.String("data-dir", defaultRunnerDataDir, "node XFS data directory")
	fcVersion := fs.String("firecracker-version", defaultFirecrackerVer, "pinned Firecracker binary version")
	timeout := fs.Duration("timeout", 10*time.Second, "ping timeout")
	if err := fs.Parse(args); err != nil {
		return usageError(err.Error() + "\n")
	}
	if *id == "" {
		return usageError("usage: boxe runner vm-ping --id <id>\n")
	}
	spec := firecracker.JailerSpec{
		ID:             *id,
		FirecrackerBin: filepath.Join(*dataDir, "bin", *fcVersion, "firecracker"),
		ChrootBaseDir:  filepath.Join(*dataDir, "jailer"),
	}
	if err := waitGuestVsockPing(ctx, spec.VsockHostPath(), *timeout); err != nil {
		return err
	}
	log.Info("ping_ok", "vm_id", *id)
	return nil
}

func waitGuestVsockPing(ctx context.Context, udsPath string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	var lastErr error
	for time.Now().Before(deadline) {
		pingCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		err := guestVsockPingOnce(pingCtx, udsPath)
		cancel()
		if err == nil {
			return nil
		}
		lastErr = err
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(150 * time.Millisecond):
		}
	}
	return fmt.Errorf("guest vsock ping timed out after %s: %w", timeout, lastErr)
}

func guestVsockPingOnce(ctx context.Context, udsPath string) error {
	conn, err := firecracker.DialVsock(ctx, udsPath, defaultGuestAgentPort)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	if _, err := conn.Write([]byte("{\"op\":\"ping\"}\n")); err != nil {
		return fmt.Errorf("write ping: %w", err)
	}
	line, err := bufio.NewReader(conn).ReadBytes('\n')
	if err != nil {
		return fmt.Errorf("read ping response: %w", err)
	}
	var resp struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
	}
	if err := json.Unmarshal(line, &resp); err != nil {
		return fmt.Errorf("decode ping response: %w", err)
	}
	if !resp.OK {
		return errors.New("guest ping returned ok=false: " + resp.Error)
	}
	return nil
}
