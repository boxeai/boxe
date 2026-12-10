package main

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	"github.com/boxeai/boxe/internal/decisionlog"
	"github.com/boxeai/boxe/internal/installsettings"
	"github.com/boxeai/boxe/internal/runner/firecracker"
	"github.com/boxeai/boxe/internal/runner/image"
	"github.com/boxeai/boxe/internal/runner/node"
	"github.com/boxeai/boxe/internal/runner/systemd"
	"github.com/boxeai/boxe/internal/spiffeid"
	"github.com/boxeai/boxe/internal/tlsconfig"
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
		case "image-pull":
			return runRunnerImagePull(ctx, args[1:], log)
		case "image-test-hostile":
			return runRunnerImageTestHostile(ctx, args[1:], log)
		}
	}
	return runRunnerDaemon(ctx, args, log)
}

func runRunnerDaemon(ctx context.Context, args []string, log *slog.Logger) error {
	fs := flag.NewFlagSet("runner", flag.ContinueOnError)
	dataDir := fs.String("data-dir", defaultRunnerDataDir, "node XFS data directory for Firecracker binaries, jailer chroots, and images")
	fcVersion := fs.String("firecracker-version", defaultFirecrackerVer, "pinned Firecracker binary version directory under <data-dir>/bin")
	nodeName := fs.String("node-name", os.Getenv("NODE_NAME"), "Kubernetes node name for the Pod informer (empty runs standalone adopt-only mode)")
	kubeletPodsDir := fs.String("kubelet-pods-dir", "/var/lib/kubelet/pods", "host kubelet pods directory for emptyDir guest.sock binding")
	egressAddr := fs.String("egress-addr", os.Getenv("BOXE_EGRESS_ADDR"), "boxe-egress address for per-VM channel terminator (host:port)")
	trustDomain := fs.String("trust-domain", "boxe.local", "SPIFFE trust domain")
	certFile := fs.String("cert", "/var/run/boxe-certs/tls.crt", "boxe-runner component TLS certificate")
	keyFile := fs.String("key", "/var/run/boxe-certs/tls.key", "boxe-runner component TLS private key")
	trustBundle := fs.String("trust-bundle", "/var/run/boxe-certs/ca.pem", "component CA trust bundle")
	guestTrustBundle := fs.String("guest-trust-bundle", "/var/run/boxe-guest-trust/ca-bundle.pem", "Guest trust bundle (public + MITM roots) injected into Firecracker Guests")
	egressToken := fs.String("egress-token", "/var/run/secrets/boxe-egress/token", "projected node-bound SA token file (audience boxe-egress)")
	healthListen := fs.String("health-listen", ":8081", "plain HTTP /readyz and /healthz listen address (empty: none)")
	metricsListen := fs.String("metrics-listen", ":9091", "plain HTTP /metrics listen address (empty: none)")
	if err := fs.Parse(args); err != nil {
		return usageError(err.Error() + "\n")
	}

	if *nodeName != "" {
		restCfg, err := rest.InClusterConfig()
		if err != nil {
			return fmt.Errorf("in-cluster kube config: %w", err)
		}
		kube, err := kubernetes.NewForConfig(restCfg)
		if err != nil {
			return fmt.Errorf("kubernetes client: %w", err)
		}
		dyn, err := dynamic.NewForConfig(restCfg)
		if err != nil {
			return fmt.Errorf("dynamic kubernetes client: %w", err)
		}
		var egressTLS *tls.Config
		if *egressAddr != "" {
			src, err := componentCertificate(ctx, log, *certFile, *keyFile, *trustBundle)
			if err != nil {
				return fmt.Errorf("load runner component cert: %w", err)
			}
			egressID, err := spiffeid.Component(*trustDomain, installsettings.Namespace, "boxe-egress")
			if err != nil {
				return err
			}
			egressTLS = src.ClientConfig(tlsconfig.AuthorizeIDs(egressID))
		}
		reg := decisionlog.NewRegistry()
		rec, err := node.New(ctx, node.Config{
			NodeName:       *nodeName,
			DataDir:        *dataDir,
			FirecrackerVer: *fcVersion,
			KubeletPodsDir: *kubeletPodsDir,
			JailerUID:      defaultJailerUID,
			JailerGID:      defaultJailerGID,
			EgressAddr:     *egressAddr,
			EgressTLS:      egressTLS,
			TokenPath:      *egressToken,
			GuestTrustPath: *guestTrustBundle,
			Kube:           kube,
			Dynamic:        dyn,
			Log:            log,
			Metrics:        node.NewMetrics(reg),
		})
		if err != nil {
			return err
		}
		if *metricsListen != "" {
			decisionlog.Serve(ctx, *metricsListen, reg, log)
		}
		if *healthListen != "" {
			mux := http.NewServeMux()
			mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte("ok\n"))
			})
			mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
				if err := rec.Ready(); err != nil {
					http.Error(w, err.Error(), http.StatusServiceUnavailable)
					return
				}
				_, _ = w.Write([]byte("ok\n"))
			})
			health := &http.Server{Addr: *healthListen, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
			go func() {
				<-ctx.Done()
				_ = health.Close()
			}()
			go func() {
				if err := health.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
					log.Error("runner health server", "err", err)
				}
			}()
		}
		log.Info("boxe-runner started", "node", *nodeName, "data_dir", *dataDir, "firecracker_version", *fcVersion, "egress_addr", *egressAddr, "pid", os.Getpid())
		return rec.Run(ctx)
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
	cli := &http.Client{
		Transport: &http.Transport{
			DialContext: func(dctx context.Context, _, _ string) (net.Conn, error) {
				return firecracker.DialVsock(dctx, udsPath, defaultGuestAgentPort)
			},
			DisableKeepAlives: true,
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://vsock/ping", nil)
	if err != nil {
		return err
	}
	resp, err := cli.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return fmt.Errorf("read ping response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("guest ping HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var out struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return fmt.Errorf("decode ping response: %w", err)
	}
	if !out.OK {
		return errors.New("guest ping returned ok=false: " + out.Error)
	}
	return nil
}

func runRunnerImagePull(ctx context.Context, args []string, log *slog.Logger) error {
	fs := flag.NewFlagSet("runner image-pull", flag.ContinueOnError)
	ref := fs.String("ref", "", "OCI image reference (e.g. alpine:3.21)")
	dataDir := fs.String("data-dir", defaultRunnerDataDir, "node XFS data directory")
	fcVersion := fs.String("firecracker-version", defaultFirecrackerVer, "pinned Firecracker binary version")
	kernelPath := fs.String("kernel", filepath.Join(defaultRunnerDataDir, "guest", "vmlinux"), "Guest kernel path")
	builderRootfs := fs.String("builder-rootfs", filepath.Join(defaultRunnerDataDir, "guest", "builder-rootfs.ext4"), "builder microVM ext4 rootfs path")
	if err := fs.Parse(args); err != nil {
		return usageError(err.Error() + "\n")
	}
	if *ref == "" {
		return usageError("usage: boxe runner image-pull --ref <image>\n")
	}
	store := image.NewStore(image.Config{
		DataDir:        *dataDir,
		FirecrackerVer: *fcVersion,
		KernelPath:     *kernelPath,
		BuilderRootfs:  *builderRootfs,
	})
	entry, err := store.EnsureImage(ctx, *ref)
	if err != nil {
		return err
	}
	log.Info("image_ready", "ref", *ref, "digest", entry.Digest, "ext4", entry.Ext4Path, "cmd", entry.Meta.Cmd, "entrypoint", entry.Meta.Entrypoint)
	return nil
}

// runRunnerImageTestHostile builds an in-memory OCI image containing hostile
// tar entries (path traversal, hardlink, device node) and runs it through the
// confined builder microVM to prove nothing is written outside its own ext4.
func runRunnerImageTestHostile(ctx context.Context, args []string, log *slog.Logger) error {
	fs := flag.NewFlagSet("runner image-test-hostile", flag.ContinueOnError)
	dataDir := fs.String("data-dir", defaultRunnerDataDir, "node XFS data directory")
	fcVersion := fs.String("firecracker-version", defaultFirecrackerVer, "pinned Firecracker binary version")
	kernelPath := fs.String("kernel", filepath.Join(defaultRunnerDataDir, "guest", "vmlinux"), "Guest kernel path")
	builderRootfs := fs.String("builder-rootfs", filepath.Join(defaultRunnerDataDir, "guest", "builder-rootfs.ext4"), "builder microVM ext4 rootfs path")
	if err := fs.Parse(args); err != nil {
		return usageError(err.Error() + "\n")
	}

	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	entries := []struct {
		hdr  *tar.Header
		body []byte
	}{
		{
			hdr:  &tar.Header{Name: "hello.txt", Mode: 0o644, Size: int64(len("ok\n")), Typeflag: tar.TypeReg},
			body: []byte("ok\n"),
		},
		{
			hdr:  &tar.Header{Name: "../../../../tmp/boxe-hostile-escape", Mode: 0o644, Size: int64(len("pwn\n")), Typeflag: tar.TypeReg},
			body: []byte("pwn\n"),
		},
		{
			hdr: &tar.Header{Name: "hardlink-escape", Typeflag: tar.TypeLink, Linkname: "/etc/passwd"},
		},
		{
			hdr: &tar.Header{Name: "dev-escape", Typeflag: tar.TypeChar, Mode: 0o666, Devmajor: 1, Devminor: 3},
		},
	}
	for _, e := range entries {
		if err := tw.WriteHeader(e.hdr); err != nil {
			return err
		}
		if len(e.body) > 0 {
			if _, err := tw.Write(e.body); err != nil {
				return err
			}
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	rawLayer := buf.Bytes()
	layer, err := tarball.LayerFromOpener(func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(rawLayer)), nil
	})
	if err != nil {
		return fmt.Errorf("build hostile layer: %w", err)
	}
	img, err := mutate.AppendLayers(empty.Image, layer)
	if err != nil {
		return fmt.Errorf("append hostile layer: %w", err)
	}

	store := image.NewStore(image.Config{
		DataDir:        *dataDir,
		FirecrackerVer: *fcVersion,
		KernelPath:     *kernelPath,
		BuilderRootfs:  *builderRootfs,
	})
	entry, buildErr := store.EnsureV1Image(ctx, img)
	// Either umoci rejects the hostile layer cleanly OR produces an isolated
	// ext4; either way nothing may be written on the host or runner filesystem.
	if _, statErr := os.Stat("/tmp/boxe-hostile-escape"); statErr == nil {
		return errors.New("FAIL: hostile layer escaped to /tmp/boxe-hostile-escape")
	}
	if buildErr != nil {
		log.Info("hostile_image_rejected_safely", "err", buildErr.Error())
		return nil
	}
	log.Info("hostile_image_contained_in_ext4", "digest", entry.Digest, "ext4", entry.Ext4Path)
	return nil
}
