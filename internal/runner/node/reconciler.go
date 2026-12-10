// Package node implements boxe-runner's per-node Pod informer and Firecracker
// VM lifecycle manager.
package node

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/cache"

	"github.com/boxeai/boxe/internal/runner/bridge"
	"github.com/boxeai/boxe/internal/runner/fence"
	"github.com/boxeai/boxe/internal/runner/firecracker"
	"github.com/boxeai/boxe/internal/runner/guestproto"
	"github.com/boxeai/boxe/internal/runner/image"
	"github.com/boxeai/boxe/internal/runner/podspec"
	"github.com/boxeai/boxe/internal/runner/systemd"
	"github.com/boxeai/boxe/internal/runner/terminator"
)

const (
	labelClass         = "boxe.ai/class"
	sandboxAPIVersion  = "boxe.ai/v1alpha1"
	sandboxKind        = "Sandbox"
	memOverheadMiB     = 128
	defaultKubeletPods = "/var/lib/kubelet/pods"
)

func guestBootArgs() string {
	console := "ttyS0"
	if runtime.GOARCH == "arm64" {
		console = "ttyAMA0"
	}
	return "console=" + console + " reboot=k panic=1 pci=off root=/dev/vda rw init=/sbin/init"
}

// Config configures one node's Firecracker VM reconciler.
type Config struct {
	NodeName       string
	DataDir        string
	FirecrackerVer string
	KubeletPodsDir string
	JailerUID      uint32
	JailerGID      uint32
	EgressAddr     string
	EgressTLS      *tls.Config
	TokenPath      string
	GuestTrustPath string
	Kube           kubernetes.Interface
	Dynamic        dynamic.Interface
	Log            *slog.Logger
	Metrics        *Metrics
}

// Metrics holds Prometheus collectors for boxe-runner.
type Metrics struct {
	VMsActive      prometheus.Gauge
	VMLaunches     *prometheus.CounterVec
	Snapshots      *prometheus.CounterVec
	VMBootDuration prometheus.Histogram
}

// NewMetrics registers boxe-runner's Prometheus metrics on reg.
func NewMetrics(reg prometheus.Registerer) *Metrics {
	m := &Metrics{
		VMsActive: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "boxe_runner_vms_active",
			Help: "Number of active Firecracker microVMs currently tracked by boxe-runner on this node.",
		}),
		VMLaunches: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "boxe_runner_vm_launches_total",
			Help: "Firecracker microVM launch and snapshot-restore attempts by result (ok, error).",
		}, []string{"result"}),
		Snapshots: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "boxe_runner_snapshots_total",
			Help: "SandboxSnapshot creation attempts on this node by result (ok, error).",
		}, []string{"result"}),
		VMBootDuration: prometheus.NewHistogram(prometheus.HistogramOpts{
			Name:    "boxe_runner_vm_boot_duration_seconds",
			Help:    "Wall-clock duration of Firecracker microVM launch or snapshot restore in seconds.",
			Buckets: prometheus.DefBuckets,
		}),
	}
	reg.MustRegister(m.VMsActive, m.VMLaunches, m.Snapshots, m.VMBootDuration)
	return m
}

type managedVM struct {
	podUID    string
	namespace string
	podName   string
	pod       *corev1.Pod
	spec      firecracker.JailerSpec
	br        *bridge.Server
	term      *terminator.Terminator
	paused    bool
}

// Reconciler watches Anchor Pods scheduled to Config.NodeName and drives their
// jailed Firecracker VMs via host systemd transient services.
type Reconciler struct {
	cfg      Config
	mgr      *systemd.Manager
	images   *image.Store
	informer cache.SharedIndexInformer

	mu       sync.Mutex
	vms      map[string]*managedVM // podUID -> managedVM
	vmLocks  map[string]*sync.Mutex
	starting map[string]bool // podUID currently starting

	tokMu     sync.Mutex
	tokVal    string
	tokExpiry time.Time

	snapMu   sync.Mutex
	snapBusy map[string]bool // snapshotUID currently processing

	ready atomic.Bool
}

// Ready reports nil once boxe-runner's Pod informer has synced.
func (r *Reconciler) Ready() error {
	if !r.ready.Load() {
		return fmt.Errorf("boxe-runner pod informer not yet synced")
	}
	return nil
}

func (r *Reconciler) updateVMsActiveLocked() {
	if r.cfg.Metrics != nil {
		r.cfg.Metrics.VMsActive.Set(float64(len(r.vms)))
	}
}

func (r *Reconciler) recordVMLaunch(result string, dur time.Duration) {
	if r.cfg.Metrics != nil {
		r.cfg.Metrics.VMLaunches.WithLabelValues(result).Inc()
		if result == "ok" {
			r.cfg.Metrics.VMBootDuration.Observe(dur.Seconds())
		}
	}
}

func (r *Reconciler) recordSnapshot(result string) {
	if r.cfg.Metrics != nil {
		r.cfg.Metrics.Snapshots.WithLabelValues(result).Inc()
	}
}

func (r *Reconciler) emitEvent(ctx context.Context, apiVersion, kind, ns, name string, uid types.UID, reason, msg string) {
	if r.cfg.Kube == nil || ns == "" || name == "" {
		return
	}
	now := metav1.Now()
	ev := &corev1.Event{
		ObjectMeta: metav1.ObjectMeta{
			GenerateName: name + "-",
			Namespace:    ns,
		},
		InvolvedObject: corev1.ObjectReference{
			APIVersion: apiVersion,
			Kind:       kind,
			Namespace:  ns,
			Name:       name,
			UID:        uid,
		},
		Reason:         reason,
		Message:        msg,
		Source:         corev1.EventSource{Component: "boxe-runner", Host: r.cfg.NodeName},
		FirstTimestamp: now,
		LastTimestamp:  now,
		Count:          1,
		Type:           corev1.EventTypeWarning,
	}
	ectx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if _, err := r.cfg.Kube.CoreV1().Events(ns).Create(ectx, ev, metav1.CreateOptions{}); err != nil {
		r.cfg.Log.Debug("emit warning event failed", "kind", kind, "object", ns+"/"+name, "reason", reason, "err", err)
	}
}

// New creates a node Reconciler connected to host systemd.
func New(ctx context.Context, cfg Config) (*Reconciler, error) {
	if cfg.NodeName == "" {
		return nil, fmt.Errorf("runner requires NodeName")
	}
	if cfg.Kube == nil {
		return nil, fmt.Errorf("runner requires Kubernetes client")
	}
	if cfg.KubeletPodsDir == "" {
		cfg.KubeletPodsDir = defaultKubeletPods
	}
	if cfg.JailerUID == 0 {
		cfg.JailerUID = 10001
	}
	if cfg.JailerGID == 0 {
		cfg.JailerGID = 10001
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}

	mgr, err := systemd.NewManager(ctx)
	if err != nil {
		return nil, err
	}

	guestDir := filepath.Join(cfg.DataDir, "guest")
	imgStore := image.NewStore(image.Config{
		DataDir:        cfg.DataDir,
		FirecrackerVer: cfg.FirecrackerVer,
		KernelPath:     filepath.Join(guestDir, "vmlinux"),
		BuilderRootfs:  filepath.Join(guestDir, "builder-rootfs.ext4"),
		JailerUID:      cfg.JailerUID,
		JailerGID:      cfg.JailerGID,
	})

	lw := cache.NewListWatchFromClient(
		cfg.Kube.CoreV1().RESTClient(),
		"pods",
		metav1.NamespaceAll,
		fields.OneTermEqualSelector("spec.nodeName", cfg.NodeName),
	)
	inf := cache.NewSharedIndexInformer(lw, &corev1.Pod{}, 30*time.Second, cache.Indexers{})

	return &Reconciler{
		cfg:      cfg,
		mgr:      mgr,
		images:   imgStore,
		informer: inf,
		vms:      make(map[string]*managedVM),
		vmLocks:  make(map[string]*sync.Mutex),
		starting: make(map[string]bool),
		snapBusy: make(map[string]bool),
	}, nil
}

// lockVM serializes all lifecycle operations (launch, adopt, stop, pause/resume,
// snapshot) for a single podUID.
func (r *Reconciler) lockVM(podUID string) func() {
	r.mu.Lock()
	lk, ok := r.vmLocks[podUID]
	if !ok {
		lk = &sync.Mutex{}
		r.vmLocks[podUID] = lk
	}
	r.mu.Unlock()
	lk.Lock()
	return lk.Unlock
}

func (r *Reconciler) readRunnerToken() (string, error) {
	r.tokMu.Lock()
	defer r.tokMu.Unlock()
	if r.tokVal != "" && time.Now().Before(r.tokExpiry) {
		return r.tokVal, nil
	}
	b, err := os.ReadFile(r.cfg.TokenPath)
	if err != nil {
		return "", err
	}
	tok := strings.TrimSpace(string(b))
	if tok == "" {
		return "", fmt.Errorf("empty runner token at %s", r.cfg.TokenPath)
	}
	r.tokVal = tok
	r.tokExpiry = time.Now().Add(5 * time.Second)
	return tok, nil
}

// Run starts the Pod informer, re-adopts surviving VMs, reaps orphans, and
// reconciles Anchor Pods until ctx is cancelled. On shutdown, running host VM
// services are left intact so DaemonSet rollouts never kill Sandboxes.
func (r *Reconciler) Run(ctx context.Context) error {
	defer r.mgr.Close()

	_, err := r.informer.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc: func(obj any) {
			if p, ok := obj.(*corev1.Pod); ok {
				go r.reconcilePod(ctx, p)
			}
		},
		UpdateFunc: func(_, newObj any) {
			if p, ok := newObj.(*corev1.Pod); ok {
				go r.reconcilePod(ctx, p)
			}
		},
		DeleteFunc: func(obj any) {
			if p, ok := extractDeletedPod(obj); ok {
				go func(uid string) {
					stopCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
					defer cancel()
					r.stopVM(stopCtx, uid, "pod_deleted")
				}(string(p.UID))
			}
		},
	})
	if err != nil {
		return fmt.Errorf("register pod event handler: %w", err)
	}

	stopCh := make(chan struct{})
	go r.informer.Run(stopCh)
	if !cache.WaitForCacheSync(ctx.Done(), r.informer.HasSynced) {
		close(stopCh)
		return fmt.Errorf("pod informer cache sync failed: %w", ctx.Err())
	}

	r.ready.Store(true)
	r.cfg.Log.Info("boxe-runner pod informer synced", "node", r.cfg.NodeName)
	r.sweepStartupOrphans(ctx)
	r.syncHostUnits(ctx)
	r.startSnapshotInformer(ctx, stopCh)

	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			close(stopCh)
			r.closeBridgesOnly()
			r.cfg.Log.Info("boxe-runner shutting down (leaving host VM services running)")
			return nil
		case <-ticker.C:
			r.syncHostUnits(ctx)
		}
	}
}

func (r *Reconciler) closeBridgesOnly() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, vm := range r.vms {
		if vm.br != nil {
			vm.br.Close()
		}
		if vm.term != nil {
			vm.term.Close()
		}
	}
}

// IsAuthorizedAnchorPod checks that pod is a genuine controller-created Anchor
// Pod carrying the admission-guarded boxe.ai/class label, a Sandbox controller
// ownerReference, and a boxe.ai/vm-spec annotation.
func IsAuthorizedAnchorPod(pod *corev1.Pod) bool {
	if pod == nil || pod.Labels[labelClass] == "" {
		return false
	}
	if pod.Annotations[podspec.AnnotationVMSpec] == "" {
		return false
	}
	for _, ref := range pod.OwnerReferences {
		if ref.Controller != nil && *ref.Controller && ref.APIVersion == sandboxAPIVersion && ref.Kind == sandboxKind {
			return true
		}
	}
	return false
}

func (r *Reconciler) jailerSpec(podUID string) firecracker.JailerSpec {
	return firecracker.JailerSpec{
		ID:             podUID,
		JailerBin:      filepath.Join(r.cfg.DataDir, "bin", r.cfg.FirecrackerVer, "jailer"),
		FirecrackerBin: filepath.Join(r.cfg.DataDir, "bin", r.cfg.FirecrackerVer, "firecracker"),
		ChrootBaseDir:  filepath.Join(r.cfg.DataDir, "jailer"),
		UID:            r.cfg.JailerUID,
		GID:            r.cfg.JailerGID,
	}
}

func (r *Reconciler) anchorSockHostPath(podUID string) string {
	return filepath.Join(r.cfg.KubeletPodsDir, podUID, "volumes", "kubernetes.io~empty-dir", podspec.VolumeRunnerSock, "guest.sock")
}

// sweepStartupOrphans cleans up leftover builder microVM units (boxe-vm-img-*.service),
// their jailer chroots, and stale .layout-* / .in-*.tar temp files under <DataDir>/images/
// left behind if boxe-runner crashed mid-image-build.
func (r *Reconciler) sweepStartupOrphans(ctx context.Context) {
	if r.mgr != nil {
		units, err := r.mgr.ListVMServices(ctx)
		if err != nil {
			r.cfg.Log.Warn("startup orphan sweep: list host VM services failed", "err", err)
		} else {
			for _, u := range units {
				if !strings.HasPrefix(u.VMID, "img-") {
					continue
				}
				r.cfg.Log.Info("sweeping orphaned builder VM unit", "unit", u.UnitName, "vm_id", u.VMID, "state", u.ActiveState)
				if err := r.mgr.StopVMService(ctx, u.VMID); err != nil {
					r.cfg.Log.Warn("stop orphaned builder VM unit failed", "vm_id", u.VMID, "err", err)
				}
				if err := r.jailerSpec(u.VMID).CleanupChroot(); err != nil {
					r.cfg.Log.Warn("cleanup orphaned builder chroot failed", "vm_id", u.VMID, "err", err)
				}
			}
		}
	}
	r.sweepOrphanDirs()
}

func (r *Reconciler) sweepOrphanDirs() {
	if r.cfg.DataDir == "" {
		return
	}
	jailerDir := filepath.Join(r.cfg.DataDir, "jailer", "firecracker")
	if entries, err := os.ReadDir(jailerDir); err == nil {
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), "img-") {
				p := filepath.Join(jailerDir, e.Name())
				r.cfg.Log.Info("removing leftover builder jailer chroot", "path", p)
				if err := os.RemoveAll(p); err != nil {
					r.cfg.Log.Warn("remove leftover builder chroot failed", "path", p, "err", err)
				}
			}
		}
	}
	imagesDir := filepath.Join(r.cfg.DataDir, "images")
	if entries, err := os.ReadDir(imagesDir); err == nil {
		for _, e := range entries {
			name := e.Name()
			if strings.HasPrefix(name, ".layout-") || (strings.HasPrefix(name, ".in-") && strings.HasSuffix(name, ".tar")) {
				p := filepath.Join(imagesDir, name)
				r.cfg.Log.Info("removing stale image build temp artifact", "path", p)
				if err := os.RemoveAll(p); err != nil {
					r.cfg.Log.Warn("remove stale image build temp artifact failed", "path", p, "err", err)
				}
			}
		}
	}
}

// syncHostUnits re-adopts surviving host boxe-vm-*.service units whose Anchor
// Pod is still active on this node and reaps orphans whose Pod disappeared.
func (r *Reconciler) syncHostUnits(ctx context.Context) {
	livePods := make(map[string]*corev1.Pod)
	for _, obj := range r.informer.GetStore().List() {
		p, ok := obj.(*corev1.Pod)
		if !ok || !IsAuthorizedAnchorPod(p) {
			continue
		}
		if p.DeletionTimestamp != nil || p.Status.Phase == corev1.PodFailed || p.Status.Phase == corev1.PodSucceeded {
			continue
		}
		livePods[string(p.UID)] = p
	}

	units, err := r.mgr.ListVMServices(ctx)
	if err != nil {
		r.cfg.Log.Error("list host VM services", "err", err)
		return
	}
	for _, u := range units {
		// Builder microVMs use prefix img-; skip them from orphan reaping.
		if strings.HasPrefix(u.VMID, "img-") {
			continue
		}
		pod, alive := livePods[u.VMID]
		if !alive {
			r.cfg.Log.Info("reaping orphaned VM service", "unit", u.UnitName, "vm_id", u.VMID, "state", u.ActiveState)
			r.stopVM(ctx, u.VMID, "orphan_reap")
			continue
		}
		if u.ActiveState != "active" {
			continue
		}
		r.adoptVM(ctx, pod, u)
	}
}

func (r *Reconciler) adoptVM(ctx context.Context, pod *corev1.Pod, u systemd.VMUnitStatus) {
	unlock := r.lockVM(string(pod.UID))
	defer unlock()
	r.adoptVMLocked(ctx, pod, u)
}

func (r *Reconciler) adoptVMLocked(ctx context.Context, pod *corev1.Pod, u systemd.VMUnitStatus) {
	podUID := string(pod.UID)
	r.mu.Lock()
	if _, ok := r.vms[podUID]; ok {
		r.mu.Unlock()
		return
	}
	r.mu.Unlock()

	spec := r.jailerSpec(podUID)
	apiCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	info, err := firecracker.NewClient(spec.APISockHostPath()).GetInstanceInfo(apiCtx)
	cancel()
	if err != nil {
		r.cfg.Log.Warn("surviving VM API socket unreachable", "vm_id", podUID, "err", err)
		return
	}

	vmSpec, _ := podspec.Unmarshal(pod.Annotations[podspec.AnnotationVMSpec])
	isPaused := info.State == "Paused" || vmSpec.Paused

	var br *bridge.Server
	var term *terminator.Terminator
	if !isPaused {
		br, err = r.startBridge(podUID, spec)
		if err != nil {
			r.cfg.Log.Warn("rebind guest.sock for adopted VM failed", "vm_id", podUID, "err", err)
			return
		}
		nsPath, nsErr := fence.NetNSPath(podUID)
		if nsErr == nil {
			term, err = r.startTerminator(pod, nsPath)
			if err != nil {
				br.Close()
				r.cfg.Log.Warn("rebind egress terminator for adopted VM failed; will retry", "vm_id", podUID, "err", err)
				return
			}
		}
	}

	r.mu.Lock()
	r.vms[podUID] = &managedVM{
		podUID:    podUID,
		namespace: pod.Namespace,
		podName:   pod.Name,
		pod:       pod.DeepCopy(),
		spec:      spec,
		br:        br,
		term:      term,
		paused:    isPaused,
	}
	r.updateVMsActiveLocked()
	r.mu.Unlock()

	r.cfg.Log.Info("adopted_vm",
		"unit", u.UnitName,
		"vm_id", podUID,
		"pod", pod.Namespace+"/"+pod.Name,
		"main_pid", u.MainPID,
		"fc_state", info.State,
		"paused", isPaused,
	)
}

func (r *Reconciler) reconcilePod(ctx context.Context, pod *corev1.Pod) {
	if !IsAuthorizedAnchorPod(pod) {
		return
	}
	podUID := string(pod.UID)
	unlock := r.lockVM(podUID)
	defer unlock()

	if pod.DeletionTimestamp != nil || pod.Status.Phase == corev1.PodFailed || pod.Status.Phase == corev1.PodSucceeded {
		r.stopVMLocked(ctx, podUID, "pod_terminated")
		return
	}
	if pod.Spec.NodeName != r.cfg.NodeName {
		return
	}

	r.mu.Lock()
	_, exists := r.vms[podUID]
	r.mu.Unlock()
	if exists {
		if vmSpec, err := podspec.Unmarshal(pod.Annotations[podspec.AnnotationVMSpec]); err == nil {
			r.setPausedLocked(ctx, pod, vmSpec.Paused)
		}
		return
	}

	// If the host unit is already active (runner restarted right as pod existed),
	// adopt instead of re-launching.
	if st, err := r.mgr.UnitStatus(ctx, podUID); err == nil && st.ActiveState == "active" {
		r.adoptVMLocked(ctx, pod, st)
		return
	}

	start := time.Now()
	if err := r.launchVM(ctx, pod); err != nil {
		r.recordVMLaunch("error", time.Since(start))
		r.emitEvent(ctx, "v1", "Pod", pod.Namespace, pod.Name, pod.UID, "VMLaunchFailed", err.Error())
		r.cfg.Log.Error("launch Sandbox VM failed", "pod", pod.Namespace+"/"+pod.Name, "pod_uid", podUID, "err", err)
	} else {
		r.recordVMLaunch("ok", time.Since(start))
	}
}

func (r *Reconciler) launchVM(ctx context.Context, pod *corev1.Pod) error {
	podUID := string(pod.UID)
	vmSpec, err := podspec.Unmarshal(pod.Annotations[podspec.AnnotationVMSpec])
	if err != nil {
		return fmt.Errorf("parse vm-spec annotation: %w", err)
	}
	if vmSpec.FromSnapshot != "" {
		return r.launchFromSnapshot(ctx, pod, vmSpec)
	}

	// Wait until kubelet creates the pod's emptyDir volume directory.
	sockDir := filepath.Dir(r.anchorSockHostPath(podUID))
	if err := waitDir(ctx, sockDir, 30*time.Second); err != nil {
		return fmt.Errorf("wait anchor emptyDir %s: %w", sockDir, err)
	}

	imgEntry, err := r.images.EnsureImage(ctx, vmSpec.Image)
	if err != nil {
		return fmt.Errorf("ensure image %q: %w", vmSpec.Image, err)
	}

	fRes, err := fence.Setup(podUID, r.cfg.JailerUID, r.cfg.JailerGID)
	if err != nil {
		return fmt.Errorf("setup host fence: %w", err)
	}
	cleanupOnErr := true
	startedUnit := false
	var term *terminator.Terminator
	guestDir := filepath.Join(r.cfg.DataDir, "guest")
	spec := r.jailerSpec(podUID)
	spec.NetNSPath = fRes.NetNSPath
	defer func() {
		if cleanupOnErr {
			if term != nil {
				term.Close()
			}
			if startedUnit {
				_ = r.mgr.StopVMService(context.Background(), podUID)
			}
			_ = spec.CleanupChroot()
			_ = fence.Cleanup(podUID)
		}
	}()

	term, err = r.startTerminator(pod, fRes.NetNSPath)
	if err != nil {
		return fmt.Errorf("start egress terminator: %w", err)
	}

	jailerArgs, err := spec.Args()
	if err != nil {
		return err
	}
	if err := spec.PrepareChroot(
		filepath.Join(guestDir, "vmlinux"),
		filepath.Join(guestDir, "guest-rootfs.ext4"),
	); err != nil {
		return err
	}
	if _, err := spec.StageFile(imgEntry.Ext4Path, "workload.ext4", 0o600); err != nil {
		_ = spec.CleanupChroot()
		return err
	}
	hasDisk := false
	if vmSpec.DiskMountPath != "" && vmSpec.DiskSizeBytes > 0 {
		if _, err := spec.CreateSparseFile("disk.ext4", vmSpec.DiskSizeBytes, 0o600); err != nil {
			_ = spec.CleanupChroot()
			return err
		}
		hasDisk = true
	}

	memMaxBytes := uint64(vmSpec.MemoryMiB+memOverheadMiB) * 1024 * 1024
	unitName, err := r.mgr.StartVMService(ctx, systemd.VMUnitSpec{
		ID:             podUID,
		ExecPath:       spec.JailerBin,
		Args:           jailerArgs,
		VCPUs:          vmSpec.VCPUs,
		MemoryMaxBytes: memMaxBytes,
	})
	if err != nil {
		_ = spec.CleanupChroot()
		return err
	}
	startedUnit = true

	fc := firecracker.NewClient(spec.APISockHostPath())
	waitCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := fc.WaitReady(waitCtx); err != nil {
		return err
	}
	if err := fc.PutMachineConfig(ctx, firecracker.MachineConfig{VCPUCount: vmSpec.VCPUs, MemSizeMiB: vmSpec.MemoryMiB}); err != nil {
		return err
	}
	if err := fc.PutBootSource(ctx, firecracker.BootSource{KernelImagePath: firecracker.ChrootKernelPath, BootArgs: guestBootArgs()}); err != nil {
		return err
	}
	if err := fc.PutDrive(ctx, firecracker.Drive{DriveID: "rootfs", PathOnHost: firecracker.ChrootRootfsPath, IsRootDevice: true, IsReadOnly: false}); err != nil {
		return err
	}
	if err := fc.PutDrive(ctx, firecracker.Drive{DriveID: "workload", PathOnHost: "/workload.ext4", IsReadOnly: false}); err != nil {
		return err
	}
	if hasDisk {
		if err := fc.PutDrive(ctx, firecracker.Drive{DriveID: "disk", PathOnHost: "/disk.ext4", IsReadOnly: false}); err != nil {
			return err
		}
	}
	if err := fc.PutVsock(ctx, firecracker.VsockConfig{GuestCID: 3, UDSPath: firecracker.ChrootVsockPath}); err != nil {
		return err
	}
	if err := fc.PutNetworkInterface(ctx, firecracker.NetworkInterface{
		IfaceID:     "eth0",
		GuestMAC:    fence.GuestMAC,
		HostDevName: fence.TapName,
	}); err != nil {
		return err
	}
	if err := fc.StartInstance(ctx); err != nil {
		return err
	}

	if err := waitGuestAgentHTTPPing(ctx, spec.VsockHostPath(), 30*time.Second); err != nil {
		return err
	}

	var caBundlePEM string
	if r.cfg.GuestTrustPath != "" {
		if b, berr := os.ReadFile(r.cfg.GuestTrustPath); berr == nil {
			caBundlePEM = string(b)
		} else {
			r.cfg.Log.Warn("guest trust bundle unreadable", "path", r.cfg.GuestTrustPath, "err", berr)
		}
	}

	startReq := guestproto.StartRequest{
		Command:         mergeCommand(imgEntry.Meta, vmSpec.Command, vmSpec.Args),
		Env:             mergeEnv(imgEntry.Meta.Env, vmSpec.Env),
		WorkingDir:      imgEntry.Meta.WorkingDir,
		SecurityLevel:   vmSpec.SecurityLevel,
		RunAsUser:       vmSpec.RunAsUser,
		RunAsGroup:      vmSpec.RunAsGroup,
		AddCapabilities: vmSpec.AddCapabilities,
		DiskMountPath:   vmSpec.DiskMountPath,
		ReadyCommand:    vmSpec.ReadyCommand,
		Hostname:        vmSpec.Hostname,
		CABundlePEM:     caBundlePEM,
	}
	if err := sendGuestStart(ctx, spec.VsockHostPath(), startReq); err != nil {
		return err
	}

	br, err := r.startBridge(podUID, spec)
	if err != nil {
		return err
	}

	cleanupOnErr = false
	r.mu.Lock()
	r.vms[podUID] = &managedVM{
		podUID:    podUID,
		namespace: pod.Namespace,
		podName:   pod.Name,
		pod:       pod.DeepCopy(),
		spec:      spec,
		br:        br,
		term:      term,
	}
	r.updateVMsActiveLocked()
	r.mu.Unlock()

	r.cfg.Log.Info("started_sandbox_vm",
		"unit", unitName,
		"pod", pod.Namespace+"/"+pod.Name,
		"pod_uid", podUID,
		"image", vmSpec.Image,
		"security", vmSpec.SecurityLevel,
	)
	return nil
}

func (r *Reconciler) startBridge(podUID string, spec firecracker.JailerSpec) (*bridge.Server, error) {
	return bridge.Start(bridge.Options{
		SockPath:  r.anchorSockHostPath(podUID),
		UID:       podspec.AnchorUID,
		GID:       podspec.AnchorGID,
		DialGuest: bridge.VsockDialer(spec.VsockHostPath()),
		OnShutdown: func(ctx context.Context) error {
			r.stopVM(ctx, podUID, "anchor_shutdown")
			return nil
		},
		IsDead: func() bool {
			checkCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			st, err := r.mgr.UnitStatus(checkCtx, podUID)
			return err != nil || st.ActiveState != "active"
		},
	})
}

func (r *Reconciler) stopVM(ctx context.Context, podUID, reason string) {
	unlock := r.lockVM(podUID)
	defer unlock()
	r.stopVMLocked(ctx, podUID, reason)
}

func (r *Reconciler) stopVMLocked(ctx context.Context, podUID, reason string) {
	r.mu.Lock()
	vm := r.vms[podUID]
	delete(r.vms, podUID)
	r.updateVMsActiveLocked()
	r.mu.Unlock()

	spec := r.jailerSpec(podUID)
	if vm == nil && reason == "pod_terminated" {
		// Avoid redundant systemd/fs work on every 30s informer resync for
		// already-stopped terminated Pods.
		if _, err := os.Stat(spec.ChrootRoot()); os.IsNotExist(err) {
			if _, uerr := r.mgr.UnitStatus(ctx, podUID); uerr != nil {
				return
			}
		}
	}

	if vm != nil && vm.br != nil {
		vm.br.Close()
	}
	if vm != nil && vm.term != nil {
		vm.term.Close()
	}
	if err := r.mgr.StopVMService(ctx, podUID); err != nil {
		r.cfg.Log.Warn("stop VM service failed", "vm_id", podUID, "reason", reason, "err", err)
	}
	if err := spec.CleanupChroot(); err != nil {
		r.cfg.Log.Warn("cleanup jailer chroot failed", "vm_id", podUID, "reason", reason, "err", err)
	}
	if err := fence.Cleanup(podUID); err != nil {
		r.cfg.Log.Warn("cleanup host fence netns failed", "vm_id", podUID, "reason", reason, "err", err)
	}
	r.cfg.Log.Info("stopped_sandbox_vm", "vm_id", podUID, "reason", reason)
}

func (r *Reconciler) startTerminator(pod *corev1.Pod, netnsPath string) (*terminator.Terminator, error) {
	if r.cfg.EgressAddr == "" || r.cfg.EgressTLS == nil || r.cfg.TokenPath == "" {
		return nil, nil
	}
	sbxName, sbxUID := sandboxOwner(pod)
	if sbxName == "" || sbxUID == "" {
		return nil, fmt.Errorf("pod %s/%s missing Sandbox controller ownerReference", pod.Namespace, pod.Name)
	}
	instUID, err := newInstanceUID()
	if err != nil {
		return nil, fmt.Errorf("mint instance UID: %w", err)
	}
	return terminator.Start(terminator.Options{
		NetNSPath:  netnsPath,
		ListenAddr: fence.GatewayIP + ":8443",
		DNSAddr:    fence.GatewayIP + ":53",
		EgressAddr: r.cfg.EgressAddr,
		EgressTLS:  r.cfg.EgressTLS,
		Token:      r.readRunnerToken,
		Identity: terminator.ChannelIdentity{
			Namespace:   pod.Namespace,
			SandboxName: sbxName,
			SandboxUID:  sbxUID,
			PodUID:      string(pod.UID),
			InstanceUID: instUID,
		},
		Log: r.cfg.Log.With("pod_uid", string(pod.UID)),
	})
}

func sandboxOwner(pod *corev1.Pod) (string, string) {
	for _, ref := range pod.OwnerReferences {
		if ref.Controller != nil && *ref.Controller && ref.APIVersion == sandboxAPIVersion && ref.Kind == sandboxKind {
			return ref.Name, string(ref.UID)
		}
	}
	return "", ""
}

func newInstanceUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func waitDir(ctx context.Context, dir string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if st, err := os.Stat(dir); err == nil && st.IsDir() {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
	return fmt.Errorf("timed out waiting for directory %s", dir)
}

func vsockHTTPClient(udsPath string, timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return firecracker.DialVsock(ctx, udsPath, guestproto.GuestAgentPort)
			},
			DisableKeepAlives: true,
		},
	}
}

func waitGuestAgentHTTPPing(ctx context.Context, udsPath string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	client := vsockHTTPClient(udsPath, 2*time.Second)
	var lastErr error
	for time.Now().Before(deadline) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://vsock/ping", nil)
		if err != nil {
			return err
		}
		resp, err := client.Do(req)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return nil
			}
			lastErr = fmt.Errorf("HTTP %d", resp.StatusCode)
		} else {
			lastErr = err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(150 * time.Millisecond):
		}
	}
	return fmt.Errorf("guest-agent HTTP ping timed out after %s: %w", timeout, lastErr)
}

func sendGuestStart(ctx context.Context, udsPath string, start guestproto.StartRequest) error {
	b, err := json.Marshal(start)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://vsock/start", bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := vsockHTTPClient(udsPath, 30*time.Second).Do(req)
	if err != nil {
		return fmt.Errorf("POST /start: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("POST /start -> HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

func extractDeletedPod(obj any) (*corev1.Pod, bool) {
	if p, ok := obj.(*corev1.Pod); ok {
		return p, true
	}
	if d, ok := obj.(cache.DeletedFinalStateUnknown); ok {
		p, ok := d.Obj.(*corev1.Pod)
		return p, ok
	}
	return nil, false
}

// mergeCommand implements standard OCI/Kubernetes ENTRYPOINT + CMD override rules.
func mergeCommand(meta image.Meta, cmdOverride, argsOverride []string) []string {
	var out []string
	if len(cmdOverride) > 0 {
		out = append(out, cmdOverride...)
		out = append(out, argsOverride...)
		return out
	}
	out = append(out, meta.Entrypoint...)
	if len(argsOverride) > 0 {
		out = append(out, argsOverride...)
		return out
	}
	out = append(out, meta.Cmd...)
	if len(out) == 0 {
		return []string{"/bin/sh"}
	}
	return out
}

// mergeEnv overlays overrideEnv (NAME=VALUE) onto baseEnv, preserving order.
func mergeEnv(baseEnv, overrideEnv []string) []string {
	idx := make(map[string]int, len(baseEnv)+len(overrideEnv))
	out := make([]string, 0, len(baseEnv)+len(overrideEnv))
	add := func(kv string) {
		k, _, ok := strings.Cut(kv, "=")
		if !ok || k == "" {
			return
		}
		if pos, exists := idx[k]; exists {
			out[pos] = kv
			return
		}
		idx[k] = len(out)
		out = append(out, kv)
	}
	for _, e := range baseEnv {
		add(e)
	}
	for _, e := range overrideEnv {
		add(e)
	}
	return out
}
