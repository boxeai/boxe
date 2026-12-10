package node

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	k8sruntime "k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic/dynamicinformer"
	"k8s.io/client-go/tools/cache"

	"github.com/boxeai/boxe/api/v1alpha1"
	"github.com/boxeai/boxe/internal/runner/bridge"
	"github.com/boxeai/boxe/internal/runner/fence"
	"github.com/boxeai/boxe/internal/runner/firecracker"
	"github.com/boxeai/boxe/internal/runner/guestproto"
	"github.com/boxeai/boxe/internal/runner/podspec"
	"github.com/boxeai/boxe/internal/runner/systemd"
	"github.com/boxeai/boxe/internal/runner/terminator"
)

var snapshotGVR = v1alpha1.GroupVersion.WithResource("sandboxsnapshots")

const (
	guestKernelVersion = "6.1"
	chrootSnapState    = "/snap.vmstate"
	chrootSnapMem      = "/snap.mem"
)

type snapshotMeta struct {
	HasDisk   bool                             `json:"has_disk"`
	VCPUs     int                              `json:"vcpus"`
	MemoryMiB int                              `json:"memory_mib"`
	Runtime   *v1alpha1.SandboxSnapshotRuntime `json:"runtime,omitempty"`
}

func (r *Reconciler) nodeRuntime() v1alpha1.SandboxSnapshotRuntime {
	arch := runtime.GOARCH
	switch arch {
	case "amd64":
		arch = "x86_64"
	case "arm64":
		arch = "aarch64"
	}
	return v1alpha1.SandboxSnapshotRuntime{
		Firecracker: r.cfg.FirecrackerVer,
		GuestKernel: guestKernelVersion,
		Arch:        arch,
	}
}

func checkRuntimeCompatible(snapRT *v1alpha1.SandboxSnapshotRuntime, nodeRT v1alpha1.SandboxSnapshotRuntime) error {
	if snapRT == nil {
		return fmt.Errorf("snapshot runtime metadata missing; node runs firecracker=%s kernel=%s arch=%s",
			nodeRT.Firecracker, nodeRT.GuestKernel, nodeRT.Arch)
	}
	if snapRT.Firecracker != nodeRT.Firecracker || snapRT.GuestKernel != nodeRT.GuestKernel || snapRT.Arch != nodeRT.Arch {
		return fmt.Errorf("snapshot runtime (firecracker=%s, kernel=%s, arch=%s) incompatible with node (firecracker=%s, kernel=%s, arch=%s)",
			snapRT.Firecracker, snapRT.GuestKernel, snapRT.Arch,
			nodeRT.Firecracker, nodeRT.GuestKernel, nodeRT.Arch)
	}
	return nil
}

func (r *Reconciler) snapshotDir(snapUID string) string {
	return filepath.Join(r.cfg.DataDir, "snapshots", snapUID)
}

func (r *Reconciler) startSnapshotInformer(ctx context.Context, stopCh <-chan struct{}) {
	if r.cfg.Dynamic == nil {
		return
	}
	lblSel := v1alpha1.LabelSnapshotNode + "=" + r.cfg.NodeName
	f := dynamicinformer.NewFilteredDynamicSharedInformerFactory(
		r.cfg.Dynamic,
		30*time.Second,
		metav1.NamespaceAll,
		func(opts *metav1.ListOptions) {
			opts.LabelSelector = lblSel
		},
	)
	inf := f.ForResource(snapshotGVR).Informer()
	_, _ = inf.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc: func(obj any) {
			go r.reconcileSnapshotObj(ctx, obj)
		},
		UpdateFunc: func(_, newObj any) {
			go r.reconcileSnapshotObj(ctx, newObj)
		},
	})
	go inf.Run(stopCh)
	if cache.WaitForCacheSync(ctx.Done(), inf.HasSynced) {
		r.cfg.Log.Info("boxe-runner snapshot informer synced", "node", r.cfg.NodeName, "selector", lblSel)
	}
}

func (r *Reconciler) reconcileSnapshotObj(ctx context.Context, obj any) {
	u, ok := obj.(*unstructured.Unstructured)
	if !ok {
		return
	}
	var snap v1alpha1.SandboxSnapshot
	if err := k8sruntime.DefaultUnstructuredConverter.FromUnstructured(u.Object, &snap); err != nil {
		return
	}
	if snap.Labels[v1alpha1.LabelSnapshotNode] != r.cfg.NodeName {
		return
	}
	snapUID := string(snap.UID)
	if err := firecracker.ValidateID(snapUID); err != nil {
		r.cfg.Log.Warn("invalid snapshot UID; refusing reconcile", "snapshot", snap.Namespace+"/"+snap.Name, "uid", snapUID, "err", err)
		return
	}

	r.snapMu.Lock()
	if r.snapBusy[snapUID] {
		r.snapMu.Unlock()
		return
	}
	r.snapBusy[snapUID] = true
	r.snapMu.Unlock()
	defer func() {
		r.snapMu.Lock()
		delete(r.snapBusy, snapUID)
		r.snapMu.Unlock()
	}()

	if snap.DeletionTimestamp != nil {
		if meta.IsStatusConditionTrue(snap.Status.Conditions, v1alpha1.ConditionCleanedUp) {
			return
		}
		if err := os.RemoveAll(r.snapshotDir(snapUID)); err != nil {
			r.cfg.Log.Warn("cleanup snapshot dir failed", "snapshot", snap.Namespace+"/"+snap.Name, "uid", snapUID, "err", err)
			return
		}
		st := snap.Status
		meta.SetStatusCondition(&st.Conditions, metav1.Condition{
			Type:               v1alpha1.ConditionCleanedUp,
			Status:             metav1.ConditionTrue,
			Reason:             "CleanedUp",
			Message:            "snapshot files removed from node " + r.cfg.NodeName,
			ObservedGeneration: snap.Generation,
		})
		if err := r.patchSnapshotStatus(ctx, snap.Namespace, snap.Name, st); err != nil {
			r.cfg.Log.Warn("patch snapshot CleanedUp failed", "snapshot", snap.Namespace+"/"+snap.Name, "err", err)
		} else {
			r.cfg.Log.Info("cleaned_up_snapshot", "snapshot", snap.Namespace+"/"+snap.Name, "uid", snapUID)
		}
		return
	}

	if snap.Status.Phase == v1alpha1.SnapshotReady {
		if err := checkRuntimeCompatible(snap.Status.Runtime, r.nodeRuntime()); err != nil {
			r.cfg.Log.Warn("marking snapshot incompatible with node runtime", "snapshot", snap.Namespace+"/"+snap.Name, "uid", snapUID, "err", err)
			st := snap.Status
			st.Phase = v1alpha1.SnapshotIncompatible
			meta.SetStatusCondition(&st.Conditions, metav1.Condition{
				Type:               v1alpha1.ConditionReady,
				Status:             metav1.ConditionFalse,
				Reason:             "RuntimeIncompatible",
				Message:            err.Error(),
				ObservedGeneration: snap.Generation,
			})
			_ = r.patchSnapshotStatus(ctx, snap.Namespace, snap.Name, st)
			r.emitEvent(ctx, v1alpha1.GroupVersion.String(), "SandboxSnapshot", snap.Namespace, snap.Name, snap.UID, "RuntimeIncompatible", err.Error())
		}
		return
	}

	if snap.Status.Phase != v1alpha1.SnapshotPending || snap.Status.SourcePodUID == "" {
		return
	}
	if err := r.createSnapshot(ctx, &snap); err != nil {
		r.recordSnapshot("error")
		r.emitEvent(ctx, v1alpha1.GroupVersion.String(), "SandboxSnapshot", snap.Namespace, snap.Name, snap.UID, "SnapshotFailed", err.Error())
		r.cfg.Log.Error("create snapshot failed", "snapshot", snap.Namespace+"/"+snap.Name, "uid", snapUID, "err", err)
		st := snap.Status
		st.Phase = v1alpha1.SnapshotFailed
		meta.SetStatusCondition(&st.Conditions, metav1.Condition{
			Type:               v1alpha1.ConditionReady,
			Status:             metav1.ConditionFalse,
			Reason:             "SnapshotFailed",
			Message:            err.Error(),
			ObservedGeneration: snap.Generation,
		})
		_ = r.patchSnapshotStatus(ctx, snap.Namespace, snap.Name, st)
	} else {
		r.recordSnapshot("ok")
	}
}

func (r *Reconciler) createSnapshot(ctx context.Context, snap *v1alpha1.SandboxSnapshot) error {
	srcPodUID := snap.Status.SourcePodUID
	snapUID := string(snap.UID)
	if err := firecracker.ValidateID(snapUID); err != nil {
		return fmt.Errorf("invalid snapshot UID %q: %w", snapUID, err)
	}

	unlock := r.lockVM(srcPodUID)
	defer unlock()

	r.mu.Lock()
	vm, ok := r.vms[srcPodUID]
	r.mu.Unlock()
	if !ok {
		return fmt.Errorf("source VM %s not running on node %s", srcPodUID, r.cfg.NodeName)
	}

	dir := r.snapshotDir(snapUID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("mkdir snapshot dir: %w", err)
	}
	chrootRoot := vm.spec.ChrootRoot()
	cleanupSnapOnErr := true
	defer func() {
		if cleanupSnapOnErr {
			_ = os.RemoveAll(dir)
			_ = os.Remove(filepath.Join(chrootRoot, "snap.vmstate"))
			_ = os.Remove(filepath.Join(chrootRoot, "snap.mem"))
		}
	}()

	fc := firecracker.NewClient(vm.spec.APISockHostPath())
	wasPaused := vm.paused

	// Pause vCPUs (if running), snapshot Full memory + vmstate inside chroot,
	// XFS-reflink all drives + move vmstate/mem into snapshots/<snapUID>/, then
	// restore the source VM's pre-snapshot state with a fresh entropy seed and
	// instanceUID.
	if !wasPaused {
		if vm.term != nil {
			vm.term.Close()
			vm.term = nil
		}
		if err := fc.PatchVMState(ctx, "Paused"); err != nil {
			// Reopen terminator since vCPUs were never paused.
			if nsPath, nerr := fence.NetNSPath(srcPodUID); nerr == nil && vm.pod != nil {
				if newTerm, terr := r.startTerminator(vm.pod, nsPath); terr == nil {
					vm.term = newTerm
				}
			}
			return fmt.Errorf("pause source VM: %w", err)
		}
	}
	resumed := wasPaused
	defer func() {
		if !resumed {
			_ = fc.PatchVMState(context.Background(), "Resumed")
			if err := r.sendGuestFixup(context.Background(), vm.spec.VsockHostPath(), ""); err == nil {
				if nsPath, nerr := fence.NetNSPath(srcPodUID); nerr == nil && vm.pod != nil {
					if newTerm, terr := r.startTerminator(vm.pod, nsPath); terr == nil {
						vm.term = newTerm
					}
				}
			}
		}
	}()

	if err := fc.CreateSnapshot(ctx, firecracker.SnapshotCreateParams{
		SnapshotType: "Full",
		SnapshotPath: chrootSnapState,
		MemFilePath:  chrootSnapMem,
	}); err != nil {
		return fmt.Errorf("firecracker CreateSnapshot: %w", err)
	}

	var totalBytes int64
	moveFile := func(src, dst string) error {
		if err := os.Rename(src, dst); err != nil {
			return fmt.Errorf("move %s -> %s: %w", src, dst, err)
		}
		_ = os.Chmod(dst, 0o600)
		if fi, err := os.Stat(dst); err == nil {
			totalBytes += fi.Size()
		}
		return nil
	}
	if err := moveFile(filepath.Join(chrootRoot, "snap.vmstate"), filepath.Join(dir, "snap.vmstate")); err != nil {
		return err
	}
	if err := moveFile(filepath.Join(chrootRoot, "snap.mem"), filepath.Join(dir, "snap.mem")); err != nil {
		return err
	}
	for _, drv := range []string{"rootfs.ext4", "workload.ext4"} {
		src := filepath.Join(chrootRoot, drv)
		dst := filepath.Join(dir, drv)
		if err := firecracker.ReflinkOrCopy(src, dst, 0o600); err != nil {
			return fmt.Errorf("reflink %s: %w", drv, err)
		}
		if fi, err := os.Stat(dst); err == nil {
			totalBytes += fi.Size()
		}
	}
	hasDisk := false
	diskSrc := filepath.Join(chrootRoot, "disk.ext4")
	if _, err := os.Stat(diskSrc); err == nil {
		if err := firecracker.ReflinkOrCopy(diskSrc, filepath.Join(dir, "disk.ext4"), 0o600); err != nil {
			return fmt.Errorf("reflink disk.ext4: %w", err)
		}
		hasDisk = true
	}
	nodeRT := r.nodeRuntime()
	metaBytes, _ := json.Marshal(snapshotMeta{HasDisk: hasDisk, Runtime: &nodeRT})
	if err := os.WriteFile(filepath.Join(dir, "meta.json"), metaBytes, 0o600); err != nil {
		return err
	}

	// If the source VM was running before snapshotting, resume it, reseed
	// entropy (its state just branched), and reopen its terminator under a
	// fresh instanceUID. Fail closed: do NOT reopen egress if fixup fails.
	if !wasPaused {
		if err := fc.PatchVMState(ctx, "Resumed"); err != nil {
			return fmt.Errorf("resume source VM: %w", err)
		}
		resumed = true
		if err := r.sendGuestFixup(ctx, vm.spec.VsockHostPath(), ""); err != nil {
			r.cfg.Log.Error("source VM post-snapshot fixup failed; leaving egress closed", "pod_uid", srcPodUID, "err", err)
		} else if nsPath, err := fence.NetNSPath(srcPodUID); err == nil && vm.pod != nil {
			if newTerm, terr := r.startTerminator(vm.pod, nsPath); terr == nil {
				r.mu.Lock()
				if cur, ok := r.vms[srcPodUID]; ok {
					cur.term = newTerm
				} else {
					newTerm.Close()
				}
				r.mu.Unlock()
			}
		}
	}

	st := snap.Status
	st.Phase = v1alpha1.SnapshotReady
	st.SizeBytes = totalBytes
	st.Runtime = &nodeRT
	meta.SetStatusCondition(&st.Conditions, metav1.Condition{
		Type:               v1alpha1.ConditionReady,
		Status:             metav1.ConditionTrue,
		Reason:             "Ready",
		Message:            "snapshot ready on node " + r.cfg.NodeName,
		ObservedGeneration: snap.Generation,
	})
	if err := r.patchSnapshotStatus(ctx, snap.Namespace, snap.Name, st); err != nil {
		return fmt.Errorf("patch snapshot Ready: %w", err)
	}
	cleanupSnapOnErr = false
	r.cfg.Log.Info("snapshot_ready", "snapshot", snap.Namespace+"/"+snap.Name, "uid", snapUID, "size_bytes", totalBytes)
	return nil
}

func (r *Reconciler) patchSnapshotStatus(ctx context.Context, ns, name string, st v1alpha1.SandboxSnapshotStatus) error {
	body, err := json.Marshal(map[string]any{"status": st})
	if err != nil {
		return err
	}
	_, err = r.cfg.Dynamic.Resource(snapshotGVR).Namespace(ns).Patch(
		ctx, name, types.MergePatchType, body, metav1.PatchOptions{FieldManager: "boxe-runner"}, "status",
	)
	return err
}

// launchFromSnapshot implements PLAN.md §5.2's 5-step restore sequence:
//  1. XFS-reflink drives + snap.vmstate + snap.mem into the new jailer chroot;
//  2. create a fresh host netns + nftables fence (terminator NOT open yet);
//  3. start jailed Firecracker in systemd (cgroup MemoryMax active BEFORE load);
//  4. PUT /snapshot/load (File backend, resume_vm: true);
//  5. run vsock POST /fixup (entropy, boot_id, machine-id, hostname, clock, ARP),
//     and ONLY THEN open the terminator under a fresh instanceUID.
func (r *Reconciler) launchFromSnapshot(ctx context.Context, pod *corev1.Pod, vmSpec podspec.VMSpec) error {
	podUID := string(pod.UID)
	if err := firecracker.ValidateID(vmSpec.FromSnapshot); err != nil {
		return fmt.Errorf("invalid fromSnapshot ID %q: %w", vmSpec.FromSnapshot, err)
	}
	snapDir := r.snapshotDir(vmSpec.FromSnapshot)
	if _, err := os.Stat(filepath.Join(snapDir, "snap.vmstate")); err != nil {
		return fmt.Errorf("snapshot %s not found on node %s: %w", vmSpec.FromSnapshot, r.cfg.NodeName, err)
	}
	if metaBytes, merr := os.ReadFile(filepath.Join(snapDir, "meta.json")); merr == nil {
		var sm snapshotMeta
		if jerr := json.Unmarshal(metaBytes, &sm); jerr == nil && sm.Runtime != nil {
			if cerr := checkRuntimeCompatible(sm.Runtime, r.nodeRuntime()); cerr != nil {
				return fmt.Errorf("refusing restore of snapshot %s: %w", vmSpec.FromSnapshot, cerr)
			}
		}
	}

	sockDir := filepath.Dir(r.anchorSockHostPath(podUID))
	if err := waitDir(ctx, sockDir, 30*time.Second); err != nil {
		return fmt.Errorf("wait anchor emptyDir %s: %w", sockDir, err)
	}

	fRes, err := fence.Setup(podUID, r.cfg.JailerUID, r.cfg.JailerGID)
	if err != nil {
		return fmt.Errorf("setup host fence: %w", err)
	}
	cleanupOnErr := true
	startedUnit := false
	var term *terminator.Terminator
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

	jailerArgs, err := spec.Args()
	if err != nil {
		return err
	}
	if err := spec.PrepareChroot(
		filepath.Join(r.cfg.DataDir, "guest", "vmlinux"),
		filepath.Join(snapDir, "rootfs.ext4"),
	); err != nil {
		return err
	}
	for _, f := range []string{"workload.ext4", "snap.vmstate", "snap.mem"} {
		if _, err := spec.StageFile(filepath.Join(snapDir, f), f, 0o600); err != nil {
			_ = spec.CleanupChroot()
			return err
		}
	}
	if _, err := os.Stat(filepath.Join(snapDir, "disk.ext4")); err == nil {
		if _, err := spec.StageFile(filepath.Join(snapDir, "disk.ext4"), "disk.ext4", 0o600); err != nil {
			_ = spec.CleanupChroot()
			return err
		}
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
	if err := fc.LoadSnapshot(ctx, firecracker.SnapshotLoadParams{
		SnapshotPath: chrootSnapState,
		MemBackend: firecracker.MemBackend{
			BackendType: "File",
			BackendPath: chrootSnapMem,
		},
		ResumeVM: true,
	}); err != nil {
		return fmt.Errorf("LoadSnapshot: %w", err)
	}

	// Step 5: run clone fixups BEFORE opening the terminator so zero Guest
	// packets leave before entropy/boot_id/machine-id/clock/ARP are rotated.
	if err := r.sendGuestFixup(ctx, spec.VsockHostPath(), vmSpec.Hostname); err != nil {
		return fmt.Errorf("post-restore fixup: %w", err)
	}

	var br *bridge.Server
	if vmSpec.Paused {
		if err := fc.PatchVMState(ctx, "Paused"); err != nil {
			return fmt.Errorf("pause restored VM: %w", err)
		}
	} else {
		term, err = r.startTerminator(pod, fRes.NetNSPath)
		if err != nil {
			return fmt.Errorf("start egress terminator: %w", err)
		}
		br, err = r.startBridge(podUID, spec)
		if err != nil {
			return err
		}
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
		paused:    vmSpec.Paused,
	}
	r.updateVMsActiveLocked()
	r.mu.Unlock()

	r.cfg.Log.Info("restored_sandbox_vm",
		"unit", unitName,
		"pod", pod.Namespace+"/"+pod.Name,
		"pod_uid", podUID,
		"from_snapshot", vmSpec.FromSnapshot,
	)
	return nil
}

func (r *Reconciler) setPausedLocked(ctx context.Context, pod *corev1.Pod, wantPaused bool) {
	podUID := string(pod.UID)
	r.mu.Lock()
	vm, ok := r.vms[podUID]
	if !ok || vm.paused == wantPaused {
		r.mu.Unlock()
		return
	}
	r.mu.Unlock()

	fc := firecracker.NewClient(vm.spec.APISockHostPath())
	if wantPaused {
		// Close terminator locally and immediately, then pause vCPUs and close
		// guest.sock bridge so Anchor Pod turns NotReady (-> Phase: Paused).
		if vm.term != nil {
			vm.term.Close()
		}
		if err := fc.PatchVMState(ctx, "Paused"); err != nil {
			r.cfg.Log.Error("pause VM failed", "pod_uid", podUID, "err", err)
			return
		}
		if vm.br != nil {
			vm.br.Close()
		}
		r.mu.Lock()
		if cur, ok := r.vms[podUID]; ok {
			cur.term = nil
			cur.br = nil
			cur.paused = true
		}
		r.mu.Unlock()
		r.cfg.Log.Info("paused_sandbox_vm", "pod", pod.Namespace+"/"+pod.Name, "pod_uid", podUID)
		return
	}

	// Resume vCPUs, run fixup (entropy + CLOCK_REALTIME), reopen terminator
	// with a fresh instanceUID, and rebind guest.sock bridge (-> Phase: Ready).
	if err := fc.PatchVMState(ctx, "Resumed"); err != nil {
		r.cfg.Log.Error("resume VM failed", "pod_uid", podUID, "err", err)
		return
	}
	if err := r.sendGuestFixup(ctx, vm.spec.VsockHostPath(), ""); err != nil {
		r.cfg.Log.Error("post-resume fixup failed; re-pausing VM", "pod_uid", podUID, "err", err)
		_ = fc.PatchVMState(context.Background(), "Paused")
		return
	}
	var newTerm *terminator.Terminator
	if nsPath, err := fence.NetNSPath(podUID); err == nil {
		if t, terr := r.startTerminator(pod, nsPath); terr == nil {
			newTerm = t
		} else {
			r.cfg.Log.Error("reopen terminator on resume failed; re-pausing VM", "pod_uid", podUID, "err", terr)
			_ = fc.PatchVMState(context.Background(), "Paused")
			return
		}
	}
	newBr, err := r.startBridge(podUID, vm.spec)
	if err != nil {
		if newTerm != nil {
			newTerm.Close()
		}
		r.cfg.Log.Error("rebind guest.sock on resume failed; re-pausing VM", "pod_uid", podUID, "err", err)
		_ = fc.PatchVMState(context.Background(), "Paused")
		return
	}
	r.mu.Lock()
	if cur, ok := r.vms[podUID]; ok {
		cur.term = newTerm
		cur.br = newBr
		cur.paused = false
		cur.pod = pod.DeepCopy()
	} else {
		if newTerm != nil {
			newTerm.Close()
		}
		if newBr != nil {
			newBr.Close()
		}
	}
	r.mu.Unlock()
	r.cfg.Log.Info("resumed_sandbox_vm", "pod", pod.Namespace+"/"+pod.Name, "pod_uid", podUID)
}

func (r *Reconciler) sendGuestFixup(ctx context.Context, udsPath, hostname string) error {
	seed := make([]byte, 64)
	if _, err := rand.Read(seed); err != nil {
		return fmt.Errorf("generate entropy seed: %w", err)
	}
	var b16 [16]byte
	if _, err := rand.Read(b16[:]); err != nil {
		return fmt.Errorf("generate boot_id: %w", err)
	}
	bootID := fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b16[0:4], b16[4:6], b16[6:8], b16[8:10], b16[10:16])
	if _, err := rand.Read(b16[:]); err != nil {
		return fmt.Errorf("generate machine-id: %w", err)
	}
	machineID := hex.EncodeToString(b16[:])

	var caBundlePEM string
	if r.cfg.GuestTrustPath != "" {
		if b, berr := os.ReadFile(r.cfg.GuestTrustPath); berr == nil {
			caBundlePEM = string(b)
		} else {
			r.cfg.Log.Warn("guest trust bundle unreadable during fixup", "path", r.cfg.GuestTrustPath, "err", berr)
		}
	}

	reqBody := guestproto.FixupRequest{
		EntropySeed: seed,
		BootID:      bootID,
		MachineID:   machineID,
		Hostname:    hostname,
		UnixNano:    time.Now().UnixNano(),
		CABundlePEM: caBundlePEM,
	}
	b, err := json.Marshal(reqBody)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://vsock/fixup", bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := vsockHTTPClient(udsPath, 10*time.Second).Do(req)
	if err != nil {
		return fmt.Errorf("POST /fixup: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("POST /fixup -> HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}
