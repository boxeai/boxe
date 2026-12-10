//go:build linux

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	defaultKindImage = "kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5"
	guestIP          = "172.16.0.2"
	guestTapIP       = "172.16.0.1"
	guestMAC         = "06:00:ac:10:00:02"
	vsockPort        = 5000
)

type vmInstance struct {
	id         string
	slot       int
	dir        string
	netns      string
	vethHost   string
	vethNS     string
	fcBin      string
	cmd        *exec.Cmd
	apiSock    string
	vsockPath  string
	httpClient *http.Client
	logFile    *os.File
}

type fenceProbePayload struct {
	GatewayIP        string `json:"gateway_ip"`
	HostSinkIP       string `json:"host_sink_ip"`
	HostSinkPort     int    `json:"host_sink_port"`
	PeerNetnsIP      string `json:"peer_netns_ip"`
	TapMAC           string `json:"tap_mac"`
	AWSDate          string `json:"aws_date"`
	AWSAuth          string `json:"aws_auth"`
	AWSHost          string `json:"aws_host"`
	AWSPath          string `json:"aws_path"`
	PlaceholderToken string `json:"placeholder_token"`
	SpoofSandbox     string `json:"spoof_sandbox"`
	SpoofUID         string `json:"spoof_uid"`
	OnlyNegative     bool   `json:"only_negative"`
}

type fenceProbeResultMsg struct {
	SpoofMACBlocked          bool   `json:"spoof_mac_blocked"`
	SpoofIPBlocked           bool   `json:"spoof_ip_blocked"`
	IPv6Blocked              bool   `json:"ipv6_blocked"`
	ARPSpoofBlocked          bool   `json:"arp_spoof_blocked"`
	DirectDNSUDPBlocked      bool   `json:"direct_dns_udp_blocked"`
	DirectDNSTCPBlocked      bool   `json:"direct_dns_tcp_blocked"`
	DirectTCPRegistryBlocked bool   `json:"direct_tcp_registry_blocked"`
	DirectHostSinkBlocked    bool   `json:"direct_host_sink_blocked"`
	ICMPBlocked              bool   `json:"icmp_blocked"`
	PeerNetnsBlocked         bool   `json:"peer_netns_blocked"`
	GatewayClosedPortBlocked bool   `json:"gateway_closed_port_blocked"`
	DNSAllowedOK             bool   `json:"dns_allowed_ok"`
	DNSDeniedNXDOMAIN        bool   `json:"dns_denied_nxdomain"`
	GatewayHeaderInjectOK    bool   `json:"gateway_header_inject_ok"`
	GatewaySigV4OK           bool   `json:"gateway_sigv4_ok"`
	GatewayClosedAfterKill   bool   `json:"gateway_closed_after_kill"`
	Detail                   string `json:"detail,omitempty"`
}

type guestReq struct {
	Op          string             `json:"op"`
	Cmd         string             `json:"cmd,omitempty"`
	TimeoutSec  int                `json:"timeout_sec,omitempty"`
	EntropyHex  string             `json:"entropy_hex,omitempty"`
	BootID      string             `json:"boot_id,omitempty"`
	MachineID   string             `json:"machine_id,omitempty"`
	Hostname    string             `json:"hostname,omitempty"`
	WallClockNS int64              `json:"wall_clock_ns,omitempty"`
	SizeMiB     int                `json:"size_mib,omitempty"`
	Sentinel    string             `json:"sentinel,omitempty"`
	FenceProbe  *fenceProbePayload `json:"fence_probe,omitempty"`
}

type guestResp struct {
	OK         bool   `json:"ok"`
	Error      string `json:"error,omitempty"`
	NowNS      int64  `json:"now_ns,omitempty"`
	ExitCode   int    `json:"exit_code,omitempty"`
	Stdout     string `json:"stdout,omitempty"`
	Stderr     string `json:"stderr,omitempty"`
	DurationMS int64  `json:"duration_ms,omitempty"`
	Getrandom  string `json:"getrandom,omitempty"`
	BootID     string `json:"boot_id,omitempty"`
	MachineID  string `json:"machine_id,omitempty"`
	Hostname   string `json:"hostname,omitempty"`
	DirtyPages int    `json:"dirty_pages,omitempty"`
	DirtyBytes int64  `json:"dirty_bytes,omitempty"`
}

var (
	netSlot   atomic.Int32
	activeMu  sync.Mutex
	activeVMs = make(map[*vmInstance]struct{})
)

func main() {
	if err := run(); err != nil {
		log.Fatalf("fc-spike failed: %v", err)
	}
}

func run() error {
	var (
		mode           = flag.String("mode", "spike", "Mode: spike, terminator, or peer-sink")
		phase          = flag.String("phase", "all", "Spike phase: days1-3, days4-5, or all")
		workdir        = flag.String("workdir", "/var/lib/fc-spike", "XFS reflink spike working directory")
		kernelPath     = flag.String("kernel", "", "Path to Guest kernel image (default <workdir>/artifacts/kernel-<arch>-6.1)")
		rootfsPath     = flag.String("rootfs", "", "Path to Guest rootfs.ext4 (default <workdir>/artifacts/rootfs.ext4)")
		dockerPath     = flag.String("docker-disk", "", "Path to Guest docker.ext4 (default <workdir>/artifacts/docker.ext4)")
		fcBin          = flag.String("firecracker", "", "Path to firecracker binary (default <workdir>/bin/firecracker)")
		kindImage      = flag.String("kind-image", defaultKindImage, "kindest/node image to pre-pull and run")
		memMiB         = flag.Int("mem-mib", defaultMemMiB(), "Guest memory in MiB")
		vcpus          = flag.Int("vcpus", defaultVCPUs(), "Guest vCPU count")
		restoreIters   = flag.Int("restore-iters", defaultRestoreIters(), "Day 2 sequential restore iterations")
		clones         = flag.Int("clones", 5, "Number of concurrent clones for Day 3/4/5 forks")
		dirtyMiB       = flag.Int("dirty-mib", defaultDirtyMiB(), "MiB to dirty inside Guest before live snapshot")
		clockJumpSec   = flag.Int("clock-jump-sec", 120, "Simulated wall-clock jump (seconds) on Day 2 iter 1")
		densityIdleSec = flag.Int("density-idle-sec", 600, "Day 5 idle density observation window in seconds")
		prefetch       = flag.Bool("prefetch", false, "Prefetch mem_file pages into host page cache before restore")
		keepRunDir     = flag.Bool("keep-run-dir", false, "Keep run directory after completion")
		reportJSON     = flag.String("report-json", "", "Optional path to write JSON report")

		// Subprocess flags for --mode terminator / peer-sink.
		egressSock  = flag.String("egress-sock", "", "Terminator mode: upstream mTLS unix socket path")
		caPath      = flag.String("ca", "", "Terminator mode: CA PEM path")
		certPath    = flag.String("cert", "", "Terminator mode: client cert PEM path")
		keyPath     = flag.String("key", "", "Terminator mode: client key PEM path")
		sandboxName = flag.String("sandbox", "", "Terminator mode: asserted Sandbox name")
		instanceUID = flag.String("instance-uid", "", "Terminator mode: fresh instance UID")
		listenIP    = flag.String("listen-ip", "", "Peer-sink mode: listen IP")
	)
	flag.Parse()

	switch *mode {
	case "terminator":
		return runTerminatorMode(*egressSock, *caPath, *certPath, *keyPath, *sandboxName, *instanceUID)
	case "peer-sink":
		return runPeerSinkMode(*listenIP)
	case "spike":
	default:
		return fmt.Errorf("unknown --mode %q", *mode)
	}

	switch *phase {
	case "days1-3", "days4-5", "all":
	default:
		return fmt.Errorf("unknown --phase %q (want days1-3, days4-5, or all)", *phase)
	}

	arch := runtime.GOARCH
	unameArch := "x86_64"
	if arch == "arm64" {
		unameArch = "aarch64"
	}
	if *kernelPath == "" {
		*kernelPath = filepath.Join(*workdir, "artifacts", fmt.Sprintf("kernel-%s-6.1", unameArch))
	}
	if *rootfsPath == "" {
		*rootfsPath = filepath.Join(*workdir, "artifacts", "rootfs.ext4")
	}
	if *dockerPath == "" {
		*dockerPath = filepath.Join(*workdir, "artifacts", "docker.ext4")
	}
	if *fcBin == "" {
		*fcBin = filepath.Join(*workdir, "bin", "firecracker")
	}

	if os.Geteuid() != 0 {
		return errors.New("fc-spike must run as root (netns, tap, iptables, /dev/kvm)")
	}

	hostEnv := detectHostEnv(*fcBin, unameArch)
	kindHealthTimeout := 30 * time.Second
	if hostEnv.IsNestedVM {
		kindHealthTimeout = 90 * time.Second
	}

	runID := fmt.Sprintf("run-%d", time.Now().Unix())
	runDir := filepath.Join(*workdir, "runs", runID)
	if err := os.MkdirAll(runDir, 0755); err != nil {
		return fmt.Errorf("mkdir %s: %w", runDir, err)
	}
	if !*keepRunDir {
		defer func() { _ = os.RemoveAll(runDir) }()
	}

	cleanupHostNAT := ensureHostForwardAndNAT()
	defer cleanupHostNAT()
	defer destroyAllActiveVMs()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigCh)
	go func() {
		sig, ok := <-sigCh
		if !ok {
			return
		}
		log.Printf("Received signal %s; cleaning up active VMs and netns", sig)
		destroyAllActiveVMs()
		cleanupHostNAT()
		if !*keepRunDir {
			_ = os.RemoveAll(runDir)
		}
		os.Exit(130)
	}()

	log.Printf("Host env: arch=%s kernel=%s fc=%s nested_vm=%v (%s) cpus=%d",
		hostEnv.Arch, hostEnv.Kernel, hostEnv.FirecrackerVersion, hostEnv.IsNestedVM, hostEnv.VirtType, hostEnv.CPUCount)
	log.Printf("Run config: phase=%s mem=%dMiB vcpus=%d restore_iters=%d clones=%d dirty=%dMiB clock_jump=%ds density_idle=%ds prefetch=%v kind_timeout=%s",
		*phase, *memMiB, *vcpus, *restoreIters, *clones, *dirtyMiB, *clockJumpSec, *densityIdleSec, *prefetch, kindHealthTimeout)

	report := SpikeReport{
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		HostEnv:   hostEnv,
		Config: SpikeConfig{
			Phase:          *phase,
			MemMiB:         *memMiB,
			VCPUs:          *vcpus,
			RestoreIters:   *restoreIters,
			Clones:         *clones,
			DirtyMiB:       *dirtyMiB,
			ClockJumpSec:   *clockJumpSec,
			Prefetch:       *prefetch,
			DensityIdleSec: *densityIdleSec,
		},
	}

	// --- Day 1: Boot origin, validate kernel, warm dockerd + kind ---
	originDir := filepath.Join(runDir, "origin")
	if err := prepareDisks(originDir, *rootfsPath, *dockerPath); err != nil {
		return fmt.Errorf("prepare origin disks: %w", err)
	}
	origin, err := startOriginVM(runID, originDir, *fcBin, *kernelPath, unameArch, *memMiB, *vcpus)
	if err != nil {
		return fmt.Errorf("start origin VM: %w", err)
	}
	defer origin.destroy()

	day1, err := runDay1(origin, *kindImage)
	if err != nil {
		return fmt.Errorf("day 1: %w", err)
	}
	report.Day1 = day1

	// --- Snapshot template-kind, destroy origin ---
	tplSnapDir := filepath.Join(runDir, "snapshots", "template-kind")
	snapDur, memBytes, err := snapshotAndDestroy(origin, tplSnapDir)
	if err != nil {
		return fmt.Errorf("template snapshot: %w", err)
	}

	if *phase == "days1-3" || *phase == "all" {
		day2, err := runDay2(runID, runDir, tplSnapDir, *fcBin, snapDur, memBytes, *restoreIters, *clockJumpSec, *prefetch, day1.BaselineRestarts, kindHealthTimeout)
		if err != nil {
			return fmt.Errorf("day 2: %w", err)
		}
		report.Day2 = day2

		day3a, err := runDay3TemplateFork(runID, runDir, tplSnapDir, *fcBin, *clones, *prefetch, day1.BaselineRestarts, kindHealthTimeout)
		if err != nil {
			return fmt.Errorf("day 3a: %w", err)
		}
		report.Day3TemplateFork = day3a

		day3b, err := runDay3LiveFork(runID, runDir, tplSnapDir, *fcBin, *clones, *dirtyMiB, *prefetch, kindHealthTimeout)
		if err != nil {
			return fmt.Errorf("day 3b: %w", err)
		}
		report.Day3LiveFork = day3b
	}

	if *phase == "days4-5" || *phase == "all" {
		day4, day5, err := runDays4And5(runID, runDir, tplSnapDir, *fcBin, *clones, *prefetch, *memMiB, *densityIdleSec)
		if err != nil {
			return fmt.Errorf("days 4-5: %w", err)
		}
		report.Day4 = day4
		report.Day5 = day5
	}

	EvaluateReport(&report)
	printSummary(&report)

	if *reportJSON != "" {
		b, err := json.MarshalIndent(&report, "", "  ")
		if err != nil {
			return fmt.Errorf("marshal report: %w", err)
		}
		if err := os.MkdirAll(filepath.Dir(*reportJSON), 0755); err != nil {
			return fmt.Errorf("mkdir report dir: %w", err)
		}
		if err := os.WriteFile(*reportJSON, append(b, '\n'), 0644); err != nil {
			return fmt.Errorf("write report: %w", err)
		}
		log.Printf("Wrote report JSON to %s", *reportJSON)
	}

	if !report.OverallPass {
		return errors.New("one or more spike criteria failed")
	}
	return nil
}

func defaultMemMiB() int {
	if runtime.GOARCH == "amd64" {
		return 8192
	}
	return 3072
}

func defaultVCPUs() int {
	if runtime.GOARCH == "amd64" {
		return 4
	}
	return 2
}

func defaultRestoreIters() int {
	if runtime.GOARCH == "amd64" {
		return 50
	}
	return 10
}

func defaultDirtyMiB() int {
	if runtime.GOARCH == "amd64" {
		return 1024
	}
	return 256
}

func detectHostEnv(fcBin, arch string) HostEnv {
	var uts unix.Utsname
	kernel := ""
	if unix.Uname(&uts) == nil {
		kernel = unix.ByteSliceToString(uts.Release[:])
	}
	fcVer := "unknown"
	if out, err := exec.Command(fcBin, "--version").Output(); err == nil {
		lines := strings.Split(strings.TrimSpace(string(out)), "\n")
		if len(lines) > 0 {
			fcVer = strings.TrimSpace(lines[0])
		}
	}
	virtType := "none"
	isNested := false
	if out, err := exec.Command("systemd-detect-virt").Output(); err == nil {
		v := strings.TrimSpace(string(out))
		if v != "" && v != "none" {
			virtType = v
			isNested = true
		}
	} else if b, err := os.ReadFile("/sys/hypervisor/type"); err == nil {
		v := strings.TrimSpace(string(b))
		if v != "" {
			virtType = v
			isNested = true
		}
	}
	return HostEnv{
		Arch:               arch,
		Kernel:             kernel,
		FirecrackerVersion: fcVer,
		IsNestedVM:         isNested,
		VirtType:           virtType,
		CPUCount:           runtime.NumCPU(),
	}
}

func runDay1(origin *vmInstance, kindImage string) (Day1Result, error) {
	log.Println("==> Day 1: waiting for Guest agent & dockerd")
	if err := origin.waitVsockPing(180 * time.Second); err != nil {
		return Day1Result{}, fmt.Errorf("wait guest agent: %w", err)
	}
	if _, err := origin.mustExec("for i in $(seq 1 180); do systemctl is-active --quiet docker && docker info >/dev/null 2>&1 && exit 0; sleep 0.5; done; journalctl -u docker --no-pager -n 40 >&2; exit 1", 100); err != nil {
		return Day1Result{}, fmt.Errorf("wait dockerd: %w", err)
	}

	log.Println("==> Day 1: running docker check-config.sh")
	chk, err := origin.exec("/usr/local/bin/docker-check-config.sh", 30)
	if err != nil {
		return Day1Result{}, fmt.Errorf("docker-check-config.sh: %w", err)
	}
	chkPassed := checkConfigGenerallyNecessaryOK(chk.Stdout)
	if !chkPassed {
		return Day1Result{}, fmt.Errorf("docker-check-config.sh reported missing Generally Necessary features:\n%s", chk.Stdout)
	}

	log.Printf("==> Day 1: pulling alpine:3.21 and %s", kindImage)
	if _, err := origin.mustExec(fmt.Sprintf("docker pull -q alpine:3.21 >/dev/null && docker pull -q %q >/dev/null", kindImage), 600); err != nil {
		return Day1Result{}, fmt.Errorf("pull images: %w", err)
	}

	log.Println("==> Day 1: benchmarking warm docker run baseline")
	var dockerSamples []time.Duration
	for i := 0; i < 5; i++ {
		t0 := time.Now()
		if _, err := origin.mustExec("docker run --rm alpine:3.21 true", 30); err != nil {
			return Day1Result{}, fmt.Errorf("warm docker run %d: %w", i, err)
		}
		dockerSamples = append(dockerSamples, time.Since(t0))
	}
	warmStats := Percentiles(dockerSamples)
	log.Printf("Warm docker run baseline: median=%.2fms min=%.2fms max=%.2fms", warmStats.P50MS, warmStats.MinMS, warmStats.MaxMS)

	log.Println("==> Day 1: creating kind cluster 'spike'")
	tKind := time.Now()
	if _, err := origin.mustExec(fmt.Sprintf("kind create cluster --name spike --image %q --wait 180s", kindImage), 300); err != nil {
		return Day1Result{}, fmt.Errorf("kind create cluster: %w", err)
	}
	kindCreateDur := time.Since(tKind)

	log.Println("==> Day 1: pre-loading alpine:3.21 into kind node containerd")
	if _, err := origin.mustExec("docker save alpine:3.21 | docker exec -i spike-control-plane ctr --namespace=k8s.io images import - >/dev/null", 120); err != nil {
		return Day1Result{}, fmt.Errorf("import alpine into kind: %w", err)
	}

	if _, err := origin.mustExec("kubectl wait --for=condition=Ready node --all --timeout=120s && kubectl wait --for=condition=Ready pods --all -n kube-system --timeout=120s", 150); err != nil {
		return Day1Result{}, fmt.Errorf("wait kind ready: %w", err)
	}

	restarts, _, err := queryKindHealth(origin, 0)
	if err != nil {
		return Day1Result{}, fmt.Errorf("query baseline kind health: %w", err)
	}

	if _, err := origin.vsockCall(guestReq{Op: "prep_snapshot"}, 15*time.Second); err != nil {
		return Day1Result{}, fmt.Errorf("prep_snapshot: %w", err)
	}

	log.Printf("Day 1 complete: kind created in %.1fs, baseline kube-system restarts=%d", kindCreateDur.Seconds(), restarts)
	return Day1Result{
		CheckConfigPassed:     chkPassed,
		KindNodeImage:         kindImage,
		WarmDockerRunMedianMS: warmStats.P50MS,
		KindCreateDurationMS:  ms(kindCreateDur),
		BaselineRestarts:      restarts,
	}, nil
}

func checkConfigGenerallyNecessaryOK(out string) bool {
	inGen := false
	seenGen := false
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "Generally Necessary:") {
			inGen = true
			seenGen = true
			continue
		}
		if strings.HasPrefix(line, "Optional Features:") {
			inGen = false
			continue
		}
		if inGen && strings.Contains(line, ": missing") {
			return false
		}
	}
	return seenGen
}

func runDay2(runID, runDir, snapDir, fcBin string, snapDur time.Duration, memBytes int64, iters, clockJumpSec int, prefetch bool, baseRestarts int, kindTimeout time.Duration) (Day2Result, error) {
	log.Printf("==> Day 2: running %d sequential restores from %s", iters, snapDir)
	res := Day2Result{
		SnapshotDurationMS:  ms(snapDur),
		MemFileBytes:        memBytes,
		InodeIsolationAllOK: true,
	}
	var firstCmds, dockerRuns, kindReadies []time.Duration

	for i := 1; i <= iters; i++ {
		jump := 0
		if i == 1 && clockJumpSec > 0 {
			jump = clockJumpSec
		}
		cloneDir := filepath.Join(runDir, fmt.Sprintf("day2-iter-%d", i))
		sample := runOneDay2Restore(runID, cloneDir, snapDir, fcBin, i, jump, prefetch, baseRestarts, kindTimeout)
		res.Restores = append(res.Restores, sample)
		if sample.Error != "" || !sample.KindReadyOK || sample.CrashLoopingPods > 0 {
			res.CrashLoopFailures++
		}
		if !sample.InodeIsolated {
			res.InodeIsolationAllOK = false
		}
		firstCmds = append(firstCmds, durationMS(sample.FirstCmdMS))
		if sample.DockerRunMS > 0 {
			dockerRuns = append(dockerRuns, durationMS(sample.DockerRunMS))
		}
		if sample.KindReadyMS > 0 {
			kindReadies = append(kindReadies, durationMS(sample.KindReadyMS))
		}
		log.Printf("  iter %02d/%d (jump=+%ds): first_cmd=%.2fms fixup=%.2fms docker=%.1fms kind_ready=%.1fms ready=%v restarts=+%d inode_ok=%v err=%q",
			i, iters, jump, sample.FirstCmdMS, sample.FixupMS, sample.DockerRunMS, sample.KindReadyMS, sample.KindReadyOK, sample.RestartDelta, sample.InodeIsolated, sample.Error)
		_ = os.RemoveAll(cloneDir)
	}

	res.FirstCmdStats = Percentiles(firstCmds)
	res.DockerRunStats = Percentiles(dockerRuns)
	res.KindReadyStats = Percentiles(kindReadies)
	return res, nil
}

func runOneDay2Restore(runID, cloneDir, snapDir, fcBin string, iter, jumpSec int, prefetch bool, baseRestarts int, kindTimeout time.Duration) RestoreSample {
	sample := RestoreSample{Iter: iter, ClockJumpSec: jumpSec}
	vm, firstCmd, err := restoreCloneVM(runID, fmt.Sprintf("d2-%d", iter), cloneDir, snapDir, fcBin, prefetch)
	if err != nil {
		sample.Error = err.Error()
		return sample
	}
	defer vm.destroy()

	sample.FirstCmdMS = ms(firstCmd)
	sample.InodeIsolated = verifyDiskInodeIsolation(vm, cloneDir, snapDir)

	tFix := time.Now()
	if _, err := applyCloneFixup(vm, fmt.Sprintf("spike-d2-%d", iter), jumpSec); err != nil {
		sample.Error = fmt.Sprintf("fixup: %v", err)
		return sample
	}
	sample.FixupMS = ms(time.Since(tFix))

	tDoc := time.Now()
	if _, err := vm.mustExec("docker run --rm alpine:3.21 true", 60); err != nil {
		sample.Error = fmt.Sprintf("docker run: %v", err)
		return sample
	}
	sample.DockerRunMS = ms(time.Since(tDoc))

	if iter == 1 {
		tWarm := time.Now()
		if _, err := vm.mustExec("docker run --rm alpine:3.21 true", 30); err == nil {
			log.Printf("  iter 01 post-fault 2nd docker run: %.1fms", ms(time.Since(tWarm)))
		}
	}

	tKind := time.Now()
	readyOK, restartDelta, crashLoops, err := waitKindHealthy(vm, kindTimeout, baseRestarts)
	sample.KindReadyMS = ms(time.Since(tKind))
	sample.KindReadyOK = readyOK
	sample.RestartDelta = restartDelta
	sample.CrashLoopingPods = crashLoops
	if err != nil {
		sample.Error = err.Error()
	}
	return sample
}

func runDay3TemplateFork(runID, runDir, snapDir, fcBin string, nClones int, prefetch bool, baseRestarts int, kindTimeout time.Duration) (Day3TemplateForkResult, error) {
	log.Printf("==> Day 3a: concurrent %d-way fork from template-kind", nClones)
	clones, vms := forkNConcurrent(runID, runDir, "t3a", snapDir, fcBin, nClones, prefetch, baseRestarts, kindTimeout, func(vm *vmInstance, id int) error {
		marker := fmt.Sprintf("template-clone-%d", id)
		cmd := fmt.Sprintf("printf %q > /tmp/clone-id && kubectl create configmap clone-marker --from-literal=id=%q >/dev/null", marker, marker)
		if _, err := vm.mustExec(cmd, 30); err != nil {
			return err
		}
		out, err := vm.mustExec("cat /tmp/clone-id && echo -n ':' && kubectl get configmap clone-marker -o jsonpath='{.data.id}'", 30)
		if err != nil {
			return err
		}
		want := marker + ":" + marker
		if strings.TrimSpace(out.Stdout) != want {
			return fmt.Errorf("isolation check got %q, want %q", strings.TrimSpace(out.Stdout), want)
		}
		return nil
	})
	for _, vm := range vms {
		if vm != nil {
			vm.destroy()
		}
	}

	res := Day3TemplateForkResult{
		Clones:           clones,
		AllReadyOK:       len(clones) == nClones,
		ZeroCrashLoops:   true,
		UniquenessOK:     ClonesUnique(clones),
		StateIsolationOK: true,
	}
	for _, c := range clones {
		if c.FirstCmdMS > res.FirstCmdMaxMS {
			res.FirstCmdMaxMS = c.FirstCmdMS
		}
		if c.FirstDockerRunMS > res.FirstDockerRunMaxMS {
			res.FirstDockerRunMaxMS = c.FirstDockerRunMS
		}
		if c.KindReadyMS > res.AllKindReadyMaxMS {
			res.AllKindReadyMaxMS = c.KindReadyMS
		}
		if !c.KindReadyOK || c.Error != "" || !c.InodeIsolated {
			res.AllReadyOK = false
		}
		if c.RestartDelta > 0 {
			res.ZeroCrashLoops = false
		}
		if !c.MarkerIsolated {
			res.StateIsolationOK = false
		}
	}
	return res, nil
}

func runDay3LiveFork(runID, runDir, tplSnapDir, fcBin string, nClones, dirtyMiB int, prefetch bool, kindTimeout time.Duration) (Day3LiveForkResult, error) {
	log.Println("==> Day 3b: restoring Sandbox, deploying spike-app workload, dirtying RAM, taking live snapshot")
	liveOriginDir := filepath.Join(runDir, "day3b-origin")
	vm, _, err := restoreCloneVM(runID, "live-orig", liveOriginDir, tplSnapDir, fcBin, prefetch)
	if err != nil {
		return Day3LiveForkResult{}, fmt.Errorf("restore for live fork: %w", err)
	}
	defer vm.destroy()

	if _, err := applyCloneFixup(vm, "spike-live-origin", 0); err != nil {
		return Day3LiveForkResult{}, fmt.Errorf("fixup live origin: %w", err)
	}
	if readyOK, _, _, err := waitKindHealthy(vm, kindTimeout, 0); !readyOK || err != nil {
		return Day3LiveForkResult{}, fmt.Errorf("wait kind before deploy: ready=%v err=%v", readyOK, err)
	}

	tDeploy := time.Now()
	deployCmd := `cat <<'YAML' | kubectl apply -f -
apiVersion: apps/v1
kind: Deployment
metadata:
  name: spike-app
spec:
  replicas: 1
  selector:
    matchLabels:
      app: spike-app
  template:
    metadata:
      labels:
        app: spike-app
    spec:
      containers:
      - name: web
        image: alpine:3.21
        imagePullPolicy: IfNotPresent
        command: ["nc", "-lk", "-p", "8080", "-e", "sh", "-c", "printf 'HTTP/1.1 200 OK\\r\\nContent-Length: 3\\r\\nConnection: close\\r\\n\\r\\nok\\n'"]
        ports:
        - containerPort: 8080
        readinessProbe:
          tcpSocket:
            port: 8080
          periodSeconds: 1
---
apiVersion: v1
kind: Service
metadata:
  name: spike-app
spec:
  type: NodePort
  selector:
    app: spike-app
  ports:
  - port: 8080
    targetPort: 8080
    nodePort: 30080
YAML
kubectl rollout status deployment/spike-app --timeout=120s
NODE_IP=$(kubectl get nodes -o jsonpath='{.items[0].status.addresses[?(@.type=="InternalIP")].address}')
ok=0
for i in $(seq 1 25); do
  if curl -fsS "http://${NODE_IP}:30080" | grep -qx ok; then
    ok=1
    break
  fi
  sleep 0.2
done
[ "$ok" = 1 ]`
	if _, err := vm.mustExec(deployCmd, 150); err != nil {
		return Day3LiveForkResult{}, fmt.Errorf("deploy spike-app: %w", err)
	}
	deployDur := time.Since(tDeploy)

	if dirtyMiB > 0 {
		log.Printf("==> Day 3b: dirtying %d MiB in Guest RAM", dirtyMiB)
		resp, err := vm.vsockCall(guestReq{Op: "dirty_mem", SizeMiB: dirtyMiB}, 60*time.Second)
		if err != nil || !resp.OK {
			return Day3LiveForkResult{}, fmt.Errorf("dirty_mem: err=%v resp=%+v", err, resp)
		}
	}
	if _, err := vm.vsockCall(guestReq{Op: "prep_snapshot"}, 15*time.Second); err != nil {
		return Day3LiveForkResult{}, fmt.Errorf("prep_snapshot live: %w", err)
	}

	preLiveRestarts, _, err := queryKindHealth(vm, 0)
	if err != nil {
		return Day3LiveForkResult{}, fmt.Errorf("query pre-live restarts: %w", err)
	}

	liveSnapDir := filepath.Join(runDir, "snapshots", "live-workload")
	snapDur, memBytes, err := snapshotAndDestroy(vm, liveSnapDir)
	if err != nil {
		return Day3LiveForkResult{}, fmt.Errorf("live snapshot: %w", err)
	}
	memGiB := float64(memBytes) / (1024 * 1024 * 1024)
	secPerGiB := snapDur.Seconds() / memGiB
	log.Printf("Live snapshot: mem=%.2f GiB, duration=%.3fs (%.3f s/GiB)", memGiB, snapDur.Seconds(), secPerGiB)

	log.Printf("==> Day 3b: concurrent %d-way fork from live-workload", nClones)
	clones, vms := forkNConcurrent(runID, runDir, "t3b", liveSnapDir, fcBin, nClones, prefetch, preLiveRestarts, kindTimeout, func(cvm *vmInstance, id int) error {
		checkCmd := fmt.Sprintf(`
NODE_IP=$(kubectl get nodes -o jsonpath='{.items[0].status.addresses[?(@.type=="InternalIP")].address}')
CODE=$(curl -s -o /dev/null -w '%%{http_code}' "http://${NODE_IP}:30080")
RESTARTS=$(kubectl get pods -l app=spike-app -o jsonpath='{.items[0].status.containerStatuses[0].restartCount}')
kubectl create configmap live-marker --from-literal=id=live-%d >/dev/null
GOT=$(kubectl get configmap live-marker -o jsonpath='{.data.id}')
echo "${CODE}:${RESTARTS}:${GOT}"`, id)
		out, err := cvm.mustExec(checkCmd, 45)
		if err != nil {
			return err
		}
		parts := strings.Split(strings.TrimSpace(out.Stdout), ":")
		if len(parts) != 3 {
			return fmt.Errorf("unexpected workload output %q", out.Stdout)
		}
		if parts[0] != "200" {
			return fmt.Errorf("spike-app HTTP code=%s, want 200", parts[0])
		}
		if parts[1] != "0" {
			return fmt.Errorf("spike-app restarts=%s, want 0", parts[1])
		}
		want := fmt.Sprintf("live-%d", id)
		if parts[2] != want {
			return fmt.Errorf("live-marker=%q, want %q", parts[2], want)
		}
		return nil
	})
	for _, cvm := range vms {
		if cvm != nil {
			cvm.destroy()
		}
	}

	res := Day3LiveForkResult{
		AppDeployDurationMS: ms(deployDur),
		DirtyMiB:            dirtyMiB,
		SnapshotDurationMS:  ms(snapDur),
		MemFileBytes:        memBytes,
		SnapshotSecPerGiB:   mathRound3(secPerGiB),
		Clones:              clones,
		AllWorkloadHealthy:  len(clones) == nClones,
		ZeroCrashLoops:      true,
		UniquenessOK:        ClonesUnique(clones),
		StateIsolationOK:    true,
	}
	for i := range res.Clones {
		c := &res.Clones[i]
		if c.Error == "" {
			c.WorkloadHTTPCode = 200
		}
		if c.FirstCmdMS > res.FirstCmdMaxMS {
			res.FirstCmdMaxMS = c.FirstCmdMS
		}
		if c.KindReadyMS > res.AllKindReadyMaxMS {
			res.AllKindReadyMaxMS = c.KindReadyMS
		}
		if !c.KindReadyOK || c.Error != "" || !c.InodeIsolated {
			res.AllWorkloadHealthy = false
		}
		if c.RestartDelta > 0 {
			res.ZeroCrashLoops = false
		}
		if !c.MarkerIsolated {
			res.StateIsolationOK = false
		}
	}
	return res, nil
}

func forkNConcurrent(
	runID, runDir, prefix, snapDir, fcBin string,
	n int,
	prefetch bool,
	baseRestarts int,
	kindTimeout time.Duration,
	extraCheck func(vm *vmInstance, id int) error,
) ([]CloneResult, []*vmInstance) {
	clones := make([]CloneResult, n)
	vms := make([]*vmInstance, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			id := idx + 1
			tag := fmt.Sprintf("%s-%d", prefix, id)
			cloneDir := filepath.Join(runDir, fmt.Sprintf("%s-clone-%d", prefix, id))
			c := CloneResult{CloneID: id}

			vm, firstCmd, err := restoreCloneVM(runID, tag, cloneDir, snapDir, fcBin, prefetch)
			if err != nil {
				c.Error = err.Error()
				clones[idx] = c
				return
			}
			vms[idx] = vm
			c.FirstCmdMS = ms(firstCmd)
			c.InodeIsolated = verifyDiskInodeIsolation(vm, cloneDir, snapDir)

			tFix := time.Now()
			fixResp, err := applyCloneFixup(vm, fmt.Sprintf("spike-%s", tag), 0)
			if err != nil {
				c.Error = fmt.Sprintf("fixup: %v", err)
				clones[idx] = c
				return
			}
			c.FixupMS = ms(time.Since(tFix))
			c.GetrandomHex = fixResp.Getrandom
			c.BootID = fixResp.BootID
			c.MachineID = fixResp.MachineID
			c.Hostname = fixResp.Hostname

			tDoc := time.Now()
			if _, err := vm.mustExec("docker run --rm alpine:3.21 true", 90); err != nil {
				c.Error = fmt.Sprintf("docker run: %v", err)
				clones[idx] = c
				return
			}
			c.FirstDockerRunMS = ms(time.Since(tDoc))

			tKctl := time.Now()
			if _, err := vm.mustExec("kubectl get pods -A --request-timeout=30s >/dev/null", 40); err != nil {
				c.Error = fmt.Sprintf("kubectl get pods -A: %v", err)
				clones[idx] = c
				return
			}
			c.KubectlGetPodsMS = ms(time.Since(tKctl))

			tReady := time.Now()
			readyOK, restartDelta, crashLoops, err := waitKindHealthy(vm, kindTimeout, baseRestarts)
			c.KindReadyMS = ms(time.Since(tReady))
			c.KindReadyOK = readyOK
			c.RestartDelta = restartDelta
			if err != nil {
				c.Error = err.Error()
				clones[idx] = c
				return
			}
			if crashLoops > 0 {
				c.Error = fmt.Sprintf("%d crashlooping pods", crashLoops)
				clones[idx] = c
				return
			}

			if err := extraCheck(vm, id); err != nil {
				c.Error = err.Error()
				clones[idx] = c
				return
			}
			c.MarkerIsolated = true
			clones[idx] = c
		}(i)
	}
	wg.Wait()
	return clones, vms
}

func startOriginVM(runID, vmDir, fcBin, kernelPath, unameArch string, memMiB, vcpus int) (*vmInstance, error) {
	vm, err := launchFirecracker(runID, "origin", vmDir, fcBin)
	if err != nil {
		return nil, err
	}

	console := "ttyS0"
	bootArgs := fmt.Sprintf("console=%s reboot=k panic=1 pci=off root=/dev/vda rw net.ifnames=0 loglevel=4 init=/sbin/init systemd.unified_cgroup_hierarchy=1", console)
	if unameArch == "aarch64" {
		console = "ttyAMA0"
		// Firecracker on aarch64 appends pci=off root=/dev/vda rw automatically.
		bootArgs = fmt.Sprintf("console=%s reboot=k panic=1 net.ifnames=0 loglevel=4 init=/sbin/init systemd.unified_cgroup_hierarchy=1", console)
	}

	steps := []struct {
		method, path string
		body         any
	}{
		{"PUT", "/boot-source", map[string]any{
			"kernel_image_path": kernelPath,
			"boot_args":         bootArgs,
		}},
		{"PUT", "/machine-config", map[string]any{
			"vcpu_count":   vcpus,
			"mem_size_mib": memMiB,
			"smt":          false,
		}},
		{"PUT", "/drives/rootfs", map[string]any{
			"drive_id":       "rootfs",
			"path_on_host":   "rootfs.ext4",
			"is_root_device": true,
			"is_read_only":   false,
			"io_engine":      "Sync",
		}},
		{"PUT", "/drives/docker", map[string]any{
			"drive_id":       "docker",
			"path_on_host":   "docker.ext4",
			"is_root_device": false,
			"is_read_only":   false,
			"io_engine":      "Sync",
		}},
		{"PUT", "/network-interfaces/eth0", map[string]any{
			"iface_id":      "eth0",
			"guest_mac":     guestMAC,
			"host_dev_name": "tap0",
		}},
		{"PUT", "/vsock", map[string]any{
			"guest_cid": 3,
			"uds_path":  "v.sock",
		}},
		{"PUT", "/entropy", map[string]any{}},
		{"PUT", "/actions", map[string]any{"action_type": "InstanceStart"}},
	}
	for _, s := range steps {
		if err := vm.apiCall(s.method, s.path, s.body); err != nil {
			vm.destroy()
			return nil, fmt.Errorf("%s %s: %w", s.method, s.path, err)
		}
	}
	return vm, nil
}

func snapshotAndDestroy(vm *vmInstance, snapDir string) (time.Duration, int64, error) {
	defer vm.destroy()
	if err := os.MkdirAll(snapDir, 0755); err != nil {
		return 0, 0, err
	}
	if err := vm.apiCall("PATCH", "/vm", map[string]any{"state": "Paused"}); err != nil {
		return 0, 0, fmt.Errorf("pause vm: %w", err)
	}
	if err := prepareDisks(snapDir, filepath.Join(vm.dir, "rootfs.ext4"), filepath.Join(vm.dir, "docker.ext4")); err != nil {
		return 0, 0, fmt.Errorf("reflink snapshot disks: %w", err)
	}
	t0 := time.Now()
	if err := vm.apiCall("PUT", "/snapshot/create", map[string]any{
		"snapshot_type": "Full",
		"snapshot_path": filepath.Join(snapDir, "vmstate"),
		"mem_file_path": filepath.Join(snapDir, "mem_file"),
	}); err != nil {
		return 0, 0, fmt.Errorf("snapshot create: %w", err)
	}
	dur := time.Since(t0)
	st, err := os.Stat(filepath.Join(snapDir, "mem_file"))
	if err != nil {
		return dur, 0, err
	}
	return dur, st.Size(), nil
}

func restoreCloneVM(runID, tag, cloneDir, snapDir, fcBin string, prefetch bool) (*vmInstance, time.Duration, error) {
	slot := int(netSlot.Add(1))
	ns := fmt.Sprintf("fc-%s-%d", runID, slot)
	vh := fmt.Sprintf("vh-%d", slot)
	vn := fmt.Sprintf("vn-%d", slot)
	if err := setupVMNetns(ns, vh, vn, slot); err != nil {
		return nil, 0, fmt.Errorf("setup netns %s: %w", ns, err)
	}
	return restoreCloneVMInNetns(ns, vh, slot, tag, cloneDir, snapDir, fcBin, "", prefetch)
}

func restoreCloneVMInNetns(ns, vh string, slot int, tag, cloneDir, snapDir, fcBin, cgroupDir string, prefetch bool) (*vmInstance, time.Duration, error) {
	if err := prepareDisks(cloneDir, filepath.Join(snapDir, "rootfs.ext4"), filepath.Join(snapDir, "docker.ext4")); err != nil {
		teardownVMNetns(ns, vh)
		return nil, 0, fmt.Errorf("prepare clone disks: %w", err)
	}
	if prefetch {
		_ = prefetchFile(filepath.Join(snapDir, "mem_file"))
	}
	vm, err := launchFirecrackerInNetns(ns, vh, slot, tag, cloneDir, fcBin)
	if err != nil {
		return nil, 0, err
	}
	if cgroupDir != "" {
		if err := os.WriteFile(filepath.Join(cgroupDir, "cgroup.procs"), []byte(fmt.Sprintf("%d", vm.cmd.Process.Pid)), 0644); err != nil {
			vm.destroy()
			return nil, 0, fmt.Errorf("attach pid to cgroup %s: %w", cgroupDir, err)
		}
	}

	t0 := time.Now()
	err = vm.apiCall("PUT", "/snapshot/load", map[string]any{
		"snapshot_path": filepath.Join(snapDir, "vmstate"),
		"mem_backend": map[string]any{
			"backend_type": "File",
			"backend_path": filepath.Join(snapDir, "mem_file"),
		},
		"vsock_override": map[string]any{
			"uds_path": "v.sock",
		},
		"resume_vm": true,
	})
	if err != nil {
		vm.destroy()
		return nil, 0, fmt.Errorf("snapshot/load: %w", err)
	}
	if err := vm.waitVsockPing(15 * time.Second); err != nil {
		vm.destroy()
		return nil, 0, fmt.Errorf("wait vsock after restore: %w", err)
	}
	return vm, time.Since(t0), nil
}

func launchFirecracker(runID, tag, vmDir, fcBin string) (*vmInstance, error) {
	slot := int(netSlot.Add(1))
	ns := fmt.Sprintf("fc-%s-%d", runID, slot)
	vh := fmt.Sprintf("vh-%d", slot)
	vn := fmt.Sprintf("vn-%d", slot)
	if err := setupVMNetns(ns, vh, vn, slot); err != nil {
		return nil, fmt.Errorf("setup netns %s: %w", ns, err)
	}
	return launchFirecrackerInNetns(ns, vh, slot, tag, vmDir, fcBin)
}

func launchFirecrackerInNetns(ns, vh string, slot int, tag, vmDir, fcBin string) (*vmInstance, error) {
	vn := fmt.Sprintf("vn-%d", slot)
	if vh == "" {
		vn = ""
	}

	logF, err := os.Create(filepath.Join(vmDir, "firecracker.log"))
	if err != nil {
		teardownVMNetns(ns, vh)
		return nil, err
	}

	apiSock := filepath.Join(vmDir, "api.sock")
	_ = os.Remove(apiSock)
	cmd := exec.Command("ip", "netns", "exec", ns, fcBin, "--id", tag, "--api-sock", "api.sock")
	cmd.Dir = vmDir
	cmd.Stdout = logF
	cmd.Stderr = logF
	if err := cmd.Start(); err != nil {
		_ = logF.Close()
		teardownVMNetns(ns, vh)
		return nil, fmt.Errorf("start firecracker: %w", err)
	}

	vm := &vmInstance{
		id:        tag,
		slot:      slot,
		dir:       vmDir,
		netns:     ns,
		vethHost:  vh,
		vethNS:    vn,
		fcBin:     fcBin,
		cmd:       cmd,
		apiSock:   apiSock,
		vsockPath: filepath.Join(vmDir, "v.sock"),
		logFile:   logF,
		httpClient: &http.Client{
			Timeout: 30 * time.Second,
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, "unix", apiSock)
				},
			},
		},
	}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(apiSock); err == nil {
			activeMu.Lock()
			activeVMs[vm] = struct{}{}
			activeMu.Unlock()
			return vm, nil
		}
		time.Sleep(5 * time.Millisecond)
	}
	vm.destroy()
	return nil, fmt.Errorf("firecracker api.sock did not appear at %s", apiSock)
}

func (vm *vmInstance) destroy() {
	activeMu.Lock()
	delete(activeVMs, vm)
	activeMu.Unlock()
	if vm.cmd != nil && vm.cmd.Process != nil {
		_ = vm.cmd.Process.Kill()
		_, _ = vm.cmd.Process.Wait()
	}
	if vm.logFile != nil {
		_ = vm.logFile.Close()
	}
	teardownVMNetns(vm.netns, vm.vethHost)
}

func destroyAllActiveVMs() {
	activeMu.Lock()
	list := make([]*vmInstance, 0, len(activeVMs))
	for vm := range activeVMs {
		list = append(list, vm)
	}
	activeMu.Unlock()
	for _, vm := range list {
		vm.destroy()
	}
}

func (vm *vmInstance) apiCall(method, path string, body any) error {
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, "http://localhost"+path, r)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := vm.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return nil
}

func (vm *vmInstance) vsockCall(req guestReq, timeout time.Duration) (guestResp, error) {
	conn, err := net.DialTimeout("unix", vm.vsockPath, timeout)
	if err != nil {
		return guestResp{}, err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	if _, err := fmt.Fprintf(conn, "CONNECT %d\n", vsockPort); err != nil {
		return guestResp{}, err
	}
	br := bufio.NewReader(conn)
	ack, err := br.ReadString('\n')
	if err != nil {
		return guestResp{}, fmt.Errorf("vsock handshake: %w", err)
	}
	if !strings.HasPrefix(ack, "OK ") {
		return guestResp{}, fmt.Errorf("vsock unexpected handshake %q", strings.TrimSpace(ack))
	}

	b, err := json.Marshal(req)
	if err != nil {
		return guestResp{}, err
	}
	if _, err := conn.Write(append(b, '\n')); err != nil {
		return guestResp{}, err
	}
	line, err := br.ReadBytes('\n')
	if err != nil {
		return guestResp{}, fmt.Errorf("vsock read response: %w", err)
	}
	var resp guestResp
	if err := json.Unmarshal(line, &resp); err != nil {
		return guestResp{}, fmt.Errorf("decode guest response: %w", err)
	}
	return resp, nil
}

func (vm *vmInstance) waitVsockPing(timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	var lastErr error
	for time.Now().Before(deadline) {
		resp, err := vm.vsockCall(guestReq{Op: "ping"}, 500*time.Millisecond)
		if err == nil && resp.OK {
			return nil
		}
		lastErr = err
		time.Sleep(2 * time.Millisecond)
	}
	return fmt.Errorf("vsock ping timeout after %s: %v", timeout, lastErr)
}

func (vm *vmInstance) exec(cmd string, timeoutSec int) (guestResp, error) {
	return vm.vsockCall(guestReq{Op: "exec", Cmd: cmd, TimeoutSec: timeoutSec}, time.Duration(timeoutSec+10)*time.Second)
}

func (vm *vmInstance) mustExec(cmd string, timeoutSec int) (guestResp, error) {
	resp, err := vm.exec(cmd, timeoutSec)
	if err != nil {
		return resp, err
	}
	if !resp.OK || resp.ExitCode != 0 {
		return resp, fmt.Errorf("cmd %q failed (exit=%d err=%s): stdout=%q stderr=%q",
			cmd, resp.ExitCode, resp.Error, strings.TrimSpace(resp.Stdout), strings.TrimSpace(resp.Stderr))
	}
	return resp, nil
}

func applyCloneFixup(vm *vmInstance, hostname string, clockJumpSec int) (guestResp, error) {
	entropy := make([]byte, 64)
	if _, err := rand.Read(entropy); err != nil {
		return guestResp{}, err
	}
	bootID, err := randomUUID()
	if err != nil {
		return guestResp{}, err
	}
	machineBytes := make([]byte, 16)
	if _, err := rand.Read(machineBytes); err != nil {
		return guestResp{}, err
	}
	wallClock := time.Now().Add(time.Duration(clockJumpSec) * time.Second).UnixNano()
	resp, err := vm.vsockCall(guestReq{
		Op:          "fixup",
		EntropyHex:  hex.EncodeToString(entropy),
		BootID:      bootID,
		MachineID:   hex.EncodeToString(machineBytes),
		Hostname:    hostname,
		WallClockNS: wallClock,
	}, 15*time.Second)
	if err != nil {
		return guestResp{}, err
	}
	if !resp.OK {
		return guestResp{}, fmt.Errorf("guest fixup failed: %s", resp.Error)
	}
	return resp, nil
}

func randomUUID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

func prepareDisks(dstDir, srcRootfs, srcDocker string) error {
	if err := os.MkdirAll(dstDir, 0755); err != nil {
		return err
	}
	if err := reflinkFile(srcRootfs, filepath.Join(dstDir, "rootfs.ext4")); err != nil {
		return fmt.Errorf("reflink rootfs: %w", err)
	}
	if err := reflinkFile(srcDocker, filepath.Join(dstDir, "docker.ext4")); err != nil {
		return fmt.Errorf("reflink docker: %w", err)
	}
	return nil
}

func reflinkFile(srcPath, dstPath string) error {
	src, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer func() { _ = src.Close() }()
	_ = os.Remove(dstPath)
	dst, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0644)
	if err != nil {
		return err
	}
	defer func() { _ = dst.Close() }()
	return unix.IoctlFileClone(int(dst.Fd()), int(src.Fd()))
}

func prefetchFile(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	return unix.Fadvise(int(f.Fd()), 0, st.Size(), unix.FADV_WILLNEED)
}

func verifyDiskInodeIsolation(vm *vmInstance, cloneDir, snapDir string) bool {
	if vm.cmd == nil || vm.cmd.Process == nil {
		return false
	}
	pid := vm.cmd.Process.Pid
	cloneRootIno, ok1 := fileInode(filepath.Join(cloneDir, "rootfs.ext4"))
	cloneDocIno, ok2 := fileInode(filepath.Join(cloneDir, "docker.ext4"))
	snapRootIno, ok3 := fileInode(filepath.Join(snapDir, "rootfs.ext4"))
	snapDocIno, ok4 := fileInode(filepath.Join(snapDir, "docker.ext4"))
	if !ok1 || !ok2 || !ok3 || !ok4 || cloneRootIno == snapRootIno || cloneDocIno == snapDocIno {
		return false
	}

	fdDir := fmt.Sprintf("/proc/%d/fd", pid)
	entries, err := os.ReadDir(fdDir)
	if err != nil {
		return false
	}
	var foundRoot, foundDoc bool
	for _, e := range entries {
		p := filepath.Join(fdDir, e.Name())
		ino, ok := fileInode(p)
		if !ok {
			continue
		}
		if ino == snapRootIno || ino == snapDocIno {
			return false
		}
		if ino == cloneRootIno {
			foundRoot = true
		}
		if ino == cloneDocIno {
			foundDoc = true
		}
	}
	return foundRoot && foundDoc
}

func fileInode(path string) (uint64, bool) {
	info, err := os.Stat(path)
	if err != nil {
		return 0, false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return st.Ino, true
}

func queryKindHealth(vm *vmInstance, baseRestarts int) (int, int, error) {
	const splitMarker = "---BOXE-SPIKE-SPLIT---"
	cmd := fmt.Sprintf("kubectl get nodes --request-timeout=30s -o json && printf '\\n%s\\n' && kubectl get pods -n kube-system --request-timeout=30s -o json", splitMarker)
	resp, err := vm.mustExec(cmd, 35)
	if err != nil {
		return 0, 0, err
	}
	parts := strings.SplitN(resp.Stdout, splitMarker, 2)
	if len(parts) != 2 {
		return 0, 0, fmt.Errorf("unexpected kubectl health output")
	}

	var nodeList struct {
		Items []struct {
			Status struct {
				Conditions []struct {
					Type   string `json:"type"`
					Status string `json:"status"`
				} `json:"conditions"`
			} `json:"status"`
		} `json:"items"`
	}
	if err := json.Unmarshal([]byte(parts[0]), &nodeList); err != nil {
		return 0, 0, fmt.Errorf("decode nodes: %w", err)
	}
	nodeOK := len(nodeList.Items) > 0
	for _, n := range nodeList.Items {
		ready := false
		for _, c := range n.Status.Conditions {
			if c.Type == "Ready" && c.Status == "True" {
				ready = true
				break
			}
		}
		if !ready {
			nodeOK = false
			break
		}
	}

	var podList struct {
		Items []struct {
			Status struct {
				Phase             string `json:"phase"`
				ContainerStatuses []struct {
					Ready        bool `json:"ready"`
					RestartCount int  `json:"restartCount"`
					State        struct {
						Waiting *struct {
							Reason string `json:"reason"`
						} `json:"waiting"`
					} `json:"state"`
				} `json:"containerStatuses"`
			} `json:"status"`
		} `json:"items"`
	}
	if err := json.Unmarshal([]byte(parts[1]), &podList); err != nil {
		return 0, 0, fmt.Errorf("decode pods: %w", err)
	}

	restarts := 0
	crashloops := 0
	podsOK := len(podList.Items) > 0
	for _, p := range podList.Items {
		if p.Status.Phase == "Succeeded" {
			continue
		}
		if p.Status.Phase != "Running" {
			podsOK = false
		}
		for _, cs := range p.Status.ContainerStatuses {
			restarts += cs.RestartCount
			if !cs.Ready {
				podsOK = false
			}
			if cs.State.Waiting != nil && cs.State.Waiting.Reason == "CrashLoopBackOff" {
				crashloops++
			}
		}
	}

	if !nodeOK || !podsOK {
		return restarts - baseRestarts, crashloops, errors.New("kind not ready")
	}
	return restarts - baseRestarts, crashloops, nil
}

func waitKindHealthy(vm *vmInstance, timeout time.Duration, baseRestarts int) (bool, int, int, error) {
	deadline := time.Now().Add(timeout)
	var lastDelta, lastCrash int
	var lastErr error
	for time.Now().Before(deadline) {
		delta, crash, err := queryKindHealth(vm, baseRestarts)
		lastDelta, lastCrash, lastErr = delta, crash, err
		if err == nil && crash == 0 {
			return true, delta, crash, nil
		}
		time.Sleep(250 * time.Millisecond)
	}
	dumpKindDiagnostics(vm)
	return false, lastDelta, lastCrash, fmt.Errorf("kind not healthy within %s: %v", timeout, lastErr)
}

func dumpKindDiagnostics(vm *vmInstance) {
	diagCmd := `
echo "=== docker ps -a ==="
docker ps -a || true
echo "=== crictl ps -a ==="
docker exec spike-control-plane crictl ps -a || true
echo "=== kubelet tail ==="
docker exec spike-control-plane journalctl -u kubelet --no-pager -n 25 || true
echo "=== etcd / kube-apiserver logs ==="
for p in $(docker exec spike-control-plane crictl ps -a --name etcd -q 2>/dev/null); do docker exec spike-control-plane crictl logs --tail=25 "$p" 2>&1 || true; done
for p in $(docker exec spike-control-plane crictl ps -a --name kube-apiserver -q 2>/dev/null); do docker exec spike-control-plane crictl logs --tail=25 "$p" 2>&1 || true; done
`
	if resp, err := vm.exec(diagCmd, 20); err == nil {
		log.Printf("Diagnostic dump for %s:\n%s\n%s", vm.id, resp.Stdout, resp.Stderr)
	} else {
		log.Printf("Diagnostic dump failed for %s: %v", vm.id, err)
	}
}

func setupVMNetns(ns, vh, vn string, slot int) error {
	hi := (slot / 64) & 0xff
	lo := (slot % 64) * 4
	hostIP := fmt.Sprintf("10.201.%d.%d/30", hi, lo+1)
	nsIP := fmt.Sprintf("10.201.%d.%d/30", hi, lo+2)
	gwIP := fmt.Sprintf("10.201.%d.%d", hi, lo+1)

	script := fmt.Sprintf(`
set -e
ip netns del %q >/dev/null 2>&1 || true
ip link del %q >/dev/null 2>&1 || true
ip netns add %q
ip link add %q type veth peer name %q
ip link set %q netns %q
ip addr add %s dev %q
ip link set %q up
ip netns exec %q sh -c '
  set -e
  ip link set lo up
  ip link set %q up
  ip addr add %s dev %q
  ip route add default via %s
  ip tuntap add dev tap0 mode tap
  ip addr add %s/30 dev tap0
  ip link set tap0 up
  sysctl -w net.ipv4.ip_forward=1 >/dev/null
  iptables -t nat -A POSTROUTING -o %q -j MASQUERADE
'`, ns, vh, ns, vh, vn, vn, ns, hostIP, vh, vh, ns, vn, nsIP, vn, gwIP, guestTapIP, vn)

	out, err := exec.Command("bash", "-c", script).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func teardownVMNetns(ns, vh string) {
	if ns != "" {
		_ = exec.Command("ip", "netns", "del", ns).Run()
	}
	if vh != "" {
		_ = exec.Command("ip", "link", "del", vh).Run()
	}
}

func ensureHostForwardAndNAT() func() {
	cmds := [][]string{
		{"iptables", "-I", "FORWARD", "1", "-s", "10.201.0.0/16", "-j", "ACCEPT"},
		{"iptables", "-I", "FORWARD", "1", "-d", "10.201.0.0/16", "-j", "ACCEPT"},
		{"iptables", "-t", "nat", "-A", "POSTROUTING", "-s", "10.201.0.0/16", "-j", "MASQUERADE"},
	}
	for _, c := range cmds {
		_ = exec.Command(c[0], c[1:]...).Run()
	}
	return func() {
		del := [][]string{
			{"iptables", "-D", "FORWARD", "-s", "10.201.0.0/16", "-j", "ACCEPT"},
			{"iptables", "-D", "FORWARD", "-d", "10.201.0.0/16", "-j", "ACCEPT"},
			{"iptables", "-t", "nat", "-D", "POSTROUTING", "-s", "10.201.0.0/16", "-j", "MASQUERADE"},
		}
		for _, c := range del {
			_ = exec.Command(c[0], c[1:]...).Run()
		}
	}
}

func durationMS(v float64) time.Duration {
	return time.Duration(v * float64(time.Millisecond))
}

func mathRound3(v float64) float64 {
	return float64(int(v*1000+0.5)) / 1000
}

func printSummary(r *SpikeReport) {
	fmt.Println("\n==================== SPIKE SUMMARY ====================")
	fmt.Printf("Host: arch=%s kernel=%s fc=%s nested_vm=%v (%s)\n",
		r.HostEnv.Arch, r.HostEnv.Kernel, r.HostEnv.FirecrackerVersion, r.HostEnv.IsNestedVM, r.HostEnv.VirtType)
	fmt.Printf("Config: phase=%s mem=%dMiB vcpus=%d iters=%d clones=%d dirty=%dMiB clock_jump=%ds density_idle=%ds prefetch=%v\n",
		r.Config.Phase, r.Config.MemMiB, r.Config.VCPUs, r.Config.RestoreIters, r.Config.Clones, r.Config.DirtyMiB, r.Config.ClockJumpSec, r.Config.DensityIdleSec, r.Config.Prefetch)
	fmt.Printf("Day 1: check-config=%v warm_docker_median=%.2fms kind_create=%.1fms baseline_restarts=%d\n",
		r.Day1.CheckConfigPassed, r.Day1.WarmDockerRunMedianMS, r.Day1.KindCreateDurationMS, r.Day1.BaselineRestarts)
	if r.Config.Phase == "days1-3" || r.Config.Phase == "all" || r.Config.Phase == "" {
		fmt.Printf("Day 2 (%d restores): first_cmd p50=%.2fms p99=%.2fms | docker p50=%.1fms p99=%.1fms | kind_ready p50=%.1fms p99=%.1fms | crash_loops=%d\n",
			r.Day2.FirstCmdStats.Count,
			r.Day2.FirstCmdStats.P50MS, r.Day2.FirstCmdStats.P99MS,
			r.Day2.DockerRunStats.P50MS, r.Day2.DockerRunStats.P99MS,
			r.Day2.KindReadyStats.P50MS, r.Day2.KindReadyStats.P99MS,
			r.Day2.CrashLoopFailures)
		fmt.Printf("Day 3a (%d-way template fork): ready=%v max_first_cmd=%.2fms max_docker=%.1fms max_kind_ready=%.1fms unique=%v isolated=%v\n",
			len(r.Day3TemplateFork.Clones), r.Day3TemplateFork.AllReadyOK, r.Day3TemplateFork.FirstCmdMaxMS,
			r.Day3TemplateFork.FirstDockerRunMaxMS, r.Day3TemplateFork.AllKindReadyMaxMS,
			r.Day3TemplateFork.UniquenessOK, r.Day3TemplateFork.StateIsolationOK)
		fmt.Printf("Day 3b (%d-way live fork): snap=%.1fms (%.3f s/GiB) workload_ok=%v max_kind_ready=%.1fms unique=%v isolated=%v\n",
			len(r.Day3LiveFork.Clones), r.Day3LiveFork.SnapshotDurationMS, r.Day3LiveFork.SnapshotSecPerGiB,
			r.Day3LiveFork.AllWorkloadHealthy, r.Day3LiveFork.AllKindReadyMaxMS,
			r.Day3LiveFork.UniquenessOK, r.Day3LiveFork.StateIsolationOK)
	}
	if r.Config.Phase == "days4-5" || r.Config.Phase == "all" {
		fmt.Printf("Day 4 (%d fenced clones): sink_hits=%d peer_hits=%d all_neg=%v all_pos=%v unique=%v\n",
			len(r.Day4.Clones), r.Day4.HostSinkHits, r.Day4.PeerNetnsHits, r.Day4.AllNegativeOK, r.Day4.AllPositiveOK, r.Day4.UniquenessOK)
		fmt.Printf("Day 5: distinct_ids=%v node_auth_403=%v hdr_inject=%v sigv4=%v sentinel=%v leaks=%d nft_persist=%v rogue_peak=%.1f/%dMiB oom=%d contained=%v\n",
			r.Day5.DistinctIdentitiesOK, r.Day5.NodeAuthorizerNegative403, r.Day5.HeaderInjectAllOK, r.Day5.SigV4AllOK,
			r.Day5.SentinelControlMatched, r.Day5.RealSecretMatchesInGuest, r.Day5.NFTRulesPersistAfterKill,
			r.Day5.RoguePeakMiB, r.Day5.RogueLimitMiB, r.Day5.RogueOOMKills, r.Day5.RogueContainedOK)
	}
	fmt.Println("\nCriteria:")
	for _, c := range r.Criteria {
		status := "PASS"
		if !c.Passed {
			status = "FAIL"
		}
		note := ""
		if c.Note != "" {
			note = " [" + c.Note + "]"
		}
		fmt.Printf("  %-32s %-4s  %s (target: %s)%s\n", c.Name, status, c.Value, c.Target, note)
	}
	fmt.Printf("OVERALL: %s\n", map[bool]string{true: "PASS", false: "FAIL"}[r.OverallPass])
	fmt.Println("=======================================================")
}
