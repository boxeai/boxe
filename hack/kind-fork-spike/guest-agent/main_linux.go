//go:build linux

// Command guest-agent runs inside the Firecracker Guest over AF_VSOCK port 5000
// to execute spike commands, apply post-restore clone fixups, and dirty RAM.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	vsockPort     = 5000
	rndAddEntropy = 0x40085203 // _IOW('R', 0x03, int[2])
	rndReseedCRNG = 0x5207     // _IO('R', 0x07)
)

type request struct {
	Op          string         `json:"op"`
	Cmd         string         `json:"cmd,omitempty"`
	TimeoutSec  int            `json:"timeout_sec,omitempty"`
	EntropyHex  string         `json:"entropy_hex,omitempty"`
	BootID      string         `json:"boot_id,omitempty"`
	MachineID   string         `json:"machine_id,omitempty"`
	Hostname    string         `json:"hostname,omitempty"`
	WallClockNS int64          `json:"wall_clock_ns,omitempty"`
	SizeMiB     int            `json:"size_mib,omitempty"`
	Sentinel    string         `json:"sentinel,omitempty"`
	FenceProbe  *fenceProbeReq `json:"fence_probe,omitempty"`
}

type response struct {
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
	dirtyMu      sync.Mutex
	dirtyBuffers [][]byte
)

func main() {
	fd, err := unix.Socket(unix.AF_VSOCK, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		log.Fatalf("socket(AF_VSOCK): %v", err)
	}
	defer func() { _ = unix.Close(fd) }()

	sa := &unix.SockaddrVM{
		CID:  unix.VMADDR_CID_ANY,
		Port: vsockPort,
	}
	if err := unix.Bind(fd, sa); err != nil {
		log.Fatalf("bind(vsock:%d): %v", vsockPort, err)
	}
	if err := unix.Listen(fd, 64); err != nil {
		log.Fatalf("listen(vsock:%d): %v", vsockPort, err)
	}
	log.Printf("boxe-spike-agent listening on vsock port %d", vsockPort)

	for {
		nfd, _, err := unix.Accept(fd)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			log.Printf("accept: %v", err)
			time.Sleep(50 * time.Millisecond)
			continue
		}
		unix.CloseOnExec(nfd)
		go handleConn(nfd)
	}
}

func handleConn(fd int) {
	f := os.NewFile(uintptr(fd), "vsock-conn")
	defer func() { _ = f.Close() }()

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	enc := json.NewEncoder(f)

	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var req request
		if err := json.Unmarshal(line, &req); err != nil {
			_ = enc.Encode(response{OK: false, Error: fmt.Sprintf("decode request: %v", err)})
			continue
		}
		resp := dispatch(req)
		if err := enc.Encode(resp); err != nil {
			return
		}
	}
}

func dispatch(req request) response {
	switch req.Op {
	case "ping":
		return response{OK: true, NowNS: time.Now().UnixNano()}
	case "fixup":
		return handleFixup(req)
	case "exec":
		return handleExec(req)
	case "dirty_mem":
		return handleDirtyMem(req.SizeMiB)
	case "prep_snapshot":
		return handlePrepSnapshot()
	case "write_sentinel":
		return handleWriteSentinel(req.Sentinel)
	case "fence_probe":
		return handleFenceProbe(req.FenceProbe)
	default:
		return response{OK: false, Error: fmt.Sprintf("unknown op %q", req.Op)}
	}
}

func handleFixup(req request) response {
	if req.WallClockNS > 0 {
		ts := unix.NsecToTimespec(req.WallClockNS)
		if err := unix.ClockSettime(unix.CLOCK_REALTIME, &ts); err != nil {
			return response{OK: false, Error: fmt.Sprintf("clock_settime: %v", err)}
		}
	}

	entropy, err := hex.DecodeString(req.EntropyHex)
	if err != nil || len(entropy) == 0 {
		return response{OK: false, Error: "invalid entropy_hex"}
	}
	if err := reseedKernelEntropy(entropy); err != nil {
		return response{OK: false, Error: err.Error()}
	}

	if req.BootID != "" {
		if err := writeInPlace("/run/boxe-spike/boot_id", req.BootID+"\n"); err != nil {
			return response{OK: false, Error: fmt.Sprintf("write boot_id: %v", err)}
		}
	}
	if req.MachineID != "" {
		if err := writeInPlace("/etc/machine-id", req.MachineID+"\n"); err != nil {
			return response{OK: false, Error: fmt.Sprintf("write machine-id: %v", err)}
		}
	}
	if req.Hostname != "" {
		if err := unix.Sethostname([]byte(req.Hostname)); err != nil {
			return response{OK: false, Error: fmt.Sprintf("sethostname: %v", err)}
		}
	}

	// Flush host-facing neighbour and conntrack state without wiping internal docker0/kind NAT.
	_ = exec.Command("ip", "neigh", "flush", "dev", "eth0").Run()
	_ = exec.Command("conntrack", "-D", "-s", "172.16.0.2").Run()
	_ = exec.Command("conntrack", "-D", "-d", "172.16.0.2").Run()

	rnd := make([]byte, 32)
	if _, err := unix.Getrandom(rnd, 0); err != nil {
		return response{OK: false, Error: fmt.Sprintf("getrandom: %v", err)}
	}
	bootID, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return response{OK: false, Error: fmt.Sprintf("read proc boot_id: %v", err)}
	}
	machineID, err := os.ReadFile("/etc/machine-id")
	if err != nil {
		return response{OK: false, Error: fmt.Sprintf("read machine-id: %v", err)}
	}
	host, err := os.Hostname()
	if err != nil {
		return response{OK: false, Error: fmt.Sprintf("hostname: %v", err)}
	}

	return response{
		OK:        true,
		NowNS:     time.Now().UnixNano(),
		Getrandom: hex.EncodeToString(rnd),
		BootID:    strings.TrimSpace(string(bootID)),
		MachineID: strings.TrimSpace(string(machineID)),
		Hostname:  host,
	}
}

func reseedKernelEntropy(entropy []byte) error {
	f, err := os.OpenFile("/dev/urandom", os.O_RDWR, 0)
	if err != nil {
		return fmt.Errorf("open /dev/urandom: %w", err)
	}
	defer func() { _ = f.Close() }()

	// struct rand_pool_info { int entropy_count; int buf_size; __u32 buf[]; }
	payload := make([]byte, 8+len(entropy))
	binary.LittleEndian.PutUint32(payload[0:4], uint32(len(entropy)*8))
	binary.LittleEndian.PutUint32(payload[4:8], uint32(len(entropy)))
	copy(payload[8:], entropy)

	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, f.Fd(), uintptr(rndAddEntropy), uintptr(unsafe.Pointer(&payload[0]))); errno != 0 {
		return fmt.Errorf("ioctl(RNDADDENTROPY): %w", errno)
	}
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, f.Fd(), uintptr(rndReseedCRNG), 0); errno != 0 {
		return fmt.Errorf("ioctl(RNDRESEEDCRNG): %w", errno)
	}
	return nil
}

// writeInPlace truncates and writes without replacing the inode so any bind
// mount over /proc/sys/kernel/random/boot_id stays attached.
func writeInPlace(path, content string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_TRUNC, 0644)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	_, err = f.WriteString(content)
	return err
}

func handleExec(req request) response {
	timeout := 120 * time.Second
	if req.TimeoutSec > 0 {
		timeout = time.Duration(req.TimeoutSec) * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	start := time.Now()
	cmd := exec.CommandContext(ctx, "bash", "-c", req.Cmd)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	dur := time.Since(start)

	exitCode := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			exitCode = -1
		}
	}
	return response{
		OK:         err == nil,
		Error:      errString(err),
		ExitCode:   exitCode,
		Stdout:     stdout.String(),
		Stderr:     stderr.String(),
		DurationMS: dur.Milliseconds(),
	}
}

func handleDirtyMem(sizeMiB int) response {
	if sizeMiB <= 0 {
		return response{OK: true}
	}
	buf := make([]byte, sizeMiB*1024*1024)
	pages := 0
	for off := 0; off < len(buf); off += 4096 {
		buf[off] = byte((off/4096)%251 + 1)
		pages++
	}
	dirtyMu.Lock()
	dirtyBuffers = append(dirtyBuffers, buf)
	dirtyMu.Unlock()
	return response{
		OK:         true,
		DirtyPages: pages,
		DirtyBytes: int64(len(buf)),
	}
}

func handlePrepSnapshot() response {
	_ = os.Remove("/var/lib/systemd/random-seed")
	unix.Sync()
	return response{OK: true}
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
