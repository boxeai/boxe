//go:build linux

package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/boxeai/boxe/internal/runner/guestproto"
)

const (
	guestBundleDir  = "/run/boxe/bundle"
	guestRootfsDir  = "/run/boxe/bundle/rootfs"
	guestContainer  = "main"
	guestLogRingMax = 256 * 1024
)

type vsockListener struct {
	fd int
}

func listenVsock(port uint32) (*vsockListener, error) {
	fd, err := unix.Socket(unix.AF_VSOCK, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("socket AF_VSOCK: %w", err)
	}
	if err := unix.Bind(fd, &unix.SockaddrVM{CID: unix.VMADDR_CID_ANY, Port: port}); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("bind AF_VSOCK port %d: %w", port, err)
	}
	if err := unix.Listen(fd, 64); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("listen AF_VSOCK port %d: %w", port, err)
	}
	return &vsockListener{fd: fd}, nil
}

type vsockAddr string

func (a vsockAddr) Network() string { return "vsock" }
func (a vsockAddr) String() string  { return string(a) }

type vsockConn struct {
	*os.File
}

func (c *vsockConn) LocalAddr() net.Addr  { return vsockAddr("vsock:local") }
func (c *vsockConn) RemoteAddr() net.Addr { return vsockAddr("vsock:peer") }

func (l *vsockListener) Accept() (net.Conn, error) {
	nfd, _, err := unix.Accept(l.fd)
	if err != nil {
		return nil, err
	}
	unix.CloseOnExec(nfd)
	_ = unix.SetNonblock(nfd, true)
	return &vsockConn{File: os.NewFile(uintptr(nfd), "vsock-conn")}, nil
}

func (l *vsockListener) Close() error { return unix.Close(l.fd) }
func (l *vsockListener) Addr() net.Addr {
	return &net.UnixAddr{Name: "vsock", Net: "unix"}
}

type logHub struct {
	mu     sync.Mutex
	ring   []byte
	subs   map[chan []byte]struct{}
	closed bool
}

func newLogHub() *logHub {
	return &logHub{subs: make(map[chan []byte]struct{})}
}

func (h *logHub) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	cp := append([]byte(nil), p...)
	h.mu.Lock()
	h.ring = append(h.ring, cp...)
	if len(h.ring) > guestLogRingMax {
		h.ring = h.ring[len(h.ring)-guestLogRingMax:]
	}
	for ch := range h.subs {
		select {
		case ch <- cp:
		default:
		}
	}
	h.mu.Unlock()
	return len(p), nil
}

func (h *logHub) Close() {
	h.mu.Lock()
	if !h.closed {
		h.closed = true
		for ch := range h.subs {
			close(ch)
			delete(h.subs, ch)
		}
	}
	h.mu.Unlock()
}

func (h *logHub) Subscribe() (snapshot []byte, ch chan []byte, closed bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	snapshot = append([]byte(nil), h.ring...)
	if h.closed {
		return snapshot, nil, true
	}
	ch = make(chan []byte, 64)
	h.subs[ch] = struct{}{}
	return snapshot, ch, false
}

func (h *logHub) Unsubscribe(ch chan []byte) {
	if ch == nil {
		return
	}
	h.mu.Lock()
	if _, ok := h.subs[ch]; ok {
		delete(h.subs, ch)
		close(ch)
	}
	h.mu.Unlock()
}

type guestAgentServer struct {
	log *slog.Logger

	mu       sync.Mutex
	started  bool
	ready    bool
	exited   bool
	exitCode int
	reason   string
	logs     *logHub
}

func runGuestAgent(ctx context.Context, args []string, log *slog.Logger) error {
	fs := flag.NewFlagSet("guest-agent", flag.ContinueOnError)
	port := fs.Uint("port", guestproto.GuestAgentPort, "AF_VSOCK port to listen on")
	if err := fs.Parse(args); err != nil {
		return usageError(err.Error() + "\n")
	}

	ln, err := listenVsock(uint32(*port))
	if err != nil {
		return err
	}
	defer func() { _ = ln.Close() }()

	ag := &guestAgentServer{
		log:  log,
		logs: newLogHub(),
	}
	initGuestIdentityFiles()

	mux := http.NewServeMux()
	mux.HandleFunc("GET /ping", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	})
	mux.HandleFunc("POST /start", ag.handleStart)
	mux.HandleFunc("POST /fixup", ag.handleFixup)
	mux.HandleFunc("GET /ready", ag.handleReady)
	mux.HandleFunc("GET /logs", ag.handleLogs)
	mux.HandleFunc("POST /exec", ag.handleExec)

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
	log.Info("boxe-guest-agent listening", "vsock_port", *port)
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func (a *guestAgentServer) handleStart(w http.ResponseWriter, r *http.Request) {
	var req guestproto.StartRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		http.Error(w, "decode start request: "+err.Error(), http.StatusBadRequest)
		return
	}

	a.mu.Lock()
	if a.started {
		a.mu.Unlock()
		w.WriteHeader(http.StatusOK)
		return
	}
	a.started = true
	a.reason = "starting"
	a.mu.Unlock()

	if err := a.startWorkload(req); err != nil {
		a.mu.Lock()
		a.exited = true
		a.exitCode = 1
		a.reason = err.Error()
		a.mu.Unlock()
		a.logs.Close()
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (a *guestAgentServer) startWorkload(req guestproto.StartRequest) error {
	if req.Hostname != "" {
		_ = unix.Sethostname([]byte(req.Hostname))
	}
	if err := os.MkdirAll(guestRootfsDir, 0o755); err != nil {
		return fmt.Errorf("mkdir rootfs: %w", err)
	}
	// Mount /dev/vdb (workload OCI ext4) onto guestRootfsDir if not already mounted.
	if err := exec.Command("mountpoint", "-q", guestRootfsDir).Run(); err != nil {
		if out, merr := exec.Command("mount", "/dev/vdb", guestRootfsDir).CombinedOutput(); merr != nil {
			return fmt.Errorf("mount /dev/vdb: %w: %s", merr, strings.TrimSpace(string(out)))
		}
	}
	// Optional ephemeral ClassDisk on /dev/vdc.
	if req.DiskMountPath != "" {
		if _, err := os.Stat("/dev/vdc"); err == nil {
			if err := exec.Command("blkid", "/dev/vdc").Run(); err != nil {
				if out, ferr := exec.Command("mkfs.ext4", "-q", "-F", "/dev/vdc").CombinedOutput(); ferr != nil {
					return fmt.Errorf("mkfs.ext4 /dev/vdc: %w: %s", ferr, strings.TrimSpace(string(out)))
				}
			}
			target := filepath.Join(guestRootfsDir, strings.TrimPrefix(req.DiskMountPath, "/"))
			if err := os.MkdirAll(target, 0o755); err != nil {
				return fmt.Errorf("mkdir disk mount %s: %w", target, err)
			}
			if out, merr := exec.Command("mount", "/dev/vdc", target).CombinedOutput(); merr != nil {
				return fmt.Errorf("mount /dev/vdc -> %s: %w: %s", target, merr, strings.TrimSpace(string(out)))
			}
		}
	}

	if req.CABundlePEM != "" {
		trustDir := filepath.Join(guestRootfsDir, "etc", "boxe", "trust")
		if err := os.MkdirAll(trustDir, 0o755); err != nil {
			return fmt.Errorf("mkdir guest trust dir: %w", err)
		}
		if err := os.WriteFile(filepath.Join(trustDir, "ca-bundle.pem"), []byte(req.CABundlePEM), 0o644); err != nil {
			return fmt.Errorf("write guest ca-bundle.pem: %w", err)
		}
	}

	specBytes, err := buildOCISpec(req, guestRootfsDir)
	if err != nil {
		return fmt.Errorf("build OCI spec: %w", err)
	}
	if err := os.WriteFile(filepath.Join(guestBundleDir, "config.json"), specBytes, 0o600); err != nil {
		return fmt.Errorf("write config.json: %w", err)
	}

	cmd := exec.Command("runc", "run", "--bundle", guestBundleDir, guestContainer)
	cmd.Stdout = a.logs
	cmd.Stderr = a.logs
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("runc run: %w", err)
	}

	go func() {
		waitErr := cmd.Wait()
		code := 0
		if waitErr != nil {
			var ee *exec.ExitError
			if errors.As(waitErr, &ee) {
				code = ee.ExitCode()
			} else {
				code = 1
			}
		}
		a.mu.Lock()
		a.exited = true
		a.exitCode = code
		a.ready = false
		a.reason = fmt.Sprintf("container exited (%d)", code)
		a.mu.Unlock()
		a.logs.Close()
		a.log.Info("workload container exited", "exit_code", code)
	}()

	go a.monitorReadiness(req.ReadyCommand)
	return nil
}

func (a *guestAgentServer) monitorReadiness(readyCmd []string) {
	// Wait briefly for runc container state to become running.
	for i := 0; i < 100; i++ {
		a.mu.Lock()
		exited := a.exited
		a.mu.Unlock()
		if exited {
			return
		}
		out, err := exec.Command("runc", "state", guestContainer).Output()
		if err == nil && strings.Contains(string(out), `"status": "running"`) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}

	if len(readyCmd) == 0 {
		a.mu.Lock()
		if !a.exited {
			a.ready = true
			a.reason = "running"
		}
		a.mu.Unlock()
		return
	}

	for {
		a.mu.Lock()
		exited := a.exited
		a.mu.Unlock()
		if exited {
			return
		}
		args := append([]string{"exec", guestContainer}, readyCmd...)
		if err := exec.Command("runc", args...).Run(); err == nil {
			a.mu.Lock()
			if !a.exited {
				a.ready = true
				a.reason = "ready"
			}
			a.mu.Unlock()
			return
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func (a *guestAgentServer) handleReady(w http.ResponseWriter, _ *http.Request) {
	a.mu.Lock()
	st := guestproto.ReadyStatus{
		Ready:    a.ready,
		Exited:   a.exited,
		ExitCode: a.exitCode,
		Reason:   a.reason,
	}
	a.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	switch {
	case st.Exited:
		w.WriteHeader(http.StatusGone)
	case st.Ready:
		w.WriteHeader(http.StatusOK)
	default:
		w.WriteHeader(http.StatusServiceUnavailable)
	}
	_ = json.NewEncoder(w).Encode(st)
}

func (a *guestAgentServer) handleLogs(w http.ResponseWriter, r *http.Request) {
	snap, ch, closed := a.logs.Subscribe()
	defer a.logs.Unsubscribe(ch)

	flusher, _ := w.(http.Flusher)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if len(snap) > 0 {
		_, _ = w.Write(snap)
		if flusher != nil {
			flusher.Flush()
		}
	}
	if closed {
		return
	}
	for {
		select {
		case <-r.Context().Done():
			return
		case chunk, ok := <-ch:
			if !ok {
				return
			}
			if _, err := w.Write(chunk); err != nil {
				return
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
	}
}

func (a *guestAgentServer) handleExec(w http.ResponseWriter, r *http.Request) {
	if !strings.EqualFold(r.Header.Get("Upgrade"), guestproto.ExecUpgradeHeader) {
		http.Error(w, "missing Upgrade: "+guestproto.ExecUpgradeHeader, http.StatusUpgradeRequired)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijack unsupported", http.StatusInternalServerError)
		return
	}
	conn, brw, err := hj.Hijack()
	if err != nil {
		return
	}
	defer func() { _ = conn.Close() }()

	_, _ = fmt.Fprintf(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: %s\r\n\r\n", guestproto.ExecUpgradeHeader)

	line, err := brw.ReadBytes('\n')
	if err != nil {
		return
	}
	var start guestproto.ExecStart
	if err := json.Unmarshal(line, &start); err != nil || len(start.Command) == 0 {
		_ = guestproto.WriteFrame(conn, guestproto.ExecFrame{Type: "error", Message: "invalid exec start"})
		return
	}

	runcArgs := append([]string{"exec", guestContainer}, start.Command...)
	cmd := exec.Command("runc", runcArgs...)
	stdinPipe, err := cmd.StdinPipe()
	if err != nil {
		_ = guestproto.WriteFrame(conn, guestproto.ExecFrame{Type: "error", Message: err.Error()})
		return
	}
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		_ = guestproto.WriteFrame(conn, guestproto.ExecFrame{Type: "error", Message: err.Error()})
		return
	}
	stderrPipe, err := cmd.StderrPipe()
	if err != nil {
		_ = guestproto.WriteFrame(conn, guestproto.ExecFrame{Type: "error", Message: err.Error()})
		return
	}
	if err := cmd.Start(); err != nil {
		_ = guestproto.WriteFrame(conn, guestproto.ExecFrame{Type: "error", Message: err.Error()})
		return
	}

	var writeMu sync.Mutex
	send := func(f guestproto.ExecFrame) {
		writeMu.Lock()
		_ = guestproto.WriteFrame(conn, f)
		writeMu.Unlock()
	}

	// Pump stdin frames from client -> process stdin.
	go func() {
		defer func() { _ = stdinPipe.Close() }()
		br := bufio.NewReader(brw)
		for {
			f, rerr := guestproto.ReadFrame(br)
			if rerr != nil {
				return
			}
			switch f.Type {
			case "stdin":
				if b, derr := f.DecodeData(); derr == nil && len(b) > 0 {
					if _, werr := stdinPipe.Write(b); werr != nil {
						return
					}
				}
			case "eof":
				return
			}
		}
	}()

	var wg sync.WaitGroup
	pumpOut := func(kind string, src io.Reader) {
		defer wg.Done()
		buf := make([]byte, 16*1024)
		for {
			n, rerr := src.Read(buf)
			if n > 0 {
				send(guestproto.DataFrame(kind, buf[:n]))
			}
			if rerr != nil {
				return
			}
		}
	}
	wg.Add(2)
	go pumpOut("stdout", stdoutPipe)
	go pumpOut("stderr", stderrPipe)
	wg.Wait()

	waitErr := cmd.Wait()
	code := 0
	if waitErr != nil {
		var ee *exec.ExitError
		if errors.As(waitErr, &ee) {
			if ws, ok := ee.Sys().(syscall.WaitStatus); ok {
				code = ws.ExitStatus()
			} else {
				code = ee.ExitCode()
			}
		} else {
			code = 1
		}
	}
	send(guestproto.ExecFrame{Type: "exit", ExitCode: code})
}

const (
	ioctlRNDADDENTROPY = 0x40085203
	ioctlRNDRESEEDCRNG = 0x5207
)

func (a *guestAgentServer) handleFixup(w http.ResponseWriter, r *http.Request) {
	var req guestproto.FixupRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		http.Error(w, "decode fixup request: "+err.Error(), http.StatusBadRequest)
		return
	}
	if len(req.EntropySeed) > 0 {
		if err := reseedKernelEntropy(req.EntropySeed); err != nil {
			http.Error(w, "reseed entropy: "+err.Error(), http.StatusInternalServerError)
			return
		}
	}
	if req.UnixNano > 0 {
		ts := unix.NsecToTimespec(req.UnixNano)
		if err := unix.ClockSettime(unix.CLOCK_REALTIME, &ts); err != nil {
			a.log.Warn("clock_settime failed", "err", err)
		}
	}
	if req.BootID != "" {
		const bootIDFile = "/run/boxe/boot_id"
		_ = os.MkdirAll("/run/boxe", 0o755)
		_ = os.WriteFile(bootIDFile, []byte(req.BootID+"\n"), 0o644)
		bindBootIDInContainer(bootIDFile)
	}
	if req.MachineID != "" {
		const machIDFile = "/run/boxe/machine-id"
		_ = os.MkdirAll("/run/boxe", 0o755)
		_ = os.WriteFile(machIDFile, []byte(req.MachineID+"\n"), 0o644)
		_ = os.WriteFile("/etc/machine-id", []byte(req.MachineID+"\n"), 0o644)
	}
	if req.Hostname != "" {
		_ = unix.Sethostname([]byte(req.Hostname))
	}
	// Flush eth0 neighbor table and restore the constant gateway ARP entry.
	_ = exec.Command("ip", "neigh", "flush", "dev", "eth0").Run()
	_ = exec.Command("ip", "neigh", "replace", "10.200.0.1", "lladdr", "02:fc:00:00:00:01", "nud", "permanent", "dev", "eth0").Run()

	w.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(w, `{"ok":true}`)
}

func reseedKernelEntropy(seed []byte) error {
	f, err := os.OpenFile("/dev/urandom", os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()

	// struct rand_pool_info { int entropy_count; int buf_size; __u8 buf[]; }
	buf := make([]byte, 8+len(seed))
	binary.LittleEndian.PutUint32(buf[0:4], uint32(len(seed)*8))
	binary.LittleEndian.PutUint32(buf[4:8], uint32(len(seed)))
	copy(buf[8:], seed)

	_, _, errno := unix.Syscall(unix.SYS_IOCTL, f.Fd(), ioctlRNDADDENTROPY, uintptr(unsafe.Pointer(&buf[0])))
	if errno != 0 {
		return fmt.Errorf("RNDADDENTROPY: %w", errno)
	}
	_, _, errno = unix.Syscall(unix.SYS_IOCTL, f.Fd(), ioctlRNDRESEEDCRNG, 0)
	if errno != 0 {
		return fmt.Errorf("RNDRESEEDCRNG: %w", errno)
	}
	return nil
}

func initGuestIdentityFiles() {
	_ = os.MkdirAll("/run/boxe", 0o755)
	if cur, err := os.ReadFile("/proc/sys/kernel/random/boot_id"); err == nil && len(cur) > 0 {
		_ = os.WriteFile("/run/boxe/boot_id", cur, 0o644)
	} else {
		_ = os.WriteFile("/run/boxe/boot_id", []byte("00000000-0000-0000-0000-000000000000\n"), 0o644)
	}
	_ = unix.Mount("/run/boxe/boot_id", "/proc/sys/kernel/random/boot_id", "", unix.MS_BIND, "")
	if cur, err := os.ReadFile("/etc/machine-id"); err == nil && len(strings.TrimSpace(string(cur))) > 0 {
		_ = os.WriteFile("/run/boxe/machine-id", cur, 0o644)
	} else {
		_ = os.WriteFile("/run/boxe/machine-id", []byte("00000000000000000000000000000000\n"), 0o644)
	}
}

func bindBootIDInContainer(src string) {
	out, err := exec.Command("runc", "state", guestContainer).Output()
	if err != nil {
		return
	}
	var st struct {
		Pid int `json:"pid"`
	}
	if err := json.Unmarshal(out, &st); err != nil || st.Pid <= 0 {
		return
	}
	data, err := os.ReadFile(src)
	if err != nil {
		return
	}
	ctrPath := fmt.Sprintf("/proc/%d/root/dev/shm/.boxe-boot-id", st.Pid)
	if err := os.WriteFile(ctrPath, data, 0o444); err != nil {
		return
	}
	mntFD, err := unix.Open(fmt.Sprintf("/proc/%d/ns/mnt", st.Pid), unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return
	}
	done := make(chan struct{})
	go func() {
		// Lock OS thread and intentionally do NOT unlock: when this goroutine
		// exits, the Go runtime terminates the OS thread so the container's
		// mount namespace never leaks back to guest-agent.
		runtime.LockOSThread()
		defer close(done)
		defer func() { _ = unix.Close(mntFD) }()
		if err := unix.Unshare(unix.CLONE_FS); err != nil {
			return
		}
		if err := unix.Setns(mntFD, unix.CLONE_NEWNS); err != nil {
			return
		}
		_ = unix.Unmount("/proc/sys/kernel/random/boot_id", unix.MNT_DETACH)
		_ = unix.Mount("/dev/shm/.boxe-boot-id", "/proc/sys/kernel/random/boot_id", "", unix.MS_BIND, "")
	}()
	<-done
}
