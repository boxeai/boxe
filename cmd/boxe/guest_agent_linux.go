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
		exited := a.exited
		reason := a.reason
		a.mu.Unlock()
		if exited {
			http.Error(w, "workload already exited: "+reason, http.StatusGone)
			return
		}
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
			cleanRel := filepath.Clean("/" + req.DiskMountPath)
			target := filepath.Clean(filepath.Join(guestRootfsDir, strings.TrimPrefix(cleanRel, "/")))
			if target == guestRootfsDir || !strings.HasPrefix(target, guestRootfsDir+"/") {
				return fmt.Errorf("invalid disk mount path %q", req.DiskMountPath)
			}
			if err := os.MkdirAll(target, 0o755); err != nil {
				return fmt.Errorf("mkdir disk mount %s: %w", target, err)
			}
			if out, merr := exec.Command("mount", "/dev/vdc", target).CombinedOutput(); merr != nil {
				return fmt.Errorf("mount /dev/vdc -> %s: %w: %s", target, merr, strings.TrimSpace(string(out)))
			}
		}
	}

	if err := writeGuestTrustBundle(req.CABundlePEM); err != nil {
		return err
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
	running := false
	for i := 0; i < 100; i++ {
		a.mu.Lock()
		exited := a.exited
		a.mu.Unlock()
		if exited {
			return
		}
		out, err := exec.Command("runc", "state", guestContainer).Output()
		if err == nil && strings.Contains(string(out), `"status": "running"`) {
			running = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !running {
		a.log.Warn("runc container did not reach running state within 10s")
		return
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
		probeCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		args := append([]string{"exec", guestContainer}, readyCmd...)
		err := exec.CommandContext(probeCtx, "runc", args...).Run()
		cancel()
		if err == nil {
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

	line, err := guestproto.ReadBoundedLine(brw.Reader, guestproto.MaxFrameBytes)
	if err != nil {
		return
	}
	var start guestproto.ExecStart
	if err := json.Unmarshal(line, &start); err != nil || len(start.Command) == 0 {
		_ = guestproto.WriteFrame(conn, guestproto.ExecFrame{Type: "error", Message: "invalid exec start"})
		return
	}

	execCtx, execCancel := context.WithCancel(context.Background())
	defer execCancel()

	var writeMu sync.Mutex
	send := func(f guestproto.ExecFrame) bool {
		writeMu.Lock()
		werr := guestproto.WriteFrame(conn, f)
		writeMu.Unlock()
		if werr != nil {
			execCancel()
			return false
		}
		return true
	}

	if start.TTY {
		a.handleExecTTY(execCtx, execCancel, brw.Reader, send, start)
		return
	}

	runcArgs := append([]string{"exec", guestContainer}, start.Command...)
	cmd := exec.CommandContext(execCtx, "runc", runcArgs...)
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

	// Pump stdin frames from client -> process stdin.
	go func() {
		defer func() { _ = stdinPipe.Close() }()
		for {
			f, rerr := guestproto.ReadFrame(brw.Reader)
			if rerr != nil {
				if !errors.Is(rerr, io.EOF) {
					execCancel()
				}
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
				if !send(guestproto.DataFrame(kind, buf[:n])) {
					return
				}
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

	send(guestproto.ExecFrame{Type: "exit", ExitCode: commandExitCode(cmd.Wait())})
}

func openLinuxPTY(cols, rows uint16) (ptmx, pts *os.File, err error) {
	ptmx, err = os.OpenFile("/dev/ptmx", os.O_RDWR, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("open /dev/ptmx: %w", err)
	}
	var unlock int32
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, ptmx.Fd(), unix.TIOCSPTLCK, uintptr(unsafe.Pointer(&unlock))); errno != 0 {
		_ = ptmx.Close()
		return nil, nil, fmt.Errorf("TIOCSPTLCK: %w", errno)
	}
	var ptyNum uint32
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, ptmx.Fd(), unix.TIOCGPTN, uintptr(unsafe.Pointer(&ptyNum))); errno != 0 {
		_ = ptmx.Close()
		return nil, nil, fmt.Errorf("TIOCGPTN: %w", errno)
	}
	if cols > 0 || rows > 0 {
		_ = unix.IoctlSetWinsize(int(ptmx.Fd()), unix.TIOCSWINSZ, &unix.Winsize{Row: rows, Col: cols})
	}
	pts, err = os.OpenFile(fmt.Sprintf("/dev/pts/%d", ptyNum), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		_ = ptmx.Close()
		return nil, nil, fmt.Errorf("open /dev/pts/%d: %w", ptyNum, err)
	}
	return ptmx, pts, nil
}

func (a *guestAgentServer) handleExecTTY(execCtx context.Context, execCancel context.CancelFunc, br *bufio.Reader, send func(guestproto.ExecFrame) bool, start guestproto.ExecStart) {
	ptmx, pts, err := openLinuxPTY(start.Cols, start.Rows)
	if err != nil {
		send(guestproto.ExecFrame{Type: "error", Message: err.Error()})
		return
	}
	defer func() { _ = ptmx.Close() }()

	runcArgs := append([]string{"exec", "--tty", guestContainer}, start.Command...)
	cmd := exec.CommandContext(execCtx, "runc", runcArgs...)
	cmd.Stdin = pts
	cmd.Stdout = pts
	cmd.Stderr = pts
	if err := cmd.Start(); err != nil {
		_ = pts.Close()
		send(guestproto.ExecFrame{Type: "error", Message: err.Error()})
		return
	}
	// Close the slave side in the parent immediately so reading ptmx sees EOF/EIO
	// as soon as the container process exits.
	_ = pts.Close()

	// Pump stdin and resize frames from client -> ptmx.
	go func() {
		for {
			f, rerr := guestproto.ReadFrame(br)
			if rerr != nil {
				if !errors.Is(rerr, io.EOF) {
					execCancel()
				}
				return
			}
			switch f.Type {
			case "stdin":
				if b, derr := f.DecodeData(); derr == nil && len(b) > 0 {
					if _, werr := ptmx.Write(b); werr != nil {
						return
					}
				}
			case "resize":
				if f.Cols > 0 || f.Rows > 0 {
					_ = unix.IoctlSetWinsize(int(ptmx.Fd()), unix.TIOCSWINSZ, &unix.Winsize{Row: f.Rows, Col: f.Cols})
				}
			case "eof":
				return
			}
		}
	}()

	buf := make([]byte, 16*1024)
	for {
		n, rerr := ptmx.Read(buf)
		if n > 0 {
			if !send(guestproto.DataFrame("stdout", buf[:n])) {
				break
			}
		}
		if rerr != nil {
			break
		}
	}

	send(guestproto.ExecFrame{Type: "exit", ExitCode: commandExitCode(cmd.Wait())})
}

func commandExitCode(waitErr error) int {
	if waitErr == nil {
		return 0
	}
	var ee *exec.ExitError
	if errors.As(waitErr, &ee) {
		if ws, ok := ee.Sys().(syscall.WaitStatus); ok {
			return ws.ExitStatus()
		}
		return ee.ExitCode()
	}
	return 1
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
			http.Error(w, "clock_settime: "+err.Error(), http.StatusInternalServerError)
			return
		}
	}
	if req.BootID != "" {
		const bootIDFile = "/run/boxe/boot_id"
		if err := os.MkdirAll("/run/boxe", 0o755); err != nil {
			http.Error(w, "mkdir /run/boxe: "+err.Error(), http.StatusInternalServerError)
			return
		}
		if err := os.WriteFile(bootIDFile, []byte(req.BootID+"\n"), 0o644); err != nil {
			http.Error(w, "write boot_id: "+err.Error(), http.StatusInternalServerError)
			return
		}
		if err := bindBootIDInContainer(bootIDFile); err != nil {
			http.Error(w, "bind boot_id in container: "+err.Error(), http.StatusInternalServerError)
			return
		}
	}
	if req.MachineID != "" {
		const machIDFile = "/run/boxe/machine-id"
		if err := os.MkdirAll("/run/boxe", 0o755); err != nil {
			http.Error(w, "mkdir /run/boxe: "+err.Error(), http.StatusInternalServerError)
			return
		}
		if err := os.WriteFile(machIDFile, []byte(req.MachineID+"\n"), 0o644); err != nil {
			http.Error(w, "write /run/boxe/machine-id: "+err.Error(), http.StatusInternalServerError)
			return
		}
		if err := os.WriteFile("/etc/machine-id", []byte(req.MachineID+"\n"), 0o644); err != nil {
			http.Error(w, "write /etc/machine-id: "+err.Error(), http.StatusInternalServerError)
			return
		}
	}
	if req.Hostname != "" {
		if err := unix.Sethostname([]byte(req.Hostname)); err != nil {
			http.Error(w, "sethostname: "+err.Error(), http.StatusInternalServerError)
			return
		}
	}
	if req.CABundlePEM != "" {
		if err := writeGuestTrustBundle(req.CABundlePEM); err != nil {
			http.Error(w, "refresh guest trust bundle: "+err.Error(), http.StatusInternalServerError)
			return
		}
	}
	// Flush eth0 neighbor table and restore the constant gateway ARP entry.
	_ = exec.Command("ip", "neigh", "flush", "dev", "eth0").Run()
	if out, err := exec.Command("ip", "neigh", "replace", "10.200.0.1", "lladdr", "02:fc:00:00:00:01", "nud", "permanent", "dev", "eth0").CombinedOutput(); err != nil {
		http.Error(w, fmt.Sprintf("ip neigh replace: %v: %s", err, strings.TrimSpace(string(out))), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(w, `{"ok":true}`)
}

func writeGuestTrustBundle(caBundlePEM string) error {
	if caBundlePEM == "" {
		return nil
	}
	trustDir := filepath.Join(guestRootfsDir, "etc", "boxe", "trust")
	if err := os.MkdirAll(trustDir, 0o755); err != nil {
		return fmt.Errorf("mkdir guest trust dir: %w", err)
	}
	if err := os.WriteFile(filepath.Join(trustDir, "ca-bundle.pem"), []byte(caBundlePEM), 0o644); err != nil {
		return fmt.Errorf("write guest ca-bundle.pem: %w", err)
	}
	// Also sync standard system CA bundle path so tools that ignore SSL_CERT_FILE
	// (e.g. BusyBox/Alpine wget) trust the MITM CA automatically.
	sysCertsDir := filepath.Join(guestRootfsDir, "etc", "ssl", "certs")
	if err := os.MkdirAll(sysCertsDir, 0o755); err == nil {
		_ = os.WriteFile(filepath.Join(sysCertsDir, "ca-certificates.crt"), []byte(caBundlePEM), 0o644)
	}
	return nil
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

func bindBootIDInContainer(src string) error {
	out, err := exec.Command("runc", "state", guestContainer).Output()
	if err != nil {
		return fmt.Errorf("runc state: %w", err)
	}
	var st struct {
		Pid int `json:"pid"`
	}
	if err := json.Unmarshal(out, &st); err != nil || st.Pid <= 0 {
		return fmt.Errorf("invalid runc state pid=%d: %w", st.Pid, err)
	}
	data, err := os.ReadFile(src)
	if err != nil {
		return fmt.Errorf("read %s: %w", src, err)
	}
	ctrPath := fmt.Sprintf("/proc/%d/root/dev/shm/.boxe-boot-id", st.Pid)
	if err := os.WriteFile(ctrPath, data, 0o444); err != nil {
		return fmt.Errorf("write %s: %w", ctrPath, err)
	}
	mntFD, err := unix.Open(fmt.Sprintf("/proc/%d/ns/mnt", st.Pid), unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open container mntns: %w", err)
	}
	errCh := make(chan error, 1)
	go func() {
		// Lock OS thread and intentionally do NOT unlock: when this goroutine
		// exits, the Go runtime terminates the OS thread so the container's
		// mount namespace never leaks back to guest-agent.
		runtime.LockOSThread()
		defer func() { _ = unix.Close(mntFD) }()
		if uerr := unix.Unshare(unix.CLONE_FS); uerr != nil {
			errCh <- fmt.Errorf("unshare CLONE_FS: %w", uerr)
			return
		}
		if serr := unix.Setns(mntFD, unix.CLONE_NEWNS); serr != nil {
			errCh <- fmt.Errorf("setns CLONE_NEWNS: %w", serr)
			return
		}
		_ = unix.Unmount("/proc/sys/kernel/random/boot_id", unix.MNT_DETACH)
		if merr := unix.Mount("/dev/shm/.boxe-boot-id", "/proc/sys/kernel/random/boot_id", "", unix.MS_BIND, ""); merr != nil {
			errCh <- fmt.Errorf("mount boot_id: %w", merr)
			return
		}
		errCh <- nil
	}()
	return <-errCh
}
