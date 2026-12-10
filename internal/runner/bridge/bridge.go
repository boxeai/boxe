// Package bridge serves the per-Sandbox guest.sock Unix domain socket bound
// into an Anchor Pod's emptyDir volume, proxying ONLY that Sandbox's /ready,
// /logs, /exec, and /shutdown operations to its Firecracker VM's AF_VSOCK
// guest-agent.
package bridge

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/boxeai/boxe/internal/runner/firecracker"
	"github.com/boxeai/boxe/internal/runner/guestproto"
)

// DialFunc opens a fresh stream to one Sandbox VM's guest-agent (in production,
// firecracker.DialVsock to that VM's chroot v.sock).
type DialFunc func(ctx context.Context) (net.Conn, error)

// Server exposes a strictly scoped guest.sock for one Sandbox VM.
type Server struct {
	sockPath   string
	dialGuest  DialFunc
	onShutdown func(context.Context) error
	isDead     func() bool

	ln  net.Listener
	srv *http.Server

	closeOnce sync.Once
}

// Options configures a per-Sandbox guest.sock bridge.
type Options struct {
	SockPath   string
	UID        int
	GID        int
	DialGuest  DialFunc
	OnShutdown func(context.Context) error
	IsDead     func() bool
}

// Start binds opts.SockPath (0660, owned by UID:GID when non-zero) and starts
// serving the 4 allowlisted Anchor Pod routes.
func Start(opts Options) (*Server, error) {
	if opts.SockPath == "" || opts.DialGuest == nil {
		return nil, errors.New("bridge requires SockPath and DialGuest")
	}
	sockDir := filepath.Dir(opts.SockPath)
	if err := os.MkdirAll(sockDir, 0o755); err != nil {
		return nil, fmt.Errorf("mkdir sock dir: %w", err)
	}
	_ = os.Remove(opts.SockPath)

	listenPath := opts.SockPath
	var linkDir string
	if len(listenPath) >= 100 {
		// Linux AF_UNIX sun_path is capped at 108 bytes; bind through a short
		// parent-directory symlink pointing at sockDir so the socket inode is
		// created directly at opts.SockPath.
		tmpDir, terr := os.MkdirTemp("/tmp", "bx-")
		if terr != nil {
			return nil, fmt.Errorf("mktemp short sock dir: %w", terr)
		}
		link := filepath.Join(tmpDir, "d")
		if serr := os.Symlink(sockDir, link); serr != nil {
			_ = os.RemoveAll(tmpDir)
			return nil, fmt.Errorf("symlink short sock dir: %w", serr)
		}
		linkDir = tmpDir
		listenPath = filepath.Join(link, filepath.Base(opts.SockPath))
	}

	ln, err := net.Listen("unix", listenPath)
	if linkDir != "" {
		_ = os.RemoveAll(linkDir)
	}
	if err != nil {
		return nil, fmt.Errorf("listen %s: %w", opts.SockPath, err)
	}
	// Verify the created path is a Unix socket (not a symlink) before chmod/chown.
	if fi, serr := os.Lstat(opts.SockPath); serr != nil || fi.Mode()&os.ModeSocket == 0 {
		_ = ln.Close()
		return nil, fmt.Errorf("sock path %s is not a socket: %w", opts.SockPath, serr)
	}
	if err := os.Chmod(opts.SockPath, 0o660); err != nil {
		_ = ln.Close()
		return nil, fmt.Errorf("chmod %s: %w", opts.SockPath, err)
	}
	if opts.UID > 0 || opts.GID > 0 {
		if err := os.Chown(opts.SockPath, opts.UID, opts.GID); err != nil {
			_ = ln.Close()
			return nil, fmt.Errorf("chown %s: %w", opts.SockPath, err)
		}
	}

	s := &Server{
		sockPath:   opts.SockPath,
		dialGuest:  opts.DialGuest,
		onShutdown: opts.OnShutdown,
		isDead:     opts.IsDead,
		ln:         ln,
	}

	mux := http.NewServeMux()
	// Strict allowlist: ONLY /ready, /logs, /exec, /shutdown for this VM.
	// /start, /ping, /fixup, and all other paths return 404 Not Found.
	mux.HandleFunc("GET /ready", s.handleReady)
	mux.HandleFunc("GET /logs", s.handleLogs)
	mux.HandleFunc("POST /exec", s.handleExec)
	mux.HandleFunc("POST /shutdown", s.handleShutdown)

	s.srv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() { _ = s.srv.Serve(ln) }()
	return s, nil
}

// Close stops the listener and removes guest.sock.
func (s *Server) Close() {
	if s == nil {
		return
	}
	s.closeOnce.Do(func() {
		if s.srv != nil {
			_ = s.srv.Close()
		}
		if s.ln != nil {
			_ = s.ln.Close()
		}
		_ = os.Remove(s.sockPath)
	})
}

func (s *Server) guestHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return s.dialGuest(ctx)
			},
			DisableKeepAlives: true,
		},
	}
}

func (s *Server) handleReady(w http.ResponseWriter, r *http.Request) {
	if s.isDead != nil && s.isDead() {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusGone)
		_ = json.NewEncoder(w).Encode(guestproto.ReadyStatus{Exited: true, ExitCode: 1, Reason: "vm exited"})
		return
	}
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, "http://vsock/ready", nil)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	resp, err := s.guestHTTPClient(3 * time.Second).Do(req)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(guestproto.ReadyStatus{Ready: false, Reason: "guest agent starting"})
		return
	}
	defer func() { _ = resp.Body.Close() }()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, io.LimitReader(resp.Body, 16*1024))
}

func (s *Server) handleLogs(w http.ResponseWriter, r *http.Request) {
	if s.isDead != nil && s.isDead() {
		http.Error(w, "vm exited", http.StatusGone)
		return
	}
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, "http://vsock/logs", nil)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	resp, err := s.guestHTTPClient(0).Do(req)
	if err != nil {
		http.Error(w, "guest logs unavailable", http.StatusServiceUnavailable)
		return
	}
	defer func() { _ = resp.Body.Close() }()
	flusher, _ := w.(http.Flusher)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(resp.StatusCode)
	buf := make([]byte, 4096)
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				return
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
		if rerr != nil {
			return
		}
	}
}

func (s *Server) handleExec(w http.ResponseWriter, r *http.Request) {
	if !strings.EqualFold(r.Header.Get("Upgrade"), guestproto.ExecUpgradeHeader) {
		http.Error(w, "missing Upgrade: "+guestproto.ExecUpgradeHeader, http.StatusUpgradeRequired)
		return
	}
	if s.isDead != nil && s.isDead() {
		http.Error(w, "vm exited", http.StatusGone)
		return
	}

	guestConn, err := s.dialGuest(r.Context())
	if err != nil {
		http.Error(w, "dial guest-agent failed: "+err.Error(), http.StatusServiceUnavailable)
		return
	}
	defer func() { _ = guestConn.Close() }()

	_, err = fmt.Fprintf(guestConn, "POST /exec HTTP/1.1\r\nHost: vsock\r\nConnection: Upgrade\r\nUpgrade: %s\r\n\r\n", guestproto.ExecUpgradeHeader)
	if err != nil {
		http.Error(w, "write guest upgrade: "+err.Error(), http.StatusBadGateway)
		return
	}
	gbr := bufio.NewReader(guestConn)
	gresp, err := http.ReadResponse(gbr, &http.Request{Method: http.MethodPost})
	if err != nil {
		http.Error(w, "read guest upgrade: "+err.Error(), http.StatusBadGateway)
		return
	}
	if gresp.StatusCode != http.StatusSwitchingProtocols {
		_ = gresp.Body.Close()
		http.Error(w, fmt.Sprintf("guest-agent refused exec (HTTP %d)", gresp.StatusCode), http.StatusBadGateway)
		return
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijack unsupported", http.StatusInternalServerError)
		return
	}
	clientConn, cbrw, err := hj.Hijack()
	if err != nil {
		return
	}
	defer func() { _ = clientConn.Close() }()

	_, _ = fmt.Fprintf(clientConn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: %s\r\n\r\n", guestproto.ExecUpgradeHeader)

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(guestConn, cbrw)
		if cw, ok := guestConn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(clientConn, gbr)
		if cw, ok := clientConn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		// Unblock clientConn -> guestConn if the client never closes its write half.
		_ = clientConn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	}()
	wg.Wait()
}

func (s *Server) handleShutdown(w http.ResponseWriter, r *http.Request) {
	if s.onShutdown != nil {
		if err := s.onShutdown(r.Context()); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	}
	w.WriteHeader(http.StatusOK)
}

// VsockDialer returns a DialFunc targeting Firecracker's hybrid vsock UDS.
func VsockDialer(udsPath string) DialFunc {
	return func(ctx context.Context) (net.Conn, error) {
		return firecracker.DialVsock(ctx, udsPath, guestproto.GuestAgentPort)
	}
}
