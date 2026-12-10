package bridge

import (
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestBridgeStrictRouteAllowlist(t *testing.T) {
	// Keep unix socket paths short (<104 bytes on macOS).
	tmpDir, err := os.MkdirTemp("/tmp", "boxe-br-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(tmpDir) })

	guestSock := filepath.Join(tmpDir, "vsock.sock")
	gln, err := net.Listen("unix", guestSock)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = gln.Close() }()

	gmux := http.NewServeMux()
	gmux.HandleFunc("GET /ready", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"ready":true}`)
	})
	gmux.HandleFunc("POST /start", func(w http.ResponseWriter, _ *http.Request) {
		t.Error("guest-agent /start must never be reachable through guest.sock")
		w.WriteHeader(http.StatusOK)
	})
	gsrv := &http.Server{Handler: gmux, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = gsrv.Serve(gln) }()
	defer func() { _ = gsrv.Close() }()

	anchorSock := filepath.Join(tmpDir, "guest.sock")
	b, err := Start(Options{
		SockPath: anchorSock,
		DialGuest: func(ctx context.Context) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", guestSock)
		},
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer b.Close()

	client := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", anchorSock)
			},
		},
	}

	// Allowed: GET /ready
	resp, err := client.Get("http://unix/ready")
	if err != nil {
		t.Fatalf("GET /ready: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /ready status = %d, want 200", resp.StatusCode)
	}

	// Denied: POST /start must return 404 (not proxied to guest-agent).
	resp2, err := client.Post("http://unix/start", "application/json", nil)
	if err != nil {
		t.Fatalf("POST /start: %v", err)
	}
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusNotFound {
		t.Fatalf("POST /start status = %d, want 404", resp2.StatusCode)
	}
}
