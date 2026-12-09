package ciliumstatus

import (
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func serve(t *testing.T, status int, body string) (socket string, calls *int) {
	t.Helper()
	dir, err := os.MkdirTemp("", "cs")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket = filepath.Join(dir, "c.sock")
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n++
		if r.URL.Path != "/v1/healthz" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return socket, &n
}

func TestHostRouting(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		status     int
		want, err  string
	}{
		{"legacy", `{"host-routing":{"mode":"Legacy"},"cilium":{"state":"Ok"}}`, 200, "Legacy", ""},
		{"bpf", `{"host-routing":{"mode":"BPF"}}`, 200, "BPF", ""},
		{"routing legacy", `{"routing":{"inter-host-routing-mode":"Tunnel","intra-host-routing-mode":"Legacy","tunnel-protocol":"vxlan"}}`, 200, "Legacy", ""},
		{"routing bpf", `{"routing":{"inter-host-routing-mode":"Native","intra-host-routing-mode":"BPF"}}`, 200, "BPF", ""},
		{"routing without the mode", `{"routing":{"inter-host-routing-mode":"Tunnel"}}`, 200, "", "names no host-routing mode"},
		{"no mode", `{"cilium":{"state":"Ok"}}`, 200, "", "names no host-routing mode"},
		{"not json", `nope`, 200, "", "decoding"},
		{"error status", `{"host-routing":{"mode":"Legacy"}}`, 500, "", "HTTP 500"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			socket, _ := serve(t, tc.status, tc.body)
			got, err := HostRouting(context.Background(), socket)
			if got != tc.want || (err == nil) != (tc.err == "") || (err != nil && !strings.Contains(err.Error(), tc.err)) {
				t.Fatalf("got %q, %v; want %q, error %q", got, err, tc.want, tc.err)
			}
		})
	}
	t.Run("no agent", func(t *testing.T) {
		if got, err := HostRouting(context.Background(), filepath.Join(t.TempDir(), "none.sock")); err == nil {
			t.Fatalf("got %q from a missing socket", got)
		}
	})
}

func TestCached(t *testing.T) {
	socket, calls := serve(t, 200, `{"host-routing":{"mode":"Legacy"}}`)
	f := Cached(socket, time.Hour, time.Second)
	for range 3 {
		if m, err := f(); m != Legacy || err != nil {
			t.Fatalf("%q %v", m, err)
		}
	}
	if *calls != 1 {
		t.Fatalf("%d calls within the ttl, want 1", *calls)
	}
	g := Cached(socket, 0, time.Second)
	_, _ = g()
	_, _ = g()
	if *calls != 3 {
		t.Fatalf("%d calls, want one per call without a ttl", *calls)
	}
}
