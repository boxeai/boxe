package main

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/boxeai/boxe/internal/sandboxcli"
)

// TestPolicyCommandsStayOffline: with a kubeconfig in $KUBECONFIG pointing
// at a live API server, the policy commands neither build the sandbox
// commands' client nor send it a single request. A sandbox command, as a
// control, does both.
func TestPolicyCommandsStayOffline(t *testing.T) {
	var requests atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		http.Error(w, `{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"NotFound","code":404}`, http.StatusNotFound)
	}))
	defer srv.Close()
	kc := filepath.Join(t.TempDir(), "kubeconfig")
	cfg := fmt.Sprintf(`apiVersion: v1
kind: Config
clusters: [{name: c, cluster: {server: %q}}]
users: [{name: u, user: {token: t}}]
contexts: [{name: c, context: {cluster: c, user: u, namespace: team}}]
current-context: c
`, srv.URL)
	if err := os.WriteFile(kc, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KUBECONFIG", kc)

	var built atomic.Int64
	factory := func(c sandboxcli.Conn) (*sandboxcli.Clients, error) {
		built.Add(1)
		return sandboxcli.KubeClients(c)
	}
	examples := "../../examples/egress-policies"
	tests, _ := filepath.Glob(filepath.Join(examples, "*.tests.yaml"))
	if len(tests) == 0 {
		t.Fatal("no example tests")
	}
	for _, args := range [][]string{
		{"version"},
		{"help"},
		append([]string{"test"}, tests...),
		{"lint", "-f", examples},
		{"explain", "-f", examples, "-n", "default", "-l", "boxe.ai/profile=coding", "GET", "https://example.com/"},
		{"explain", "-f", examples, "TLS", "example.com"},
		{"advise", "--events", "-"},
	} {
		var out, errOut bytes.Buffer
		code := run(args, strings.NewReader(""), &out, &errOut, factory)
		t.Logf("%v: exit %d", args[0], code)
		if code == 2 {
			t.Errorf("%v: usage error %s", args, errOut.String())
		}
	}
	// Bad flag combinations on cluster-capable commands must also fail before
	// touching the kubeconfig.
	for _, args := range [][]string{
		{"explain", "--sandbox", "x", "-f", examples, "GET", "https://example.com/"},
		{"explain", "--sandbox", "x", "-l", "a=b", "GET", "https://example.com/"},
		{"events", "--decision", "bogus"},
		{"doctor", "extra"},
		{"lint", "--kubeconfig", "x", "-f", examples},
		{"advise", "--events", "-", "--kubeconfig", "x"},
	} {
		var out, errOut bytes.Buffer
		if code := run(args, strings.NewReader(""), &out, &errOut, factory); code != 2 {
			t.Errorf("%v: exit %d, want 2 (%s)", args, code, errOut.String())
		}
	}
	if built.Load() != 0 || requests.Load() != 0 {
		t.Fatalf("policy commands built the cluster client %d times and sent %d requests", built.Load(), requests.Load())
	}

	var out, errOut bytes.Buffer
	if code := run([]string{"sandbox", "get", "x"}, strings.NewReader(""), &out, &errOut, factory); code != sandboxcli.ExitFailed {
		t.Fatalf("sandbox get: exit %d %s", code, errOut.String())
	}
	if built.Load() != 1 || requests.Load() == 0 {
		t.Fatalf("control: sandbox get built %d clients and sent %d requests", built.Load(), requests.Load())
	}
	// explain --sandbox and events reach the cluster as controls.
	reqBefore := requests.Load()
	if code := run([]string{"explain", "--sandbox", "x", "GET", "https://example.com/"}, strings.NewReader(""), &out, &errOut, factory); code != 1 {
		t.Fatalf("explain --sandbox: exit %d %s", code, errOut.String())
	}
	if built.Load() != 2 || requests.Load() <= reqBefore {
		t.Fatalf("control: explain --sandbox built %d clients, requests %d->%d", built.Load(), reqBefore, requests.Load())
	}
	reqBefore = requests.Load()
	if code := run([]string{"events"}, strings.NewReader(""), &out, &errOut, factory); code != 1 {
		t.Fatalf("events: exit %d %s", code, errOut.String())
	}
	if built.Load() != 3 || requests.Load() <= reqBefore {
		t.Fatalf("control: events built %d clients, requests %d->%d", built.Load(), reqBefore, requests.Load())
	}
}
