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

	"github.com/samueltorres/boxe/internal/sandboxcli"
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
		{"explain", "-f", examples, "-n", "default", "-l", "boxe.dev/profile=coding", "GET", "https://example.com/"},
		{"explain", "-f", examples, "TLS", "example.com"},
	} {
		var out, errOut bytes.Buffer
		code := run(args, strings.NewReader(""), &out, &errOut, factory)
		t.Logf("%v: exit %d", args[0], code)
		if code == 2 {
			t.Errorf("%v: usage error %s", args, errOut.String())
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
}
