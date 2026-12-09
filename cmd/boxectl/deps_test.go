package main

import (
	"os/exec"
	"strings"
	"testing"
)

// TestBoxectlDependencies ensures the standalone user CLI never regresses into
// importing server-only enforcement packages, gRPC/protobuf service stubs, or
// Envoy's go-control-plane.
func TestBoxectlDependencies(t *testing.T) {
	out, err := exec.Command("go", "list", "-f", `{{join .Deps "\n"}}`, ".").CombinedOutput()
	if err != nil {
		t.Fatalf("go list ./cmd/boxectl: %v\n%s", err, out)
	}

	forbiddenPrefixes := []string{
		"github.com/boxeai/boxe/api/proto/",
		"github.com/boxeai/boxe/internal/capublish",
		"github.com/boxeai/boxe/internal/certminter",
		"github.com/boxeai/boxe/internal/credprovider",
		"github.com/boxeai/boxe/internal/decisionlog",
		"github.com/boxeai/boxe/internal/dnsrelay",
		"github.com/boxeai/boxe/internal/egress",
		"github.com/boxeai/boxe/internal/freshness",
		"github.com/boxeai/boxe/internal/h2conn",
		"github.com/boxeai/boxe/internal/identity",
		"github.com/boxeai/boxe/internal/localca",
		"github.com/boxeai/boxe/internal/sandboxpod",
		"github.com/boxeai/boxe/internal/sandboxreconcile",
		"github.com/boxeai/boxe/internal/sandboxtoken",
		"github.com/boxeai/boxe/internal/sigv4",
		"github.com/boxeai/boxe/internal/tlsconfig",
		"github.com/envoyproxy/go-control-plane",
		"google.golang.org/grpc",
	}

	var violations []string
	for _, dep := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if dep == "" {
			continue
		}
		for _, bad := range forbiddenPrefixes {
			if dep == bad || strings.HasPrefix(dep, bad+"/") || (strings.HasSuffix(bad, "/") && strings.HasPrefix(dep, bad)) {
				violations = append(violations, dep)
				break
			}
		}
	}
	if len(violations) > 0 {
		t.Fatalf("cmd/boxectl must not depend on server-only packages:\n  %s", strings.Join(violations, "\n  "))
	}
}
