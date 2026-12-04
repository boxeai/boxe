//go:build e2e

// The Lima VM the suites run against: $VM (default boxe), as hack/env.sh
// resolves it. Every VM holds a kind cluster named boxe whose context is
// kind-boxe; a VM other than boxe keeps it in its own kubeconfig, so every
// kubectl the suites run must see that VM's KUBECONFIG, and every docker that
// VM's DOCKER_HOST. TestMain puts the VM's KUBECONFIG and VM into the test
// process's environment before any test runs (so `VM=boxe2 go test` works
// without make); DOCKER_HOST stays out of it and comes from vmEnv, where a
// test asks for the VM's Docker.

package e2e

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestMain(m *testing.M) {
	vars, err := vmExports()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	for _, kv := range vars {
		k, v, _ := strings.Cut(kv, "=")
		if k == "KUBECONFIG" || k == "VM" {
			os.Setenv(k, v)
		}
	}
	for _, seed := range []func() error{e2eSeedGrants, e2eSeedDNS} {
		if err := seed(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
	os.Exit(m.Run())
}

// vmExports runs hack/env.sh and returns its exports as NAME=value.
func vmExports() ([]string, error) {
	cmd := exec.Command(filepath.Join(root, "hack", "env.sh"))
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("hack/env.sh: %v", err)
	}
	var vars []string
	for _, l := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		kv, ok := strings.CutPrefix(strings.TrimSpace(l), "export ")
		if !ok || !strings.Contains(kv, "=") {
			return nil, fmt.Errorf("hack/env.sh: unexpected line %q", l)
		}
		vars = append(vars, kv)
	}
	return vars, nil
}

// vmEnv is the process environment plus the VM's exports (DOCKER_HOST).
func vmEnv() ([]string, error) {
	vars, err := vmExports()
	if err != nil {
		return nil, err
	}
	return append(os.Environ(), vars...), nil
}
