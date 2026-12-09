//go:build e2e

package e2e

import (
	"bytes"
	"fmt"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

const (
	ctx     = "kind-boxe"
	node    = "boxe-worker"
	other   = "boxe-control-plane"
	apiSvc  = "10.96.0.1"
	dnsSvc  = "10.96.0.10"
	agentNS = "boxe-system"
)

var root = func() string {
	_, f, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(f), "..", "..")
}()

func dockerEnv(t *testing.T) []string {
	t.Helper()
	e, err := vmEnv()
	if err != nil {
		t.Fatal(err)
	}
	return e
}

type env struct {
	t   *testing.T
	env []string
}

func (e *env) run(stdin []byte, name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	cmd.Env = e.env
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (e *env) must(stdin []byte, name string, args ...string) string {
	e.t.Helper()
	out, err := e.run(stdin, name, args...)
	if err != nil {
		e.t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
	}
	return out
}

func (e *env) kubectl(args ...string) (string, error) {
	return e.run(nil, "kubectl", append([]string{"--context", ctx}, args...)...)
}

func (e *env) mustKubectl(args ...string) string {
	e.t.Helper()
	return e.must(nil, "kubectl", append([]string{"--context", ctx}, args...)...)
}

func (e *env) onNode(n string, script string) (string, error) {
	return e.run(nil, "docker", "exec", n, "sh", "-c", script)
}

func (e *env) mustOnNode(n string, script string) string {
	e.t.Helper()
	return e.must(nil, "docker", "exec", n, "sh", "-c", script)
}

func (e *env) jsonpath(kind, name, namespace, path string) string {
	args := []string{"get", kind, name, "-o", "jsonpath=" + path}
	if namespace != "" {
		args = append([]string{"-n", namespace}, args...)
	}
	out, _ := e.kubectl(args...)
	return strings.TrimSpace(out)
}

func eventually(t *testing.T, what string, timeout time.Duration, f func() (bool, string)) string {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var last string
	for time.Now().Before(deadline) {
		ok, s := f()
		if ok {
			return s
		}
		last = s
		time.Sleep(time.Second)
	}
	t.Fatalf("timed out waiting for %s; last: %s", what, last)
	return ""
}

// waitPodReady waits for a pod to be Ready and logs how long it took.
func (e *env) waitPodReady(namespace, name string, timeout time.Duration) {
	e.t.Helper()
	t := e.t
	start := time.Now()
	deadline := start.Add(timeout)
	var last string
	for time.Now().Before(deadline) {
		out, _ := e.kubectl("-n", namespace, "get", "pod", name, "-o",
			`jsonpath={.status.conditions[?(@.type=="Ready")].status}`)
		if strings.TrimSpace(out) == "True" {
			t.Logf("pod %s/%s Ready after %s", namespace, name, time.Since(start).Round(time.Second))
			return
		}
		last = out
		time.Sleep(time.Second)
	}
	t.Logf("pod %s/%s not Ready after %s; diagnostics follow", namespace, name, timeout)
	uid := e.jsonpath("pod", name, namespace, "{.metadata.uid}")
	nodeName := e.jsonpath("pod", name, namespace, "{.spec.nodeName}")
	diag := []struct {
		what string
		run  func() (string, error)
	}{
		{"conditions and container states", func() (string, error) {
			return e.kubectl("-n", namespace, "get", "pod", name, "-o",
				`jsonpath={range .status.conditions[*]}{.type}={.status} {.lastTransitionTime} {.reason} {.message}{"\n"}{end}{range .status.containerStatuses[*]}{.name}: {.state} restarts={.restartCount}{"\n"}{end}`)
		}},
		{"events", func() (string, error) {
			return e.kubectl("-n", namespace, "get", "events", "--field-selector", "involvedObject.name="+name,
				"--sort-by=.lastTimestamp", "-o", "wide")
		}},
		{"container log", func() (string, error) {
			return e.kubectl("-n", namespace, "logs", name, "--all-containers", "--timestamps", "--tail=200")
		}},
		{"previous container log", func() (string, error) {
			return e.kubectl("-n", namespace, "logs", name, "--all-containers", "--timestamps", "--tail=100", "--previous")
		}},
	}
	if nodeName != "" {
		diag = append(diag, []struct {
			what string
			run  func() (string, error)
		}{
			{"huge pages on " + nodeName, func() (string, error) {
				return e.onNode(nodeName, "grep -i huge /proc/meminfo; uptime")
			}},
			{"Kata pods on " + nodeName, func() (string, error) {
				return e.kubectl("get", "pods", "-A", "--field-selector", "spec.nodeName="+nodeName, "-o",
					`jsonpath={range .items[?(@.spec.runtimeClassName)]}{.metadata.namespace}/{.metadata.name} {.status.phase} mem={.spec.containers[*].resources.limits.memory}{"\n"}{end}`)
			}},
			{"containerd log for the pod", func() (string, error) {
				return e.onNode(nodeName, fmt.Sprintf("journalctl -u containerd --since '-%ds' --no-pager | grep -e %q -e %q | tail -n 80",
					int(timeout.Seconds())+120, uid, name))
			}},
		}...)
	}
	for _, d := range diag {
		out, err := d.run()
		t.Logf("--- %s/%s %s (err %v):\n%s", namespace, name, d.what, err, out)
	}
	t.Fatalf("timed out waiting for pod %s/%s Ready; last: %s", namespace, name, last)
}
