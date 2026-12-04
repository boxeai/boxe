//go:build e2e

// How the e2e suites share one kind cluster, and the fail-closed timings
// they run under.
//
// Suites come in two kinds. A disruptive suite breaks or changes something
// other suites rely on (it blocks the API, kills, restarts, scales or
// re-renders a component, changes a cluster-wide object such as a CRD, an
// admission binding, CoreDNS or a ClusterRole, or counts a gateway-wide
// metric). It runs alone, in file order, as Go runs
// every top-level test that does not call t.Parallel. An isolated suite
// works only in its own namespace and on its own cluster-scoped objects,
// and only reads what others share. It calls parallelSuite at its top, so
// it runs after every disruptive suite has finished, beside the other
// isolated ones (go test -parallel bounds how many).
//
// Every e2e origin's certificate is from one CA the gate installs
// (hack/e2e-upstream-ca.sh; e2eOriginCert), which boxe-egress trusts from
// its start: no suite installs an upstream CA or restarts the gateway for
// one.
//
// Kata guests take their memory from one huge-page pool the VM's nodes
// share (10 GiB on the test VMs, hack/lima-up.sh): each guest uses 1 GiB
// plus its pod's memory limit, and a guest that finds the pool empty fails
// to start. The scheduler does not see that pool, so each isolated suite
// declares the most guest memory it holds at once, and parallelSuite waits
// until that much of the pool is free.
//
// The cluster's timings are deploy/kind/boxe-values.yaml's short ones, or
// the production defaults (make gate GATE_TIMING=production). Suites that
// wait on a timing read the installed one (liveTiming), so either install
// passes.
package e2e

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sync/semaphore"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
)

// kataPool is the share of the Kata memory pool the isolated suites may
// hold at once, measured when the first of them starts: the pool's size
// (the nodes' hugepages-2Mi capacity, one pool the VM's nodes share) less the
// guests already running outside the e2e namespaces (a Sandbox someone left
// on the cluster) and 1 GiB for disruptive suites' guests still shutting
// down. BOXE_E2E_KATA_POOL_MIB sets it instead.
var kataPool = sync.OnceValues(func() (*semaphore.Weighted, int64) {
	if v, err := strconv.ParseInt(os.Getenv("BOXE_E2E_KATA_POOL_MIB"), 10, 64); err == nil && v > 0 {
		return semaphore.NewWeighted(v), v
	}
	pool := int64(10 * 1024)
	if out, err := dlTry("get", "nodes", "-l", "boxe.dev/sandbox-node=true", "-o", `jsonpath={.items[0].status.capacity.hugepages-2Mi}`); err == nil {
		if q, err := resource.ParseQuantity(strings.TrimSpace(out)); err == nil && q.Value() > 0 {
			pool = q.Value() >> 20
		}
	}
	held := int64(0)
	if out, err := dlTry("get", "pods", "-A", "-o", "json"); err == nil {
		var list corev1.PodList
		if json.Unmarshal([]byte(out), &list) == nil {
			for _, p := range list.Items {
				if p.Spec.RuntimeClassName == nil || !strings.HasPrefix(*p.Spec.RuntimeClassName, "kata") ||
					strings.HasPrefix(p.Namespace, "boxe-e2e-") || p.Status.Phase == corev1.PodSucceeded || p.Status.Phase == corev1.PodFailed {
					continue
				}
				var limit int64
				for _, c := range p.Spec.Containers {
					limit += c.Resources.Limits.Memory().Value() >> 20
				}
				held += guestMiB(1, limit)
			}
		}
	}
	free := pool - held - 1024
	if free < 2048 {
		free = 2048
	}
	return semaphore.NewWeighted(free), free
})

// guestMiB is the pool memory of n Kata guests with the given memory
// limit each: 1 GiB of guest overhead plus the limit.
func guestMiB(n int, limitMiB int64) int64 { return int64(n) * (1024 + limitMiB) }

// parallelSuite marks t, a top-level isolated suite, parallel, and holds
// poolMiB of the Kata pool (guestMiB of its most guests at once) until t
// ends and its namespaces are gone: a suite deletes them without waiting,
// and their guests hold the pool until then.
func parallelSuite(t *testing.T, poolMiB int64, namespaces ...string) {
	t.Helper()
	t.Parallel()
	sem, size := kataPool()
	if poolMiB > size {
		poolMiB = size // runs alone
	}
	start := time.Now()
	if err := sem.Acquire(context.Background(), poolMiB); err != nil {
		t.Fatal(err)
	}
	if w := time.Since(start); w > time.Second {
		t.Logf("waited %s for %d MiB of the %d MiB Kata pool share", w.Round(time.Second), poolMiB, size)
	}
	// Registered first, so it runs after the suite's own cleanups.
	t.Cleanup(func() {
		defer sem.Release(poolMiB)
		if os.Getenv("BOXE_E2E_KEEP") != "" {
			return
		}
		for _, ns := range namespaces {
			if out, err := dlTry("wait", "--for=delete", "namespace/"+ns, "--timeout=5m"); err != nil && !strings.Contains(out, "not found") {
				t.Logf("namespace %s still there after 5m; releasing its Kata pool share anyway: %s", ns, strings.TrimSpace(out))
			}
		}
	})
}

// e2eTiming is the fail-closed timing the cluster runs with.
type e2eTiming struct {
	// Production: no timing value is set; every component has its default.
	Production bool
	// StaleAfter is boxe-node's freshness deadline.
	StaleAfter time.Duration
	// NarrowingWindow is boxe-node's narrowing window.
	NarrowingWindow time.Duration
	// Resync is boxe-node's full reconcile interval.
	Resync time.Duration
	// APIBound is how long a component's API client takes at most to
	// notice a dead connection: HTTP/2 read idle plus ping timeout.
	APIBound time.Duration
}

// liveTiming reads the timing from the installed boxe-node DaemonSet: its
// flags and its client-go environment.
var liveTiming = sync.OnceValue(func() e2eTiming {
	tm := e2eTiming{StaleAfter: 30 * time.Second, NarrowingWindow: 90 * time.Second, Resync: 30 * time.Second}
	readIdle, ping := 30, 15
	out, err := dlTry("-n", dlInstallNS, "get", "ds", "boxe-node", "-o", "jsonpath={.spec.template.spec.containers[0].args} {.spec.template.spec.containers[0].env}")
	if err != nil {
		panic("reading boxe-node's timing: " + err.Error() + "\n" + out)
	}
	argsJSON, envJSON, _ := strings.Cut(strings.TrimSpace(out), " ")
	var args []string
	_ = json.Unmarshal([]byte(argsJSON), &args)
	var env []struct{ Name, Value string }
	_ = json.Unmarshal([]byte(envJSON), &env)
	set := false
	for _, a := range args {
		k, v, _ := strings.Cut(strings.TrimLeft(a, "-"), "=")
		d, err := time.ParseDuration(v)
		if err != nil {
			continue
		}
		switch k {
		case "stale-after":
			tm.StaleAfter, set = d, true
		case "narrowing-window":
			tm.NarrowingWindow, set = d, true
		case "resync":
			tm.Resync, set = d, true
		case "heartbeat-interval", "heartbeat-timeout":
			set = true
		}
	}
	for _, e := range env {
		n, err := strconv.Atoi(e.Value)
		if err != nil {
			continue
		}
		switch e.Name {
		case "HTTP2_READ_IDLE_TIMEOUT_SECONDS":
			readIdle, set = n, true
		case "HTTP2_PING_TIMEOUT_SECONDS":
			ping, set = n, true
		}
	}
	tm.APIBound = time.Duration(readIdle+ping) * time.Second
	tm.Production = !set
	return tm
})

// valuesArgs are the -f arguments the cluster's release was installed with
// (hack/helm-deploy.sh): the kind values, plus the production timings when
// the cluster runs them.
func valuesArgs() []string {
	args := []string{"-f", kindValues}
	if liveTiming().Production {
		args = append(args, "-f", filepath.Join(dlRoot, "deploy", "kind", "timing-production.yaml"))
	}
	return args
}
