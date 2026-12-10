//go:build e2e

// End-to-end test of a Sandbox's CPU limit on kind. Objects in
// test/e2e/cpulimit/objects.yaml, namespace boxe-e2e-cpulimit. A Guest of
// 250m boots with more vCPUs than its limit and keeps every one of them
// busy. From its node, over ten seconds, its QEMU uses no more CPU than the
// pod is scheduled for (its limit plus the RuntimeClass overhead), although
// the Guest asks for all of its vCPUs: the negative case, since an uncapped
// Guest uses them all. The cap is the container's cgroup inside the Guest,
// which Kata's agent sets from the limit; QEMU itself runs in no CPU-limited
// cgroup on the node.
//
//   - nonroot: a Sandbox of class cl-agent (NonRoot);
//   - privileged: a Sandbox of class cl-priv (Privileged) first tries to
//     lift its cap: it remounts its cgroup filesystem read-write and writes
//     "max" to its cpu.max, then mounts a fresh cgroup2 filesystem and does
//     the same to every cpu.max there. Its cgroup namespace's root is a
//     delegation boundary, so every write is refused and the cap holds.
//
// BOXE_E2E_KEEP=1 keeps the namespace and the classes.
//
//	go test -tags e2e ./test/e2e/ -run SandboxCPULimit -count=1 -v
package e2e

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/resource"
)

const clNS = "boxe-e2e-cpulimit"

func clAs(args ...string) (string, error) {
	return crRun("", append([]string{"--context", crCtx, "-n", clNS}, args...)...)
}

func clGet(kind, name, path string) string {
	out, _ := clAs("get", kind, name, "-o", "jsonpath="+path)
	return strings.TrimSpace(out)
}

// clBurn is four busy loops: more than the Guest's vCPUs, so it asks for
// all of them.
const clBurn = `for i in 1 2 3 4; do (while :; do :; done) & done; exec sleep infinity`

// clHeld creates Sandbox name of class, running script, and checks from its
// node that its QEMU stays within what the pod is scheduled for while the
// Guest asks for all of its vCPUs.
func clHeld(t *testing.T, name, class, script string) {
	t.Helper()
	if out, err := crRun(scBox(name, fmt.Sprintf("{className: %s, args: [sh, -c, %q]}", class, script)), "--context", crCtx, "-n", clNS, "create", "-f", "-"); err != nil {
		t.Fatalf("create Sandbox: %v\n%s", err, out)
	}
	crEventually(t, 6*time.Minute, "Sandbox "+name+" Ready", func() bool {
		if r := clGet(scRes, name, `{.status.conditions[?(@.type=="Claimed")].status}`); r == "False" {
			t.Fatalf("Sandbox %s: %s", name, clGet(scRes, name, `{.status.conditions[?(@.type=="Claimed")].message}`))
		}
		return clGet(scRes, name, "{.status.phase}") == "Ready"
	})
	pod := clGet(scRes, name, "{.status.pod}")
	node := clGet("pod", pod, "{.spec.nodeName}")

	// The pod's quota: its containers' limits plus the RuntimeClass overhead.
	limit, err := resource.ParseQuantity(clGet("pod", pod, "{.spec.containers[0].resources.limits.cpu}"))
	if err != nil {
		t.Fatalf("pod %s CPU limit: %v", pod, err)
	}
	quota := float64(limit.MilliValue())
	if s := clGet("pod", pod, "{.spec.overhead.cpu}"); s != "" {
		o, err := resource.ParseQuantity(s)
		if err != nil {
			t.Fatalf("pod %s CPU overhead %q: %v", pod, s, err)
		}
		quota += float64(o.MilliValue())
	}
	quota /= 1000

	nproc, err := clAs("exec", pod, "-c", "main", "--", "nproc")
	if err != nil {
		t.Fatalf("nproc in the Guest: %v\n%s", err, nproc)
	}
	vcpus, _ := strconv.Atoi(strings.TrimSpace(nproc))
	cpuMax, _ := clAs("exec", pod, "-c", "main", "--", "cat", "/sys/fs/cgroup/cpu.max")
	t.Logf("Guest %s on %s: %d vCPUs, its cpu.max %q, pod CPU quota %.2f", pod, node, vcpus, strings.TrimSpace(cpuMax), quota)
	if float64(vcpus) <= quota*2 {
		t.Fatalf("the Guest has %d vCPUs for a quota of %.2f: too few to tell a capped Guest from an uncapped one", vcpus, quota)
	}

	// QEMU's CPU time, ten seconds apart.
	out, err := sbcDocker(node, "sh", "-c", `set -e
sid=$(crictl pods --namespace `+clNS+` --name '^`+pod+`$' --state ready -q)
pid=$(pgrep -f "^/opt/kata/bin/qemu-system-[a-z0-9_]* -name sandbox-$sid")
ticks() { sed 's/.*) //' /proc/$pid/stat | awk '{print $12 + $13}'; }
sleep 3
t1=$(date +%s%N); c1=$(ticks)
sleep 10
t2=$(date +%s%N); c2=$(ticks)
echo "cpu $c1 $c2 $(getconf CLK_TCK) $t1 $t2"
`)
	if err != nil {
		t.Fatalf("on %s: %v\n%s", node, err, out)
	}
	cores := -1.0
	for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
		if f := strings.Fields(l); len(f) == 6 && f[0] == "cpu" {
			var v [5]float64
			for i := range v {
				v[i], _ = strconv.ParseFloat(f[i+1], 64)
			}
			cores = (v[1] - v[0]) / v[2] / ((v[4] - v[3]) / 1e9)
		}
	}
	t.Logf("QEMU used %.2f CPUs over 10 s", cores)
	if cores < float64(limit.MilliValue())/1000/2 {
		t.Fatalf("QEMU used %.2f CPUs: the Guest is not busy, so this shows nothing", cores)
	}
	if cores > quota*1.2+0.05 {
		t.Errorf("QEMU used %.2f CPUs over 10 s, above the %.2f the pod is scheduled for", cores, quota)
	}
}

// Isolated: its own namespace and SandboxClasses.
func TestSandboxCPULimit(t *testing.T) {
	parallelSuite(t, guestMiB(2, 256), clNS)
	t.Cleanup(func() {
		if os.Getenv("BOXE_E2E_KEEP") != "" {
			return
		}
		_, _ = crRun("", "--context", crCtx, "delete", "namespace", clNS, "--ignore-not-found", "--wait=false")
		_, _ = crRun("", "--context", crCtx, "delete", "sandboxclasses.boxe.boxeai.github.io", "cl-agent", "cl-priv", "--ignore-not-found")
	})
	e2eCreateSandboxNS(t, clNS)
	if out, err := crRun("", "--context", crCtx, "apply", "-f", "test/e2e/cpulimit/objects.yaml"); err != nil {
		t.Fatalf("apply: %v\n%s", err, out)
	}
	for _, c := range []string{"cl-agent", "cl-priv"} {
		crEventually(t, time.Minute, "class "+c+" Accepted", func() bool {
			out, _ := crRun("", "--context", crCtx, "get", "sandboxclasses.boxe.boxeai.github.io", c, "-o", `jsonpath={.status.conditions[?(@.type=="Accepted")].status}`)
			return strings.TrimSpace(out) == "True"
		})
	}

	t.Run("nonroot", func(t *testing.T) { clHeld(t, "cl-burn", "cl-agent", clBurn) })
	t.Run("privileged", func(t *testing.T) {
		lift := `mount -o remount,rw /sys/fs/cgroup; echo max > /sys/fs/cgroup/cpu.max; ` +
			`mkdir -p /tmp/cg && mount -t cgroup2 none /tmp/cg && for f in $(find /tmp/cg -name cpu.max); do echo max > "$f"; done; `
		clHeld(t, "cl-priv", "cl-priv", lift+clBurn)
	})
}
