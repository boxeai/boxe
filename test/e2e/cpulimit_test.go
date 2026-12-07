//go:build e2e

// End-to-end test of a Sandbox's CPU limit on kind. Objects in
// test/e2e/cpulimit/objects.yaml, namespace boxe-e2e-cpulimit. A Guest of
// class cl-agent (250m) boots with more vCPUs than its limit and keeps every
// one of them busy. From its node, over ten seconds, its QEMU uses no more
// CPU than the pod is scheduled for (its limit plus the RuntimeClass
// overhead), although the Guest asks for all of its vCPUs: the negative
// case, since an uncapped Guest uses them all. The cap is the container's
// cgroup inside the Guest, which Kata's agent sets from the limit; QEMU
// itself runs in no CPU-limited cgroup on the node.
//
// BOXE_E2E_KEEP=1 keeps the namespace and the class.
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

// Isolated: its own namespace and SandboxClass.
func TestSandboxCPULimit(t *testing.T) {
	parallelSuite(t, guestMiB(1, 256), clNS)
	t.Cleanup(func() {
		if os.Getenv("BOXE_E2E_KEEP") != "" {
			return
		}
		_, _ = crRun("", "--context", crCtx, "delete", "namespace", clNS, "--ignore-not-found", "--wait=false")
		_, _ = crRun("", "--context", crCtx, "delete", "sandboxclasses.boxe.boxeai.github.io", "cl-agent", "--ignore-not-found")
	})
	if out, err := crRun("", "--context", crCtx, "apply", "-f", "test/e2e/cpulimit/objects.yaml"); err != nil {
		t.Fatalf("apply: %v\n%s", err, out)
	}
	crEventually(t, time.Minute, "class cl-agent Accepted", func() bool {
		out, _ := crRun("", "--context", crCtx, "get", "sandboxclasses.boxe.boxeai.github.io", "cl-agent", "-o", `jsonpath={.status.conditions[?(@.type=="Accepted")].status}`)
		return strings.TrimSpace(out) == "True"
	})

	// Four busy loops: more than the Guest's vCPUs, so it asks for all of them.
	burn := `for i in 1 2 3 4; do (while :; do :; done) & done; exec sleep infinity`
	if out, err := crRun(scBox("cl-burn", fmt.Sprintf("{className: cl-agent, args: [sh, -c, %q]}", burn)), "--context", crCtx, "-n", clNS, "create", "-f", "-"); err != nil {
		t.Fatalf("create Sandbox: %v\n%s", err, out)
	}
	crEventually(t, 6*time.Minute, "Sandbox cl-burn Ready", func() bool {
		if r := clGet(scRes, "cl-burn", `{.status.conditions[?(@.type=="Claimed")].status}`); r == "False" {
			t.Fatalf("Sandbox cl-burn: %s", clGet(scRes, "cl-burn", `{.status.conditions[?(@.type=="Claimed")].message}`))
		}
		return clGet(scRes, "cl-burn", "{.status.phase}") == "Ready"
	})
	pod := clGet(scRes, "cl-burn", "{.status.pod}")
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
	t.Logf("Guest %s on %s: %d vCPUs, pod CPU quota %.2f", pod, node, vcpus, quota)
	if float64(vcpus) <= quota*2 {
		t.Fatalf("the Guest has %d vCPUs for a quota of %.2f: too few to tell a capped Guest from an uncapped one", vcpus, quota)
	}

	// QEMU's CPU time, ten seconds apart.
	script := `set -e
sid=$(crictl pods --namespace ` + clNS + ` --name '^` + pod + `$' --state ready -q)
pid=$(pgrep -f "^/opt/kata/bin/qemu-system-[a-z0-9_]* -name sandbox-$sid")
ticks() { sed 's/.*) //' /proc/$pid/stat | awk '{print $12 + $13}'; }
sleep 3
t1=$(date +%s%N); c1=$(ticks)
sleep 10
t2=$(date +%s%N); c2=$(ticks)
echo "cpu $c1 $c2 $(getconf CLK_TCK) $t1 $t2"
`
	out, err := sbcDocker(node, "sh", "-c", script)
	if err != nil {
		t.Fatalf("on %s: %v\n%s", node, err, out)
	}
	var cores float64
	for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
		f := strings.Fields(l)
		switch {
		case len(f) == 6 && f[0] == "cpu":
			var v [5]float64
			for i := range v {
				v[i], _ = strconv.ParseFloat(f[i+1], 64)
			}
			cores = (v[1] - v[0]) / v[2] / ((v[4] - v[3]) / 1e9)
		}
	}
	t.Logf("QEMU used %.2f CPUs over 10 s", cores)

	t.Run("guest-held-to-its-limit", func(t *testing.T) {
		if cores < float64(limit.MilliValue())/1000/2 {
			t.Fatalf("QEMU used %.2f CPUs: the Guest is not busy, so this shows nothing", cores)
		}
		if cores > quota*1.2+0.05 {
			t.Errorf("QEMU used %.2f CPUs over 10 s, above the %.2f the pod is scheduled for", cores, quota)
		}
	})
}
