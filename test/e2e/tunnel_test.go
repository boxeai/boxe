//go:build e2e

// End-to-end: the Tunnel in boxe-node against a test egress gateway
// (test/e2e/tunnel/gateway, deployed on boxe-control-plane), since the real
// one is tested separately. From a Kata Guest and from containers
// nested in a Guest's dockerd, a TCP connection reaches the gateway as an
// HTTP/2 CONNECT over TLS with ALPN h2, no headers, :authority the original
// destination, and the client certificate naming that Sandbox (verified by
// the gateway with sandboxcert.Verify); two Sandboxes on one node each
// present only their own identity; a gateway refusal and an unreachable
// gateway reset the Guest's connection.
//
// Renewal and refused renewals are shown by internal/tunnel's unit tests
// (TestRenewalKeepsOpenTunnels, TestRefusedRenewalStopsEgress): boxe-identity
// has no flag to shorten the one-hour lifetime, and may not be restarted here.
//
// The test points boxe-node at the test gateway for its duration
// (-egress-gateway, -egress-gateway-id) and restores its arguments after.
// Runs in namespace boxe-e2e-tunnel on boxe-worker; BOXE_E2E_KEEP=1 keeps it.
package e2e

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	tunNS        = "boxe-e2e-tunnel"
	tunGWNS      = "boxe-e2e-gw"
	tunGWAddr    = "test-gateway.boxe-e2e-gw.svc:8443"
	tunGWID      = "spiffe://boxe.local/ns/boxe-e2e-gw/sa/test-gateway"
	tunNode      = "boxe-worker"
	tunPortDeny  = 4403
	tunPortEcho  = 7
	tunPortReset = 4444
)

var tunAgentArgs = []string{"-egress-gateway=" + tunGWAddr, "-egress-gateway-id=" + tunGWID}

// tunGateway builds and loads the test gateway's image, deploys it, and
// points boxe-node at it until the test ends.
func tunGateway(t *testing.T, e *env) {
	t.Helper()
	bin := t.TempDir()
	build := exec.Command("go", "build", "-o", filepath.Join(bin, "e2e-tunnel-gateway"), "./test/e2e/tunnel/gateway")
	build.Dir = root
	build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+runtime.GOARCH)
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building the test gateway: %v\n%s", err, out)
	}
	e.must(nil, "bash", "-c", fmt.Sprintf(`set -e; cd %s
docker build -q --build-arg CMD=e2e-tunnel-gateway -t boxe/e2e-tunnel-gateway:dev -f Dockerfile %s >/dev/null
hack/image-push.sh boxe/e2e-tunnel-gateway:dev`, root, bin))
	e.mustKubectl("apply", "-f", filepath.Join(root, "test", "e2e", "tunnel", "gateway.yaml"))
	e.mustKubectl("-n", tunGWNS, "rollout", "restart", "deploy/test-gateway")
	e.mustKubectl("-n", tunGWNS, "rollout", "status", "deploy/test-gateway", "--timeout=120s")
	if os.Getenv("BOXE_E2E_KEEP") == "" {
		t.Cleanup(func() { _, _ = e.kubectl("delete", "ns", tunGWNS, "--wait=false") })
	}

	var args []string
	if err := json.Unmarshal([]byte(e.jsonpath("ds", agentDS, agentNS, "{.spec.template.spec.containers[0].args}")), &args); err != nil {
		t.Fatalf("reading boxe-node args: %v", err)
	}
	if slices.Contains(args, tunAgentArgs[0]) {
		return
	}
	patch := func(args []string) {
		b, _ := json.Marshal(args)
		e.mustKubectl("-n", agentNS, "patch", "ds", agentDS, "--type=json", "-p",
			fmt.Sprintf(`[{"op":"replace","path":"/spec/template/spec/containers/0/args","value":%s}]`, b))
		e.mustKubectl("-n", agentNS, "rollout", "status", "ds/"+agentDS, "--timeout=120s")
	}
	orig := slices.Clone(args)
	t.Cleanup(func() { patch(orig) })
	patch(append(args, tunAgentArgs...))
}

// tunRecord is one CONNECT as the test gateway logged it.
type tunRecord struct {
	Conn      string   `json:"conn"`
	Method    string   `json:"method"`
	Proto     string   `json:"proto"`
	ALPN      string   `json:"alpn"`
	Authority string   `json:"authority"`
	Headers   []string `json:"headers"`
	SPIFFEID  string   `json:"spiffe_id"`
	Identity  struct {
		Namespace   string
		SandboxName string
		SandboxUID  string
		PodUID      string
		ClaimName   string
		ClaimUID    string
	} `json:"identity"`
	Serial string `json:"serial"`
	Status int    `json:"status"`
	Reason string `json:"reason"`
}

// tunRecords returns the gateway's CONNECT records for one authority.
func tunRecords(e *env, authority string) []tunRecord {
	out, _ := e.kubectl("-n", tunGWNS, "logs", "deploy/test-gateway", "--tail=-1")
	var rs []tunRecord
	for _, l := range strings.Split(out, "\n") {
		var line struct {
			Msg    string    `json:"msg"`
			Record tunRecord `json:"record"`
		}
		if json.Unmarshal([]byte(l), &line) == nil && line.Msg == "connect" && line.Record.Authority == authority {
			rs = append(rs, line.Record)
		}
	}
	return rs
}

func tunRecordOf(t *testing.T, e *env, authority string) tunRecord {
	t.Helper()
	var rs []tunRecord
	eventually(t, "gateway record for "+authority, 30*time.Second, func() (bool, string) {
		rs = tunRecords(e, authority)
		return len(rs) > 0, ""
	})
	if len(rs) != 1 {
		t.Fatalf("%d CONNECTs for %s, want 1: %+v", len(rs), authority, rs)
	}
	return rs[0]
}

// tunProbe is one line of testdata/tunnel_probe.py.
type tunProbe struct {
	Dst   string `json:"dst"`
	Data  string `json:"data"`
	Reset bool   `json:"reset"`
	EOF   bool   `json:"eof"`
	Error string `json:"error"`
}

func tunRun(t *testing.T, e *env, pod, container string, prefix []string, dsts ...string) []tunProbe {
	t.Helper()
	args := []string{"-n", tunNS, "exec", pod, "-c", container, "--"}
	args = append(args, prefix...)
	args = append(args, append([]string{"python3", "/t/tunnel_probe.py"}, dsts...)...)
	out, _ := e.kubectl(args...)
	var ps []tunProbe
	for _, l := range strings.Split(out, "\n") {
		var p tunProbe
		if json.Unmarshal([]byte(strings.TrimSpace(l)), &p) == nil && p.Dst != "" {
			ps = append(ps, p)
		}
	}
	if len(ps) != len(dsts) {
		t.Fatalf("probe in %s %v printed %d results:\n%s", pod, prefix, len(ps), out)
	}
	t.Logf("probes from %s %v: %+v", pod, prefix, ps)
	return ps
}

type tunSandbox struct{ name, podUID, sandboxUID, claimUID, spiffeID string }

// tunSandboxOf is the identity of the Sandbox claimed by the claim of the
// same name (the fixtures' Sandbox, claim and pod share it).
func tunSandboxOf(t *testing.T, e *env, name string) tunSandbox {
	t.Helper()
	return tunSandbox{
		name: name, podUID: e.jsonpath("pod", name, tunNS, "{.metadata.uid}"),
		sandboxUID: e.jsonpath("sandboxes.agents.x-k8s.io", name, tunNS, "{.metadata.uid}"),
		claimUID:   e.jsonpath("sandboxclaims.extensions.agents.x-k8s.io", name, tunNS, "{.metadata.uid}"),
		spiffeID:   "spiffe://boxe.local/ns/" + tunNS + "/sandbox/" + name,
	}
}

// tunCheck asserts a probe got through as a CONNECT naming s.
func tunCheck(t *testing.T, e *env, p tunProbe, s tunSandbox) tunRecord {
	t.Helper()
	if p.Data != "SPIKE origdst="+p.Dst || p.Reset || p.Error != "" || !p.EOF {
		t.Errorf("Guest connection to %s: %+v", p.Dst, p)
	}
	r := tunRecordOf(t, e, p.Dst)
	t.Logf("gateway received from %s: %+v", s.name, r)
	if r.Method != "CONNECT" || r.Proto != "HTTP/2.0" || r.ALPN != "h2" || r.Status != 200 || len(r.Headers) != 0 {
		t.Errorf("CONNECT for %s: %+v", p.Dst, r)
	}
	if r.SPIFFEID != s.spiffeID || r.Identity.Namespace != tunNS || r.Identity.SandboxName != s.name ||
		r.Identity.SandboxUID != s.sandboxUID || r.Identity.PodUID != s.podUID || r.Identity.ClaimName != s.name || r.Identity.ClaimUID != s.claimUID {
		t.Errorf("CONNECT for %s from %s carried %s %+v; want %+v", p.Dst, s.name, r.SPIFFEID, r.Identity, s)
	}
	return r
}

// Disruptive, runs alone: changes the boxe-node DaemonSet and scales components.
func TestTunnel(t *testing.T) {
	e := &env{t: t, env: dockerEnv(t)}
	e.mustKubectl("-n", agentNS, "rollout", "status", "ds/"+agentDS, "--timeout=60s")
	tunGateway(t, e)

	_, _ = e.kubectl("delete", "ns", tunNS, "--wait=true", "--timeout=120s")
	e2eCreateTeamNS(t, tunNS)
	if os.Getenv("BOXE_E2E_KEEP") == "" {
		t.Cleanup(func() { _, _ = e.kubectl("delete", "ns", tunNS, "--wait=false") })
	}
	e.mustKubectl("-n", tunNS, "create", "configmap", "tunnel-probe",
		"--from-file="+filepath.Join(root, "test", "e2e", "testdata", "tunnel_probe.py"))
	e.mustKubectl(append(asBoxeController, "apply", "-f", filepath.Join(root, "test", "e2e", "testdata", "tunnel.yaml"))...)
	for _, p := range []string{"tun-a", "tun-b", "tun-docker"} {
		eventually(t, "pod "+p, 2*time.Minute, func() (bool, string) {
			_, err := e.kubectl("-n", tunNS, "get", "pod", p)
			return err == nil, ""
		})
		// The Docker Guest (a 2 GiB VM running dockerd) can take several
		// minutes to become ready late in a full gate run, after many Kata
		// suites; 4 minutes timed out once on 2026-11-29 and passed alone in 35 s.
		wait := 4 * time.Minute
		if p == "tun-docker" {
			wait = 8 * time.Minute
		}
		e.waitPodReady(tunNS, p, wait)
	}
	a, b, d := tunSandboxOf(t, e, "tun-a"), tunSandboxOf(t, e, "tun-b"), tunSandboxOf(t, e, "tun-docker")
	agent := e.agentPod(tunNode)
	for _, s := range []tunSandbox{a, b, d} {
		eventually(t, "certificate for "+s.name, time.Minute, func() (bool, string) {
			logs, _ := e.kubectl("-n", agentNS, "logs", agent)
			for _, l := range strings.Split(logs, "\n") {
				if strings.Contains(l, "sandbox certificate installed") && strings.Contains(l, s.podUID) {
					return true, ""
				}
			}
			return false, ""
		})
	}

	t.Run("guest-connect-carries-identity-and-original-destination", func(t *testing.T) {
		// An external IP, the API Service, the node's kubelet: each arrives
		// at the gateway as that authority, never at its target.
		nodeIP := e.jsonpath("node", tunNode, "", `{.status.addresses[?(@.type=="InternalIP")].address}`)
		dsts := []string{"203.0.113.10:443", apiSvc + ":443", nodeIP + ":10250"}
		for _, p := range tunRun(t, e, "tun-a", "c", nil, dsts...) {
			tunCheck(t, e, p, a)
		}
	})

	t.Run("two-sandboxes-each-present-their-own", func(t *testing.T) {
		conns := map[string]string{}
		for i := range 3 {
			for j, s := range []tunSandbox{a, b} {
				dst := fmt.Sprintf("198.51.100.%d:%d", 10*i+j+1, 8000+i)
				p := tunRun(t, e, s.name, "c", nil, dst)[0]
				r := tunCheck(t, e, p, s)
				if prev, ok := conns[r.Conn]; ok && prev != s.name {
					t.Errorf("gateway connection %s carried %s and %s", r.Conn, prev, s.name)
				}
				conns[r.Conn] = s.name
			}
		}
		t.Logf("gateway connections: %v", conns)
	})

	t.Run("nested-docker", func(t *testing.T) {
		eventually(t, "dockerd in the Guest", 2*time.Minute, func() (bool, string) {
			out, err := e.kubectl("-n", tunNS, "exec", "tun-docker", "--", "docker", "info", "--format", "{{.ServerVersion}}")
			return err == nil, out
		})
		img, err := e.run(nil, "sh", "-c", fmt.Sprintf(
			"docker pull -q --platform linux/%s python:3.13-alpine >/dev/null && docker save python:3.13-alpine | "+
				"kubectl --context %s -n %s exec -i tun-docker -- docker load", runtime.GOARCH, ctx, tunNS))
		if err != nil {
			t.Fatalf("loading the image into the Guest: %v %s", err, img)
		}
		for i, net := range [][]string{nil, {"--network", "host"}} {
			prefix := append([]string{"docker", "run", "--rm", "-v", "/t:/t"}, net...)
			prefix = append(prefix, "python:3.13-alpine")
			dst := fmt.Sprintf("203.0.113.%d:443", 20+i)
			tunCheck(t, e, tunRun(t, e, "tun-docker", "docker", prefix, dst)[0], d)
		}
	})

	t.Run("open-tunnel-carries-bytes-both-ways", func(t *testing.T) {
		dst := fmt.Sprintf("203.0.113.30:%d", tunPortEcho)
		p := tunRun(t, e, "tun-a", "c", nil, dst+":echo")[0]
		if p.Data != "echo-"+dst+":echo" || p.Reset {
			t.Errorf("echo: %+v", p)
		}
	})

	t.Run("gateway-refusal-resets", func(t *testing.T) {
		for _, port := range []int{tunPortDeny, tunPortReset} {
			dst := fmt.Sprintf("203.0.113.40:%d", port)
			p := tunRun(t, e, "tun-a", "c", nil, dst)[0]
			if !p.Reset {
				t.Errorf("refused/reset tunnel to %s not reset at the Guest: %+v", dst, p)
			}
			r := tunRecordOf(t, e, dst)
			t.Logf("gateway: %s status %d reason %q", dst, r.Status, r.Reason)
		}
		logs := e.mustKubectl("-n", agentNS, "logs", agent, "--since=1m")
		if !strings.Contains(logs, `"reason":"no_egress_policy"`) || !strings.Contains(logs, a.spiffeID) {
			t.Errorf("refusal not logged with the reason and identity")
		}
	})

	t.Run("gateway-unreachable-resets", func(t *testing.T) {
		e.mustKubectl("-n", tunGWNS, "scale", "deploy/test-gateway", "--replicas=0")
		restored := false
		restore := func() {
			if !restored {
				restored = true
				e.mustKubectl("-n", tunGWNS, "scale", "deploy/test-gateway", "--replicas=1")
				e.mustKubectl("-n", tunGWNS, "rollout", "status", "deploy/test-gateway", "--timeout=120s")
			}
		}
		t.Cleanup(restore)
		eventually(t, "gateway gone", time.Minute, func() (bool, string) {
			out, _ := e.kubectl("-n", tunGWNS, "get", "pod", "-l", "app=test-gateway", "-o", "name")
			return strings.TrimSpace(out) == "", out
		})
		for _, p := range tunRun(t, e, "tun-a", "c", nil, "203.0.113.50:443", "203.0.113.51:443") {
			if !p.Reset {
				t.Errorf("gateway unreachable, Guest connection not reset: %+v", p)
			}
		}
		// Back: each new Guest connection tries a new gateway connection.
		restore()
		eventually(t, "tunnel through the restarted gateway", time.Minute, func() (bool, string) {
			p := tunRun(t, e, "tun-a", "c", nil, "203.0.113.52:443")[0]
			return p.Data == "SPIKE origdst=203.0.113.52:443", p.Error
		})
	})

}
