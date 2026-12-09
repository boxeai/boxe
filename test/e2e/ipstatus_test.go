//go:build e2e

// End-to-end: boxe-controller writes IngressPolicy status on kind, and
// boxectl sandbox get, run by an ordinary user, shows it and names the
// Sandbox's SPIFFE ID and hostnames from the published install settings
// (ConfigMap boxe-system/boxe-install). Objects in
// test/e2e/ipstatus/objects.yaml; namespace boxe-e2e-ipstatus, deleted
// afterwards (BOXE_E2E_KEEP=1 keeps it).
//
// It needs this build's boxe-controller image and deploy/charts/boxe/templates/settings.yaml,
// deploy/charts/boxe/templates/ingress-schema-sentinel.yaml and deploy/charts/boxe/templates/boxe-controller.yaml
// applied. It shows:
//
//   - a valid IngressPolicy gets Accepted=True with observedGeneration, a
//     policy the gateway refuses (its selector does not parse; the CRD
//     accepts it) gets Accepted=False, reason Invalid, with the gateway's
//     error, and fixing it flips it to True for the new generation;
//
//   - the user can get boxe-install and nothing else in boxe-system;
//
//   - boxectl sandbox get, as that user, shows both written conditions
//     (source "status", never "(computed)"), the SPIFFE ID under the
//     published trust domain (no <trust-domain> placeholder) and the
//     hostname under the published ingress domain, without warnings about
//     the settings.
//
//     go test -tags e2e ./test/e2e/ -run IngressPolicyStatus -count=1 -v
package e2e

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	ipsCtx   = "kind-boxe"
	ipsNS    = "boxe-e2e-ipstatus"
	ipsClaim = "ips-a"
)

func ipsRun(stdin, name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	cmd.Dir = root
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func ipsKubectl(t *testing.T, args ...string) string {
	t.Helper()
	out, err := ipsRun("", "kubectl", append([]string{"--context", ipsCtx}, args...)...)
	if err != nil {
		t.Fatalf("kubectl %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return out
}

func ipsEventually(t *testing.T, timeout time.Duration, what string, cond func() (bool, string)) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		ok, last := cond()
		if ok {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out after %s waiting for %s (last: %s)", timeout, what, last)
		}
		time.Sleep(2 * time.Second)
	}
}

type ipsCondition struct {
	Status, Reason, Message string
	ObservedGeneration      int64
}

// ipsAccepted is the policy's generation, status.observedGeneration and
// Accepted condition.
func ipsAccepted(t *testing.T, name string) (gen, observed int64, c *ipsCondition) {
	t.Helper()
	var p struct {
		Metadata struct{ Generation int64 }
		Status   struct {
			ObservedGeneration int64
			Conditions         []struct {
				Type string
				ipsCondition
			}
		}
	}
	if err := json.Unmarshal([]byte(ipsKubectl(t, "-n", ipsNS, "get", "ingresspolicy", name, "-o", "json")), &p); err != nil {
		t.Fatal(err)
	}
	for _, x := range p.Status.Conditions {
		if x.Type == "Accepted" {
			c := x.ipsCondition
			return p.Metadata.Generation, p.Status.ObservedGeneration, &c
		}
	}
	return p.Metadata.Generation, p.Status.ObservedGeneration, nil
}

func ipsWaitCondition(t *testing.T, name, status, reason string) *ipsCondition {
	t.Helper()
	var c *ipsCondition
	ipsEventually(t, 90*time.Second, name+" Accepted="+status, func() (bool, string) {
		gen, obs, got := ipsAccepted(t, name)
		c = got
		return got != nil && got.Status == status && got.Reason == reason && got.ObservedGeneration == gen && obs == gen,
			fmt.Sprintf("generation %d observed %d %+v", gen, obs, got)
	})
	return c
}

// ipsUserKubeconfig is a kubeconfig holding only ips-user's token.
func ipsUserKubeconfig(t *testing.T) string {
	t.Helper()
	token := strings.TrimSpace(ipsKubectl(t, "-n", ipsNS, "create", "token", "ips-user", "--duration=1h"))
	server := strings.TrimSpace(ipsKubectl(t, "config", "view", "--raw", "--minify", "-o", "jsonpath={.clusters[0].cluster.server}"))
	ca := strings.TrimSpace(ipsKubectl(t, "config", "view", "--raw", "--minify", "-o", "jsonpath={.clusters[0].cluster.certificate-authority-data}"))
	cfg := fmt.Sprintf(`apiVersion: v1
kind: Config
clusters: [{name: kind, cluster: {server: %q, certificate-authority-data: %s}}]
users: [{name: ips-user, user: {token: %s}}]
contexts: [{name: ips, context: {cluster: kind, user: ips-user, namespace: %s}}]
current-context: ips
`, server, ca, token, ipsNS)
	p := filepath.Join(t.TempDir(), "ips.kubeconfig")
	if err := os.WriteFile(p, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// Isolated: its own namespace and SandboxClass; only reads boxe-install.
func TestIngressPolicyStatus(t *testing.T) {
	parallelSuite(t, guestMiB(1, 128), ipsNS)
	for _, pre := range [][]string{
		{"-n", "boxe-system", "get", "configmap", "boxe-install"},
		{"-n", "boxe-system", "get", "ingresspolicy", "boxe-schema-sentinel"},
	} {
		if out, err := ipsRun("", "kubectl", append([]string{"--context", ipsCtx}, pre...)...); err != nil {
			t.Fatalf("this build's chart is not installed (make deploy) (%s): %s", strings.Join(pre, " "), out)
		}
	}
	if out, _ := ipsRun("", "kubectl", "--context", ipsCtx, "auth", "can-i", "patch", "ingresspolicies.boxe.boxeai.github.io", "--subresource=status",
		"--as=system:serviceaccount:boxe-system:boxe-controller", "-n", ipsNS); strings.TrimSpace(out) != "yes" {
		t.Fatalf("boxe-controller may not write IngressPolicy status: this build's chart is not installed (make deploy) (%s)", out)
	}
	settings := map[string]string{}
	if err := json.Unmarshal([]byte(ipsKubectl(t, "-n", "boxe-system", "get", "configmap", "boxe-install", "-o", "jsonpath={.data}")), &settings); err != nil {
		t.Fatal(err)
	}
	td, domain := settings["trustDomain"], settings["ingressDomain"]
	if td != "boxe.local" || domain == "" {
		t.Fatalf("published settings %v", settings)
	}

	e2eCreateTeamNS(t, ipsNS)
	ipsKubectl(t, "apply", "-f", "test/e2e/ipstatus/objects.yaml")
	t.Cleanup(func() {
		if os.Getenv("BOXE_E2E_KEEP") != "" {
			return
		}
		_, _ = ipsRun("", "kubectl", "--context", ipsCtx, "delete", "namespace", ipsNS, "--ignore-not-found", "--wait=false")
		_, _ = ipsRun("", "kubectl", "--context", ipsCtx, "delete", "sandboxclasses.boxe.boxeai.github.io", "ips-e2e", "--ignore-not-found")
	})

	// The controller writes both conditions, with the gateway's verdict.
	good := ipsWaitCondition(t, "ips-good", "True", "Accepted")
	bad := ipsWaitCondition(t, "ips-bad", "False", "Invalid")
	if !strings.Contains(bad.Message, "spec.sandboxSelector") || !strings.Contains(bad.Message, "not a value!") {
		t.Errorf("Invalid message %q lacks the gateway's selector error", bad.Message)
	}
	t.Logf("ips-good: %+v\nips-bad: %+v", good, bad)
	if out := ipsKubectl(t, "-n", "boxe-system", "get", "ingresspolicy", "boxe-schema-sentinel", "-o", "jsonpath={.status}"); strings.TrimSpace(out) != "" {
		t.Errorf("the IngressPolicy schema sentinel got a status: %s", out)
	}

	// The user: the published settings, nothing else in boxe-system.
	as := "--as=system:serviceaccount:" + ipsNS + ":ips-user"
	for _, c := range []struct{ verb, what, want string }{
		{"get", "configmap/boxe-install", "yes"},
		{"list", "configmaps", "no"},
		{"get", "configmap/boxe-egress-envoy", "no"},
		{"update", "configmap/boxe-install", "no"},
	} {
		out, _ := ipsRun("", "kubectl", "--context", ipsCtx, "auth", "can-i", c.verb, c.what, "-n", "boxe-system", as)
		if strings.TrimSpace(out) != c.want {
			t.Errorf("ips-user can-i %s %s: %q, want %s", c.verb, c.what, strings.TrimSpace(out), c.want)
		}
	}

	bin := filepath.Join(t.TempDir(), "boxectl")
	if out, err := ipsRun("", "go", "build", "-o", bin, "./cmd/boxectl"); err != nil {
		t.Fatalf("building boxectl: %v\n%s", err, out)
	}
	kc := ipsUserKubeconfig(t)
	boxectl := func(args ...string) (int, string, string) {
		cmd := exec.Command(bin, args...)
		cmd.Env = append(os.Environ(), "KUBECONFIG="+kc)
		var out, errOut strings.Builder
		cmd.Stdout, cmd.Stderr = &out, &errOut
		err := cmd.Run()
		code := 0
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		} else if err != nil {
			t.Fatalf("boxectl %v: %v", args, err)
		}
		t.Logf("boxectl %s: exit %d\n%s%s", strings.Join(args, " "), code, out.String(), errOut.String())
		return code, out.String(), errOut.String()
	}
	if code, _, _ := boxectl("sandbox", "create", ipsClaim, "--class", "ips-e2e", "--port", "8080", "--no-wait"); code != 0 {
		t.Fatalf("create: exit %d", code)
	}

	var s struct {
		SPIFFEID        string `json:"spiffeID"`
		IngressPolicies []struct {
			Name, Accepted, Reason, Message, Source string
		} `json:"ingressPolicies"`
		Hostnames []struct{ Host string } `json:"hostnames"`
		Warnings  []string                `json:"warnings"`
	}
	// create wrote a boxe Sandbox; get reads its status, once
	// boxe-controller has written it with both policies.
	var out string
	deadline := time.Now().Add(time.Minute)
	for {
		var code int
		code, out, _ = boxectl("sandbox", "get", ipsClaim, "-o", "json")
		if code != 0 {
			t.Fatalf("get: exit %d", code)
		}
		s.IngressPolicies = nil
		if err := json.Unmarshal([]byte(out), &s); err != nil {
			t.Fatal(err)
		}
		if len(s.IngressPolicies) == 2 || time.Now().After(deadline) {
			break
		}
		time.Sleep(2 * time.Second)
	}
	if want := "spiffe://" + td + "/ns/" + ipsNS + "/sandbox/" + ipsClaim; s.SPIFFEID != want || strings.Contains(out, "<trust-domain>") {
		t.Errorf("SPIFFE ID %s, want %s", s.SPIFFEID, want)
	}
	if len(s.Hostnames) != 1 || s.Hostnames[0].Host != "8080-"+ipsClaim+"."+ipsNS+"."+domain {
		t.Errorf("hostnames %+v, want one under %s", s.Hostnames, domain)
	}
	got := map[string]string{}
	for _, p := range s.IngressPolicies {
		got[p.Name] = p.Accepted + "/" + p.Reason + "/" + p.Source
		if p.Name == "ips-bad" && p.Message != bad.Message {
			t.Errorf("ips-bad message %q, want the written %q", p.Message, bad.Message)
		}
	}
	if got["ips-good"] != "True/Accepted/status" || got["ips-bad"] != "False/Invalid/status" || len(got) != 2 {
		t.Errorf("ingress policies %v", got)
	}
	for _, w := range s.Warnings {
		if strings.Contains(w, "install settings") || strings.Contains(w, "--ingress-domain") {
			t.Errorf("settings warning: %s", w)
		}
	}
	code, out, _ := boxectl("sandbox", "get", ipsClaim)
	if code != 0 || strings.Contains(out, "(computed)") || !strings.Contains(out, "SPIFFE ID:    spiffe://"+td+"/ns/"+ipsNS+"/sandbox/"+ipsClaim) {
		t.Errorf("get (text): exit %d", code)
	}

	// Fixed, the policy is Accepted for its new generation.
	ipsKubectl(t, "-n", ipsNS, "patch", "ingresspolicy", "ips-bad", "--type=merge", "-p", `{"spec":{"sandboxSelector":{"matchLabels":{"boxe.dev/profile":"ips-e2e"}}}}`)
	fixed := ipsWaitCondition(t, "ips-bad", "True", "Accepted")
	if fixed.ObservedGeneration < 2 {
		t.Errorf("fixed: %+v", fixed)
	}
	if code, _, _ := boxectl("sandbox", "delete", ipsClaim, "--no-wait"); code != 0 {
		t.Errorf("delete: exit %d", code)
	}
}
