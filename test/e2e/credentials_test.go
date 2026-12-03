//go:build e2e

// P2.4 end-to-end: header replacement, from inside a Kata Guest through
// boxe-node's Tunnel and boxe-egress, with secrets served by
// boxe-credprovider-k8s from Secrets in a namespace its namespace policy
// grants (the test grants boxe-e2e-creds itself) (testdata/creds.yaml,
// testdata/creds_probe.py). The origin logs the credential headers it
// receives; the test shows, from the Guest:
//
//   - a matched request that carries the header leaves the gateway with
//     prefix + secret, on an inspected TLS host and on an opted-in cleartext
//     rule; the Guest's Placeholder never reaches the origin;
//   - a matched request without the header gets nothing injected and is
//     forwarded; a route-denied request is not forwarded;
//   - another allowed host, and the same host through a tlsPassthrough rule,
//     receive the Guest's Placeholder unchanged and never the secret;
//   - a Secret with no label is injected (the grant alone decides), its
//     trailing newline trimmed; a missing Secret or key gets 403
//     credential_refused and a value with an inner control character 503
//     credential_unavailable, neither forwarded, and the decision event
//     names no failure; a repeated credential header is overwritten, so the
//     origin sees the secret exactly once;
//   - an Audit policy's would-deny request (a route miss) is forwarded with
//     the Placeholder unchanged; its matched routes are injected (D43);
//   - the provider down gives 503, and the request is not forwarded;
//   - a rotated Secret is injected from the next request on, and a deleted
//     Secret stops being injected at once (no cache);
//   - a second policy giving the host a different credential rejects both:
//     the host is denied until it is gone;
//   - the API server refuses a credential on an http rule without
//     allowCleartextCredential, a prefix with CR or LF, and the Host header;
//   - no secret value appears in any response the Guest got, in the logs
//     of boxe-egress (every container), boxe-credprovider-k8s or boxe-node,
//     in their metrics, or in the namespace's events.
//
// It sets ConfigMap boxe-system/boxe-egress-upstream-ca to the origin's CA
// and restarts boxe-egress, and scales boxe-credprovider-k8s to zero for a
// while; both are restored at the end, even on failure. Needs the stack
// deployed with this package's CRD and images. BOXE_E2E_KEEP=1 keeps the
// namespace.
//
//	go test -tags e2e ./test/e2e/ -run Credentials -count=1 -v
package e2e

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	hcNS  = "boxe-e2e-creds"
	hcPod = "creds-guest"
)

func hcHost(svc string) string { return svc + "." + hcNS + ".svc.cluster.local" }

func hcRandom(prefix string) string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return prefix + hex.EncodeToString(b)
}

// hcOriginPKI writes a CA and a certificate for every origin name.
func hcOriginPKI(t *testing.T, dir string, names []string) (caFile, certFile, keyFile string) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "boxe e2e creds origin CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(48 * time.Hour), IsCA: true,
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "boxe e2e creds origin"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(48 * time.Hour), DNSNames: names,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, key.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalPKCS8PrivateKey(key)
	caFile, certFile, keyFile = filepath.Join(dir, "ca.pem"), filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	for f, b := range map[string][]byte{
		caFile:   pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		certFile: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		keyFile:  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
	} {
		if err := os.WriteFile(f, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return caFile, certFile, keyFile
}

func hcBash(t *testing.T, script string) {
	t.Helper()
	cmd := exec.Command("bash", "-c", "set -e\n"+script)
	cmd.Dir = dlRoot
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s\n%s", err, script, out)
	}
}

// hcSecret creates or replaces a Secret with one key. The value goes
// through a file, never a command line.
func hcSecret(t *testing.T, name, key, value string) {
	t.Helper()
	hcSecretIn(t, hcNS, name, key, value)
}

// hcSecretIn is hcSecret in namespace ns.
func hcSecretIn(t *testing.T, ns, name, key, value string) {
	t.Helper()
	f := filepath.Join(t.TempDir(), key)
	if err := os.WriteFile(f, []byte(value), 0o600); err != nil {
		t.Fatal(err)
	}
	hcBash(t, fmt.Sprintf(`kubectl --context %[1]s -n %[2]s create secret generic %[3]s --from-file=%[4]s=%[5]s --dry-run=client -o yaml | kubectl --context %[1]s apply -f - >/dev/null`,
		dlCtx, ns, name, key, f))
}

type hcResult struct {
	Status  int        `json:"status"`
	Reason  string     `json:"reason"`
	Headers [][]string `json:"headers"`
	Body    string     `json:"body"`
	Error   string     `json:"error"`
	raw     string
}

// hcGuestSaw collects everything the Guest received, for the leak check.
var hcGuestSaw strings.Builder

func hcProbe(t *testing.T, mode, host string, port int, method, target string, headers ...string) hcResult {
	t.Helper()
	args := append([]string{"-n", hcNS, "exec", hcPod, "-c", "c", "--", "python3", "/t/creds_probe.py", mode, host, fmt.Sprint(port), method, target}, headers...)
	out, err := dlTry(args...)
	hcGuestSaw.WriteString(out)
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "{") {
			var r hcResult
			if json.Unmarshal([]byte(l), &r) == nil {
				r.raw = l
				return r
			}
		}
	}
	t.Fatalf("probe %s %s %d %s %s: %v\n%s", mode, host, port, method, target, err, out)
	return hcResult{}
}

type hcSeen struct {
	Port    int                 `json:"port"`
	Method  string              `json:"method"`
	Path    string              `json:"path"`
	Host    string              `json:"host"`
	Headers map[string][]string `json:"headers"`
}

// hcOrigin returns what the origin received for path (paths are unique per
// case).
func hcOrigin(t *testing.T, path string) []hcSeen {
	t.Helper()
	logs := dlKubectl(t, "-n", hcNS, "logs", "cred-origin")
	var out []hcSeen
	for _, l := range strings.Split(logs, "\n") {
		var s hcSeen
		if json.Unmarshal([]byte(l), &s) == nil && s.Path == path {
			out = append(out, s)
		}
	}
	return out
}

// hcEvent returns the one request event for host and path since t0.
func hcEvent(t *testing.T, since time.Time, host, path string) map[string]any {
	t.Helper()
	var found []map[string]any
	deadline := time.Now().Add(20 * time.Second)
	for {
		found = nil
		for _, ev := range dlLines(t, "boxe.decision", since) {
			if dlStr(ev, "stage") == "request" && dlStr(ev, "destination.host") == host && dlStr(ev, "request.path") == path {
				found = append(found, ev)
			}
		}
		if len(found) > 0 || time.Now().After(deadline) {
			break
		}
		time.Sleep(time.Second)
	}
	if len(found) != 1 {
		t.Fatalf("%d request events for %s %s, want 1", len(found), host, path)
	}
	return found[0]
}

func hcExpect(t *testing.T, ev map[string]any, want map[string]string) {
	t.Helper()
	for k, v := range want {
		if got := dlStr(ev, k); got != v {
			t.Errorf("event %s = %q, want %q", k, got, v)
		}
	}
}

// Disruptive, runs alone: scales and restarts components and replaces boxe-egress-upstream-ca.
func TestCredentials(t *testing.T) {
	for _, d := range []string{"deploy/boxe-egress", "deploy/boxe-credprovider-k8s", "ds/boxe-node"} {
		dlKubectl(t, "-n", dlInstallNS, "rollout", "status", d, "--timeout=120s")
	}
	replicas := strings.TrimSpace(dlKubectl(t, "-n", dlInstallNS, "get", "deploy/boxe-credprovider-k8s", "-o", "jsonpath={.spec.replicas}"))
	t.Cleanup(func() {
		_, _ = dlTry("-n", dlInstallNS, "scale", "deploy/boxe-credprovider-k8s", "--replicas="+replicas)
		_, _ = dlTry("-n", dlInstallNS, "rollout", "status", "deploy/boxe-credprovider-k8s", "--timeout=120s")
		if os.Getenv("BOXE_E2E_KEEP") == "" {
			_, _ = dlTry("delete", "namespace", hcNS, "--ignore-not-found", "--wait=false")
		}
		_, _ = dlTry("-n", dlInstallNS, "delete", "configmap", "boxe-egress-upstream-ca", "--ignore-not-found")
		_, _ = dlTry("-n", dlInstallNS, "rollout", "restart", "deploy/boxe-egress")
		_, _ = dlTry("-n", dlInstallNS, "rollout", "status", "deploy/boxe-egress", "--timeout=180s")
	})

	secrets := map[string]string{
		"token":      hcRandom("boxe-e2e-token-"),
		"token2":     hcRandom("boxe-e2e-rotated-"),
		"key":        hcRandom("boxe-e2e-key-"),
		"unlabelled": hcRandom("boxe-e2e-unlabelled-"),
		"badvalue":   hcRandom("boxe-e2e-badvalue-"),
	}
	var names []string
	for _, s := range []string{"cred-origin", "cred-other", "cred-unlabelled", "cred-missing", "cred-badvalue", "cred-nokey", "cred-audit"} {
		names = append(names, hcHost(s))
	}
	pki := t.TempDir()
	caFile, certFile, keyFile := hcOriginPKI(t, pki, names)
	hcBash(t, fmt.Sprintf(`
kubectl --context %[1]s create namespace %[2]s --dry-run=client -o yaml | kubectl --context %[1]s apply -f - >/dev/null
kubectl --context %[1]s -n %[2]s create secret tls cred-origin-tls --cert=%[3]s --key=%[4]s --dry-run=client -o yaml | kubectl --context %[1]s apply -f - >/dev/null
kubectl --context %[1]s -n %[2]s create configmap creds-probe --from-file=creds_probe.py=test/e2e/testdata/creds_probe.py --dry-run=client -o yaml | kubectl --context %[1]s apply -f - >/dev/null
kubectl --context %[1]s -n %[5]s create configmap boxe-egress-upstream-ca --from-file=ca.pem=%[6]s --dry-run=client -o yaml | kubectl --context %[1]s apply -f - >/dev/null`,
		dlCtx, hcNS, certFile, keyFile, dlInstallNS, caFile))
	hcSecret(t, "cr-token", "token", secrets["token"])
	hcSecret(t, "cr-key", "key", secrets["key"])
	// No label, and a trailing newline the gateway trims.
	hcSecret(t, "cr-unlabelled", "token", secrets["unlabelled"]+"\n")
	// An inner control character the gateway cannot write.
	hcSecret(t, "cr-badvalue", "token", secrets["badvalue"]+"\x01x")
	// The provider grants nothing by default, not even the Sandbox's
	// own namespace.
	e2eGrant(t, hcNS, hcNS)
	dlKubectl(t, "-n", dlInstallNS, "rollout", "restart", "deploy/boxe-egress")
	dlKubectl(t, "-n", dlInstallNS, "rollout", "status", "deploy/boxe-egress", "--timeout=180s")
	dlKubectl(t, "apply", "-f", "test/e2e/testdata/creds.yaml")
	if got := dlKubectl(t, "-n", hcNS, "get", "egresspolicy", "cr-main", "-o", "jsonpath={.spec.rules[0].https.effects.replaceHeaders[0].prefix}"); got != "Bearer " {
		t.Fatalf("credential not stored as written (%q): is the CRD current?", got)
	}

	dlEventually(t, 5*time.Minute, "Sandbox pod exists", func() (bool, string) {
		out, err := dlTry("-n", hcNS, "get", "pod", hcPod)
		return err == nil, out
	})
	dlKubectl(t, "-n", hcNS, "wait", "pod/"+hcPod, "pod/cred-origin", "--for=condition=Ready", "--timeout=300s")
	origin := hcHost("cred-origin")
	dlEventually(t, 2*time.Minute, "first request through the gateway", func() (bool, string) {
		r := hcProbe(t, "tls", hcHost("cred-other"), 443, "GET", "/warmup")
		return r.Status == 200 && strings.Contains(r.Body, "BOXE-CRED-ORIGIN"), r.raw
	})
	since := time.Now().Add(-2 * time.Second)
	ref := map[string]string{"credential.type": "replaceHeaders"}

	t.Run("inspected TLS: prefix + secret replaces the Placeholder", func(t *testing.T) {
		r := hcProbe(t, "tls", origin, 443, "GET", "/ok/inject", "Authorization: Bearer placeholder-inject")
		if r.Status != 200 || r.Reason != "" || !strings.Contains(r.Body, "BOXE-CRED-ORIGIN") {
			t.Fatalf("response %s", r.raw)
		}
		seen := hcOrigin(t, "/ok/inject")
		if len(seen) != 1 || strings.Join(seen[0].Headers["authorization"], "|") != "Bearer "+secrets["token"] || seen[0].Port != 8443 {
			t.Fatalf("origin saw %+v, want exactly one Authorization: Bearer <secret>", seen)
		}
		hcExpect(t, hcEvent(t, since, origin, "/ok/inject"), hcMerge(ref, map[string]string{"decision": "allow", "reason": "rule_matched",
			"rule.index": "0", "credential.injected": "true", "credential.headers.authorization.injected": "true",
			"credential.headers.authorization.credential_uri": "boxe-secret://k8s.boxe.dev/" + hcNS + "/cr-token/token",
			"credential.headers.authorization.provider":       "k8s.boxe.dev", "credential.failure": "",
			"credential.headers.authorization.failure": ""}))
	})

	t.Run("an unlabelled Secret is injected, its trailing newline trimmed", func(t *testing.T) {
		host := hcHost("cred-unlabelled")
		r := hcProbe(t, "tls", host, 443, "GET", "/ok/unlabelled", "Authorization: Bearer placeholder-unlabelled")
		if r.Status != 200 {
			t.Fatalf("response %s", r.raw)
		}
		seen := hcOrigin(t, "/ok/unlabelled")
		if len(seen) != 1 || strings.Join(seen[0].Headers["authorization"], "|") != "Bearer "+secrets["unlabelled"] {
			t.Fatalf("origin saw %+v, want exactly Authorization: Bearer <secret> with no newline", seen)
		}
	})

	t.Run("cleartext, opted in", func(t *testing.T) {
		r := hcProbe(t, "http", origin, 80, "POST", "/clear/inject", "X-Api-Key: placeholder-clear")
		if r.Status != 200 {
			t.Fatalf("response %s", r.raw)
		}
		seen := hcOrigin(t, "/clear/inject")
		if len(seen) != 1 || strings.Join(seen[0].Headers["x-api-key"], "|") != secrets["key"] || len(seen[0].Headers["authorization"]) != 0 {
			t.Fatalf("origin saw %+v", seen)
		}
		hcExpect(t, hcEvent(t, since, origin, "/clear/inject"), map[string]string{"rule.index": "1", "rule.type": "http",
			"credential.injected": "true", "credential.headers.x-api-key.injected": "true",
			"credential.headers.x-api-key.credential_uri": "boxe-secret://k8s.boxe.dev/" + hcNS + "/cr-key/key"})
	})

	t.Run("without the header nothing is injected", func(t *testing.T) {
		r := hcProbe(t, "tls", origin, 443, "GET", "/ok/noheader", "X-Other: 1")
		if r.Status != 200 {
			t.Fatalf("response %s", r.raw)
		}
		seen := hcOrigin(t, "/ok/noheader")
		if len(seen) != 1 || len(seen[0].Headers["authorization"]) != 0 {
			t.Fatalf("origin saw %+v, want no Authorization", seen)
		}
		hcExpect(t, hcEvent(t, since, origin, "/ok/noheader"), map[string]string{"decision": "allow", "credential.injected": "false"})
	})

	t.Run("a route-denied request is not forwarded", func(t *testing.T) {
		r := hcProbe(t, "tls", origin, 443, "GET", "/denied/route", "Authorization: Bearer placeholder-route")
		if r.Status != 403 || r.Reason != "route_not_matched" {
			t.Fatalf("response %s", r.raw)
		}
		if seen := hcOrigin(t, "/denied/route"); len(seen) != 0 {
			t.Fatalf("origin saw %+v", seen)
		}
		hcExpect(t, hcEvent(t, since, origin, "/denied/route"), map[string]string{"reason": "route_not_matched", "credential.type": ""})
	})

	t.Run("another allowed host gets the Placeholder unchanged", func(t *testing.T) {
		r := hcProbe(t, "tls", hcHost("cred-other"), 443, "GET", "/other/host", "Authorization: Bearer placeholder-other")
		if r.Status != 200 {
			t.Fatalf("response %s", r.raw)
		}
		seen := hcOrigin(t, "/other/host")
		if len(seen) != 1 || strings.Join(seen[0].Headers["authorization"], "|") != "Bearer placeholder-other" {
			t.Fatalf("origin saw %+v", seen)
		}
	})

	t.Run("the same host through a passthrough rule gets the Placeholder unchanged", func(t *testing.T) {
		r := hcProbe(t, "pass", origin, 8443, "GET", "/pass/host", "Authorization: Bearer placeholder-pass")
		if r.Status != 200 {
			t.Fatalf("response %s", r.raw)
		}
		seen := hcOrigin(t, "/pass/host")
		if len(seen) != 1 || strings.Join(seen[0].Headers["authorization"], "|") != "Bearer placeholder-pass" {
			t.Fatalf("origin saw %+v", seen)
		}
	})

	for _, c := range []struct {
		name, svc string
		status    int
		reason    string
	}{
		{"missing Secret", "cred-missing", 403, "credential_refused"},
		{"missing key", "cred-nokey", 403, "credential_refused"},
		{"value with an inner control character", "cred-badvalue", 503, "credential_unavailable"},
	} {
		t.Run(fmt.Sprintf("%s: %d, not forwarded", c.name, c.status), func(t *testing.T) {
			path := "/refused/" + c.svc
			r := hcProbe(t, "tls", hcHost(c.svc), 443, "GET", path, "Authorization: Bearer placeholder-refused")
			if r.Status != c.status || r.Reason != c.reason {
				t.Fatalf("response %s", r.raw)
			}
			if seen := hcOrigin(t, path); len(seen) != 0 {
				t.Fatalf("origin saw %+v", seen)
			}
			hcExpect(t, hcEvent(t, since, hcHost(c.svc), path), map[string]string{"decision": "deny", "reason": c.reason,
				"verdict": "Inspect", "credential.injected": "false", "credential.failure": "",
				"credential.headers.authorization.failure": ""})
		})
	}

	t.Run("Audit: a would-deny route miss is forwarded without the secret (D43)", func(t *testing.T) {
		audit := hcHost("cred-audit")
		r := hcProbe(t, "tls", audit, 443, "GET", "/miss/audit", "Authorization: Bearer placeholder-audit")
		if r.Status != 200 {
			t.Fatalf("response %s", r.raw)
		}
		seen := hcOrigin(t, "/miss/audit")
		if len(seen) != 1 || strings.Join(seen[0].Headers["authorization"], "|") != "Bearer placeholder-audit" {
			t.Fatalf("origin saw %+v, want the Placeholder unchanged", seen)
		}
		hcExpect(t, hcEvent(t, since, audit, "/miss/audit"), map[string]string{"decision": "allow", "would_deny": "true",
			"mode": "Audit", "reason": "route_not_matched", "credential.type": ""})
		r = hcProbe(t, "tls", audit, 443, "GET", "/ok/audit", "Authorization: Bearer placeholder-audit-ok")
		seen = hcOrigin(t, "/ok/audit")
		if r.Status != 200 || len(seen) != 1 || strings.Join(seen[0].Headers["authorization"], "|") != "Bearer "+secrets["token"] {
			t.Fatalf("Audit, matched route: %s, origin saw %+v", r.raw, seen)
		}
	})

	// A header the Guest sends twice is overwritten: every value the Guest
	// sent is replaced, and the origin sees the secret exactly once.
	t.Run("a repeated credential header is overwritten", func(t *testing.T) {
		r := hcProbe(t, "http", origin, 80, "GET", "/clear/repeated", "X-Api-Key: a", "X-Api-Key: b")
		if r.Status != 200 {
			t.Fatalf("response %s", r.raw)
		}
		seen := hcOrigin(t, "/clear/repeated")
		if len(seen) != 1 || len(seen[0].Headers["x-api-key"]) != 1 || seen[0].Headers["x-api-key"][0] != secrets["key"] {
			t.Fatalf("origin saw %+v, want exactly one X-Api-Key: <secret>", seen)
		}
		hcExpect(t, hcEvent(t, since, origin, "/clear/repeated"), map[string]string{"credential.injected": "true"})
	})
	t.Run("a repeated Authorization is overwritten", func(t *testing.T) {
		r := hcProbe(t, "tls", origin, 443, "GET", "/ok/repeated", "Authorization: Bearer a", "Authorization: Bearer b")
		seen := hcOrigin(t, "/ok/repeated")
		if r.Status != 200 || len(seen) != 1 || strings.Join(seen[0].Headers["authorization"], "|") != "Bearer "+secrets["token"] {
			t.Fatalf("response %s, origin saw %+v", r.raw, seen)
		}
	})

	t.Run("rotation and deletion take effect on the next request", func(t *testing.T) {
		hcSecret(t, "cr-token", "token", secrets["token2"])
		var got string
		dlEventually(t, 30*time.Second, "the rotated value is injected", func() (bool, string) {
			path := hcRandom("/ok/rotated-")
			r := hcProbe(t, "tls", origin, 443, "GET", path, "Authorization: Bearer placeholder-rotate")
			seen := hcOrigin(t, path)
			if r.Status != 200 || len(seen) != 1 {
				return false, r.raw
			}
			got = strings.Join(seen[0].Headers["authorization"], "|")
			return got == "Bearer "+secrets["token2"], "origin saw a different value"
		})
		start := time.Now()
		dlKubectl(t, "-n", hcNS, "delete", "secret", "cr-token")
		dlEventually(t, 30*time.Second, "a deleted Secret is no longer injected", func() (bool, string) {
			path := hcRandom("/ok/deleted-")
			r := hcProbe(t, "tls", origin, 443, "GET", path, "Authorization: Bearer placeholder-deleted")
			if seen := hcOrigin(t, path); len(seen) != 0 && strings.Join(seen[0].Headers["authorization"], "|") != "Bearer "+secrets["token2"] {
				t.Fatalf("origin saw an unexpected value %+v", seen)
			}
			return r.Status == 403 && r.Reason == "credential_refused", r.raw
		})
		// No cache (D12): the first request after the change sees it, so
		// well inside the policy cache's bound.
		if d := time.Since(start); d > 15*time.Second {
			t.Errorf("deletion took %s to take effect", d)
		}
		hcSecret(t, "cr-token", "token", secrets["token2"])
	})

	t.Run("provider unavailable: 503, not forwarded", func(t *testing.T) {
		dlKubectl(t, "-n", dlInstallNS, "scale", "deploy/boxe-credprovider-k8s", "--replicas=0")
		dlEventually(t, 2*time.Minute, "no provider pod left", func() (bool, string) {
			out, _ := dlTry("-n", dlInstallNS, "get", "pods", "-l", "app.kubernetes.io/name=boxe-credprovider-k8s", "-o", "name")
			return strings.TrimSpace(out) == "", out
		})
		r := hcProbe(t, "tls", origin, 443, "GET", "/ok/unavailable", "Authorization: Bearer placeholder-unavailable")
		if r.Status != 503 || r.Reason != "credential_unavailable" {
			t.Errorf("response %s", r.raw)
		}
		if seen := hcOrigin(t, "/ok/unavailable"); len(seen) != 0 {
			t.Errorf("origin saw %+v", seen)
		}
		hcExpect(t, hcEvent(t, since, origin, "/ok/unavailable"), map[string]string{"reason": "credential_unavailable", "credential.failure": ""})
		dlKubectl(t, "-n", dlInstallNS, "scale", "deploy/boxe-credprovider-k8s", "--replicas="+replicas)
		dlKubectl(t, "-n", dlInstallNS, "rollout", "status", "deploy/boxe-credprovider-k8s", "--timeout=120s")
		dlEventually(t, time.Minute, "injection again", func() (bool, string) {
			r := hcProbe(t, "tls", origin, 443, "GET", "/ok/back", "Authorization: Bearer placeholder-back")
			return r.Status == 200, r.raw
		})
	})

	t.Run("two policies with different credentials for one host: both rejected", func(t *testing.T) {
		conflict := fmt.Sprintf(`apiVersion: boxe.samueltorres.github.io/v1alpha1
kind: EgressPolicy
metadata: {name: cr-conflict, namespace: %s}
spec:
  sandboxSelector: {matchLabels: {boxe.dev/profile: creds-e2e}}
  rules:
  - http:
      hosts: [%s]
      allowCleartextCredential: true
      effects:
        replaceHeaders: [{header: x-api-key, credentialUri: "boxe-secret://k8s.boxe.dev/%s/cr-token/token"}]
`, hcNS, origin, hcNS)
		f := filepath.Join(t.TempDir(), "conflict.yaml")
		if err := os.WriteFile(f, []byte(conflict), 0o600); err != nil {
			t.Fatal(err)
		}
		dlKubectl(t, "apply", "-f", f)
		var r hcResult
		dlEventually(t, 30*time.Second, "the host is denied as rejected", func() (bool, string) {
			r = hcProbe(t, "http", origin, 80, "GET", hcRandom("/clear/conflict-"), "X-Api-Key: placeholder-conflict")
			return r.Status == 403 && r.Reason == "policy_rejected", r.raw
		})
		// A rejected policy allows nothing and keeps denying every host it
		// names: cr-main's TLS host is closed (deny_tls) too.
		if r := hcProbe(t, "tls", origin, 443, "GET", "/ok/during-conflict", "Authorization: Bearer x"); r.Status != 403 && r.Status != 0 {
			t.Errorf("TLS during the conflict: %s", r.raw)
		}
		for _, s := range hcOriginAll(t) {
			if strings.HasPrefix(s.Path, "/clear/conflict-") || s.Path == "/ok/during-conflict" {
				t.Errorf("origin saw %+v during the conflict", s)
			}
		}
		dlKubectl(t, "-n", hcNS, "delete", "egresspolicy", "cr-conflict")
		dlEventually(t, 30*time.Second, "allowed again", func() (bool, string) {
			r := hcProbe(t, "http", origin, 80, "GET", "/clear/after-conflict", "X-Api-Key: p")
			return r.Status == 200, r.raw
		})
	})

	t.Run("admission refuses unsafe credentials", func(t *testing.T) {
		for _, c := range []struct{ name, rule, want string }{
			{"http without opt-in", `{http: {hosts: [a.example.com], effects: {replaceHeaders: [{header: x-api-key, credentialUri: "boxe-secret://k8s.boxe.dev/n/s/k"}]}}}`, "allowCleartextCredential"},
			{"prefix with LF", `{https: {hosts: [a.example.com], effects: {replaceHeaders: [{header: authorization, prefix: "Bearer\n", credentialUri: "boxe-secret://k8s.boxe.dev/n/s/k"}]}}}`, "prefix"},
			{"prefix with CR", `{https: {hosts: [a.example.com], effects: {replaceHeaders: [{header: authorization, prefix: "a\rb", credentialUri: "boxe-secret://k8s.boxe.dev/n/s/k"}]}}}`, "prefix"},
			{"the Host header", `{https: {hosts: [a.example.com], effects: {replaceHeaders: [{header: Host, credentialUri: "boxe-secret://k8s.boxe.dev/n/s/k"}]}}}`, "cannot carry a credential"},
			{"a URI with a query", `{https: {hosts: [a.example.com], effects: {replaceHeaders: [{header: x, credentialUri: "boxe-secret://k8s.boxe.dev/n/s/k?x"}]}}}`, "credentialUri"},
		} {
			doc := fmt.Sprintf("apiVersion: boxe.samueltorres.github.io/v1alpha1\nkind: EgressPolicy\nmetadata: {name: cr-bad, namespace: %s}\nspec:\n  sandboxSelector: {}\n  rules: [%s]\n", hcNS, c.rule)
			f := filepath.Join(t.TempDir(), "bad.yaml")
			if err := os.WriteFile(f, []byte(doc), 0o600); err != nil {
				t.Fatal(err)
			}
			out, err := dlTry("apply", "--dry-run=server", "--validate=strict", "-f", f)
			if err == nil || !strings.Contains(out, c.want) {
				t.Errorf("%s: err %v, output %q, want a refusal mentioning %q", c.name, err, out, c.want)
			}
		}
		// D82: the schema is non-pruning, so the API server accepts the old
		// credential field and keeps it; boxe rejects such a policy as
		// Invalid (TestWatcherCRDSkewGuard) and boxectl lint reports it.
		doc := fmt.Sprintf("apiVersion: boxe.samueltorres.github.io/v1alpha1\nkind: EgressPolicy\nmetadata: {name: cr-bad, namespace: %s}\nspec:\n  sandboxSelector: {}\n  rules: [{https: {hosts: [a.example.com], credential: {header: {name: x, secretRef: {name: s, key: k}}}}}]\n", hcNS)
		f := filepath.Join(t.TempDir(), "old.yaml")
		if err := os.WriteFile(f, []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := dlTry("apply", "--dry-run=server", "--validate=strict", "-f", f); err != nil {
			t.Errorf("the old secretRef: %v, want accepted by the API server (D82)\n%s", err, out)
		}
		lint := exec.Command("go", "run", "./cmd/boxectl", "lint", "-f", f)
		lint.Dir = dlRoot
		if out, err := lint.CombinedOutput(); err == nil || !strings.Contains(string(out), "unknown field") {
			t.Errorf("boxectl lint of the old secretRef: %v, want it reported as an unknown field\n%s", err, out)
		}
	})

	t.Run("no secret in any log, metric, event or response", func(t *testing.T) {
		var corpus strings.Builder
		corpus.WriteString(hcGuestSaw.String())
		for _, sel := range []struct{ selector, container string }{
			{"app.kubernetes.io/name=boxe-egress", "extproc"},
			{"app.kubernetes.io/name=boxe-egress", "envoy"},
			{"app.kubernetes.io/name=boxe-egress", "certminter"},
			{"app.kubernetes.io/name=boxe-credprovider-k8s", "server"},
			{"app.kubernetes.io/name=boxe-node", ""},
		} {
			for _, p := range dlPods(t, sel.selector) {
				args := []string{"-n", dlInstallNS, "logs", p, "--since-time=" + since.Add(-time.Minute).UTC().Format(time.RFC3339)}
				if sel.container != "" {
					args = append(args, "-c", sel.container)
				} else {
					args = append(args, "--all-containers")
				}
				out, err := dlTry(args...)
				if err != nil {
					t.Errorf("logs %s %s: %v", p, sel.container, err)
				}
				corpus.WriteString(out)
			}
		}
		for _, p := range dlPods(t, "app.kubernetes.io/name=boxe-egress") {
			corpus.WriteString(dlKubectl(t, "get", "--raw", fmt.Sprintf("/api/v1/namespaces/%s/pods/%s:9091/proxy/metrics", dlInstallNS, p)))
		}
		corpus.WriteString(dlKubectl(t, "-n", hcNS, "get", "events", "-o", "json"))
		corpus.WriteString(dlKubectl(t, "-n", dlInstallNS, "get", "events", "-o", "json"))
		all := corpus.String()
		// The scan covers every outcome this test caused (D56): each one is
		// in the metrics, and its events, logs and responses are in the
		// corpus.
		for _, result := range []string{"ok", "403", "503"} {
			if !strings.Contains(all, `boxe_credential_fetches_total{result="`+result+`"}`) {
				t.Errorf("no boxe_credential_fetches_total for %s", result)
			}
		}
		for _, reason := range []string{"credential_refused", "credential_unavailable"} {
			if !strings.Contains(all, reason) {
				t.Errorf("the scanned corpus holds no %s", reason)
			}
		}
		if !strings.Contains(all, "boxe_credential_fetch_duration_seconds_bucket") {
			t.Errorf("no fetch-latency histogram")
		}
		for name, v := range secrets {
			if strings.Contains(all, v) {
				t.Errorf("secret %s found in a log, metric, event or response", name)
			}
		}
	})
}

func hcOriginAll(t *testing.T) []hcSeen {
	t.Helper()
	var out []hcSeen
	for _, l := range strings.Split(dlKubectl(t, "-n", hcNS, "logs", "cred-origin"), "\n") {
		var s hcSeen
		if json.Unmarshal([]byte(l), &s) == nil && s.Path != "" {
			out = append(out, s)
		}
	}
	return out
}

func hcMerge(a, b map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range a {
		out[k] = v
	}
	for k, v := range b {
		out[k] = v
	}
	return out
}
