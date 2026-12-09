//go:build e2e

// End-to-end: credential URIs, the k8s provider's namespace policy,
// replaceHeaders and sandboxJwt, from inside a Kata Guest through
// boxe-node's Tunnel and boxe-egress (test/e2e/curi). The test shows, from
// the Guest:
//
//   - a namespace-policy grant of boxe-e2e-curi-shared to boxe-e2e-curi
//     lets the Sandbox's requests carry a Secret of that other namespace
//     (an organisation's shared key), named by boxe-secret://k8s.boxe.dev/...;
//   - removing the grant, then restarting the provider (which reads the
//     policy at start), refuses the next request (403 credential_refused,
//     with no failure named in the event); granting again serves it again;
//   - any Secret in the granted namespace is served, with no label on it;
//     a grant narrowed by a secretSelector serves only the Secrets that
//     carry its labels;
//   - a URI whose host the install's credentialProviders does not select
//     is refused, 500 credential_provider_unknown, and no provider is
//     called;
//   - two headers are replaced in one request, each with its own value;
//   - a sandboxJwt header reaches an upstream that verifies it against the
//     boxe issuer's JWKS (signature, iss, aud, lifetime) and names this
//     Sandbox as sub, beside a provider's secret in another header;
//   - no secret value and no token reaches the Guest: not in any response,
//     its environment or its files, nor in the logs of boxe-egress,
//     boxe-node or the k8s provider.
//
// Namespaces boxe-e2e-curi and boxe-e2e-curi-shared are deleted afterwards
// (BOXE_E2E_KEEP=1 keeps them), and the grant is removed.
//
//	go test -tags e2e ./test/e2e/ -run CredentialURIs -count=1 -v
package e2e

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

const (
	cuNS       = "boxe-e2e-curi"
	cuSharedNS = "boxe-e2e-curi-shared"
	cuPod      = "cu-guest"
	cuSPIFFE   = "spiffe://boxe.local/ns/" + cuNS + "/sandbox/" + cuPod
)

func cuHost(svc string) string { return svc + "." + cuNS + ".svc.cluster.local" }

func cuSHA(v string) string {
	s := sha256.Sum256([]byte(v))
	return hex.EncodeToString(s[:])
}

// cuGuestSaw is everything the Guest received, for the leak scan.
var cuGuestSaw strings.Builder

// cuProbe sends one cleartext request from the Guest (creds_probe.py).
func cuProbe(t *testing.T, host, path string, headers ...string) hcResult {
	t.Helper()
	args := append([]string{"-n", cuNS, "exec", cuPod, "-c", "c", "--", "python3", "/t/creds_probe.py", "http", host, "80", "GET", path}, headers...)
	out, err := dlTry(args...)
	cuGuestSaw.WriteString(out)
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "{") {
			var r hcResult
			if json.Unmarshal([]byte(l), &r) == nil {
				r.raw = l
				return r
			}
		}
	}
	t.Fatalf("probe %s %s: %v\n%s", host, path, err, out)
	return hcResult{}
}

type cuSeen struct {
	Method string              `json:"method"`
	Path   string              `json:"path"`
	SHA    map[string][]string `json:"sha256"`
	JWT    *struct {
		OK       bool              `json:"ok"`
		Error    string            `json:"error"`
		Sub      string            `json:"sub"`
		Sandbox  map[string]string `json:"sandbox"`
		Lifetime float64           `json:"lifetime"`
	} `json:"jwt"`
}

// cuOrigin is what the origin received for path (paths are unique).
func cuOrigin(t *testing.T, path string) []cuSeen {
	t.Helper()
	var out []cuSeen
	for _, l := range strings.Split(dlKubectl(t, "-n", cuNS, "logs", "cu-origin"), "\n") {
		var s cuSeen
		if json.Unmarshal([]byte(l), &s) == nil && s.Path == path {
			out = append(out, s)
		}
	}
	return out
}

// Disruptive, runs alone: revoking and re-granting restarts the k8s provider,
// which TestCredentials and TestGatePhase2 use in the parallel phase.
func TestCredentialURIs(t *testing.T) {
	for _, d := range []string{"deploy/boxe-egress", "deploy/boxe-credprovider-k8s", "deploy/boxe-identity", "ds/boxe-node"} {
		dlKubectl(t, "-n", dlInstallNS, "rollout", "status", d, "--timeout=120s")
	}
	t.Cleanup(func() {
		if os.Getenv("BOXE_E2E_KEEP") == "" {
			_, _ = dlTry("delete", "namespace", cuNS, cuSharedNS, "--ignore-not-found", "--wait=false")
		}
	})
	secrets := map[string]string{
		"key":        hcRandom("boxe-e2e-curi-key-"),
		"token":      hcRandom("boxe-e2e-curi-token-"),
		"unlabelled": hcRandom("boxe-e2e-curi-unlabelled-"),
	}
	e2eCreateTeamNS(t, cuNS)
	hcBash(t, fmt.Sprintf(`
for ns in %[2]s %[3]s; do kubectl --context %[1]s create namespace $ns --dry-run=client -o yaml | kubectl --context %[1]s apply -f - >/dev/null; done
kubectl --context %[1]s -n %[2]s create configmap cu-scripts --from-file=creds_probe.py=test/e2e/testdata/creds_probe.py --from-file=origin.py=test/e2e/curi/origin.py --dry-run=client -o yaml | kubectl --context %[1]s apply -f - >/dev/null`,
		dlCtx, cuNS, cuSharedNS))
	// The shared Secrets live in another namespace than the Sandbox, as an
	// organisation-wide key would.
	f := t.TempDir()
	for k, v := range map[string]string{"key": secrets["key"], "token": secrets["token"], "unlabelled": secrets["unlabelled"]} {
		if err := os.WriteFile(f+"/"+k, []byte(v), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	hcBash(t, fmt.Sprintf(`
kubectl --context %[1]s -n %[2]s create secret generic cu-shared --from-file=key=%[3]s/key --from-file=token=%[3]s/token --dry-run=client -o yaml | kubectl --context %[1]s label --local -f - boxe.dev/e2e-curi=shared -o yaml | kubectl --context %[1]s apply -f - >/dev/null
kubectl --context %[1]s -n %[2]s create secret generic cu-unlabelled --from-file=key=%[3]s/unlabelled --dry-run=client -o yaml | kubectl --context %[1]s apply -f - >/dev/null`,
		dlCtx, cuSharedNS, f))
	e2eGrant(t, cuNS, cuSharedNS)
	dlKubectl(t, append(asBoxeController, "apply", "-f", "test/e2e/curi/manifests.yaml")...)
	if got := dlKubectl(t, "-n", cuNS, "get", "egresspolicy", "cu-main", "-o", "jsonpath={.spec.rules[4].http.effects.replaceHeaders[0].sandboxJwt.expirationSeconds}"); got != "600" {
		t.Fatalf("effects not stored as written (%q): is the CRD current?", got)
	}
	dlEventually(t, 5*time.Minute, "Sandbox pod exists", func() (bool, string) {
		out, err := dlTry("-n", cuNS, "get", "pod", cuPod)
		return err == nil, out
	})
	dlKubectl(t, "-n", cuNS, "wait", "pod/"+cuPod, "pod/cu-origin", "--for=condition=Ready", "--timeout=300s")
	waitServiceEndpoints(t, cuNS, 2*time.Minute)
	shared := cuHost("cu-shared")
	dlEventually(t, 2*time.Minute, "first request through the gateway", func() (bool, string) {
		r := cuProbe(t, shared, hcRandom("/warmup-"), "X-Api-Key: placeholder")
		return r.Status == 200 && strings.Contains(r.Body, "BOXE-CURI-ORIGIN"), r.raw
	})
	since := time.Now().Add(-2 * time.Second)
	sharedURI := "boxe-secret://k8s.boxe.dev/" + cuSharedNS + "/cu-shared/key"

	t.Run("a grant enables a cross-namespace shared Secret", func(t *testing.T) {
		r := cuProbe(t, shared, "/shared/ok", "X-Api-Key: placeholder-shared")
		seen := cuOrigin(t, "/shared/ok")
		if r.Status != 200 || len(seen) != 1 || strings.Join(seen[0].SHA["x-api-key"], ",") != cuSHA(secrets["key"]) {
			t.Fatalf("response %s, origin saw %+v, want the shared key once", r.raw, seen)
		}
		hcExpect(t, hcEvent(t, since, shared, "/shared/ok"), map[string]string{"decision": "allow", "credential.type": "replaceHeaders",
			"credential.injected": "true", "credential.headers.x-api-key.credential_uri": sharedURI,
			"credential.headers.x-api-key.provider": "k8s.boxe.dev", "credential.headers.x-api-key.injected": "true"})
	})

	t.Run("removing the grant refuses it after a restart", func(t *testing.T) {
		e2eRevoke(t, cuNS)
		r := cuProbe(t, shared, "/shared/revoked", "X-Api-Key: placeholder-revoked")
		if r.Status != 403 || r.Reason != "credential_refused" {
			t.Fatalf("after the revoke: %s", r.raw)
		}
		if seen := cuOrigin(t, "/shared/revoked"); len(seen) != 0 {
			t.Fatalf("origin saw %+v", seen)
		}
		hcExpect(t, hcEvent(t, since, shared, "/shared/revoked"), map[string]string{"decision": "deny", "reason": "credential_refused",
			"credential.failure": "", "credential.headers.x-api-key.failure": ""})
		e2eRegrant(t, cuNS, cuSharedNS)
		r = cuProbe(t, shared, "/shared/regranted", "X-Api-Key: placeholder-again")
		if r.Status != 200 || len(cuOrigin(t, "/shared/regranted")) != 1 {
			t.Fatalf("granted again: %s", r.raw)
		}
	})

	t.Run("any Secret in a granted namespace is served", func(t *testing.T) {
		host := cuHost("cu-unlabelled")
		r := cuProbe(t, host, "/unlabelled", "X-Api-Key: placeholder-unlabelled")
		seen := cuOrigin(t, "/unlabelled")
		if r.Status != 200 || len(seen) != 1 || strings.Join(seen[0].SHA["x-api-key"], ",") != cuSHA(secrets["unlabelled"]) {
			t.Fatalf("response %s, origin saw %+v", r.raw, seen)
		}
	})

	t.Run("a secretSelector narrows the grant to labelled Secrets", func(t *testing.T) {
		e2eGrantSelected(t, cuNS, map[string]string{"boxe.dev/e2e-curi": "shared"}, cuSharedNS)
		r := cuProbe(t, shared, "/selected/labelled", "X-Api-Key: placeholder-labelled")
		if seen := cuOrigin(t, "/selected/labelled"); r.Status != 200 || len(seen) != 1 || strings.Join(seen[0].SHA["x-api-key"], ",") != cuSHA(secrets["key"]) {
			t.Fatalf("labelled Secret: %s, origin saw %+v", r.raw, seen)
		}
		host := cuHost("cu-unlabelled")
		r = cuProbe(t, host, "/selected/unlabelled", "X-Api-Key: placeholder-unlabelled")
		if r.Status != 403 || r.Reason != "credential_refused" || len(cuOrigin(t, "/selected/unlabelled")) != 0 {
			t.Fatalf("a Secret without the selector's label: %s", r.raw)
		}
		e2eRegrant(t, cuNS, cuSharedNS)
	})

	t.Run("an unselected provider host is refused: 500", func(t *testing.T) {
		host := cuHost("cu-unknown")
		r := cuProbe(t, host, "/unknown", "X-Api-Key: placeholder-unknown")
		if r.Status != 500 || r.Reason != "credential_provider_unknown" || len(cuOrigin(t, "/unknown")) != 0 {
			t.Fatalf("response %s", r.raw)
		}
		hcExpect(t, hcEvent(t, since, host, "/unknown"), map[string]string{"decision": "deny", "reason": "credential_provider_unknown",
			"credential.failure": "", "credential.headers.x-api-key.provider": "nobody.example.com"})
		// No provider was asked.
		for _, p := range dlPods(t, "app.kubernetes.io/name=boxe-credprovider-k8s") {
			if logs := dlKubectl(t, "-n", dlInstallNS, "logs", p, "-c", "server", "--since=10m"); strings.Contains(logs, "nobody.example.com") {
				t.Errorf("provider %s was called for an unregistered provider's URI", p)
			}
		}
	})

	t.Run("two headers replaced in one request", func(t *testing.T) {
		host := cuHost("cu-two")
		r := cuProbe(t, host, "/two", "Authorization: Bearer placeholder-a", "X-Api-Key: placeholder-b")
		seen := cuOrigin(t, "/two")
		if r.Status != 200 || len(seen) != 1 || strings.Join(seen[0].SHA["authorization"], ",") != cuSHA("Bearer "+secrets["token"]) ||
			strings.Join(seen[0].SHA["x-api-key"], ",") != cuSHA(secrets["key"]) {
			t.Fatalf("response %s, origin saw %+v", r.raw, seen)
		}
		hcExpect(t, hcEvent(t, since, host, "/two"), map[string]string{"credential.headers.authorization.injected": "true",
			"credential.headers.x-api-key.injected": "true"})
		// Only the header the request carries is replaced.
		r = cuProbe(t, host, "/two/one", "X-Api-Key: placeholder-b")
		seen = cuOrigin(t, "/two/one")
		if r.Status != 200 || len(seen) != 1 || len(seen[0].SHA["authorization"]) != 0 || strings.Join(seen[0].SHA["x-api-key"], ",") != cuSHA(secrets["key"]) {
			t.Fatalf("one header: %s, origin saw %+v", r.raw, seen)
		}
		hcExpect(t, hcEvent(t, since, host, "/two/one"), map[string]string{"credential.headers.authorization.injected": "false",
			"credential.headers.x-api-key.injected": "true"})
	})

	t.Run("sandboxJwt reaches an upstream that verifies it against the boxe JWKS", func(t *testing.T) {
		host := cuHost("cu-jwt")
		var seen []cuSeen
		var r hcResult
		dlEventually(t, time.Minute, "a verified token", func() (bool, string) {
			path := hcRandom("/jwt-")
			r = cuProbe(t, host, path, "X-Caller: placeholder", "X-Api-Key: placeholder")
			seen = cuOrigin(t, path)
			if r.Status != 200 || len(seen) != 1 || seen[0].JWT == nil {
				return false, r.raw
			}
			return seen[0].JWT.OK, fmt.Sprintf("%+v", *seen[0].JWT)
		})
		j := seen[0].JWT
		if j.Sub != cuSPIFFE || j.Sandbox["namespace"] != cuNS || j.Sandbox["sandboxName"] != cuPod || j.Lifetime != 600 {
			t.Fatalf("token claims %+v, want sub %s and a 600 s lifetime", *j, cuSPIFFE)
		}
		if strings.Join(seen[0].SHA["x-api-key"], ",") != cuSHA(secrets["key"]) {
			t.Fatalf("the secret beside the token: %+v", seen[0].SHA)
		}
		if strings.Contains(r.raw, "eyJ") {
			t.Fatalf("the Guest got a token: %s", r.raw)
		}
	})

	t.Run("the real secret never reaches the Guest", func(t *testing.T) {
		var corpus strings.Builder
		corpus.WriteString(cuGuestSaw.String())
		// The Guest's environment and files.
		guest, _ := dlTry("-n", cuNS, "exec", cuPod, "-c", "c", "--", "sh", "-c",
			"env; for f in $(find / -xdev -type f -size -1M 2>/dev/null | grep -v -e ^/proc -e ^/sys -e ^/usr -e ^/lib); do cat \"$f\" 2>/dev/null; done")
		corpus.WriteString(guest)
		for _, sel := range []string{"app.kubernetes.io/name=boxe-egress", "app.kubernetes.io/name=boxe-node", "app.kubernetes.io/name=boxe-credprovider-k8s"} {
			for _, p := range dlPods(t, sel) {
				out, _ := dlTry("-n", dlInstallNS, "logs", p, "--all-containers", "--since-time="+since.Add(-time.Minute).UTC().Format(time.RFC3339))
				corpus.WriteString(out)
			}
		}
		all := corpus.String()
		if len(guest) == 0 {
			t.Error("read nothing from the Guest")
		}
		for name, v := range secrets {
			if strings.Contains(all, v) {
				t.Errorf("secret %s found in what the Guest has or in a log", name)
			}
		}
		if strings.Contains(all, "eyJ0eXAiOiJKV1Qi") || strings.Contains(all, `"alg":"RS256"`) {
			t.Error("a Sandbox Token is in what the Guest has or in a log")
		}
		for _, reason := range []string{"credential_provider_unknown", "credential_refused"} {
			if !strings.Contains(all, reason) {
				t.Errorf("the scanned corpus holds no %s: the scan missed the refusals", reason)
			}
		}
	})
}
