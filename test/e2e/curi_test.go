//go:build e2e

// P5.9 end-to-end: credential URIs (D90), the k8s provider's grant table
// (D91), replaceHeaders (D92) and sandboxJwt (D94), from inside a Kata
// Guest through boxe-node's Tunnel and boxe-egress (test/e2e/curi). The
// test shows, from the Guest:
//
//   - a grant of boxe-e2e-curi-shared to boxe-e2e-curi lets the Sandbox's
//     requests carry a Secret of that other namespace (an organisation's
//     shared key), named by boxe-secret://k8s.boxe.dev/...;
//   - removing the grant refuses the next request (403 credential_refused,
//     NAMESPACE_NOT_GRANTED), live: the provider pods do not restart;
//     granting again serves it again;
//   - an unlabelled Secret in the granted namespace is refused
//     (SECRET_NOT_ENABLED): the grant does not replace D11;
//   - a URI whose host no install registers is refused with its own reason,
//     403 credential_provider_unknown (PROVIDER_NOT_REGISTERED), and no
//     provider is called;
//   - a CredentialProvider registers its host live: pinned to a service
//     account the server does not run as, the gateway refuses the server
//     (503 credential_unavailable) and the provider gets no RPC; re-pinned
//     to the right one, the provider is called; deleted, the host is
//     unknown again; boxe-controller marks it Accepted;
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
	cuSPIFFE   = "spiffe://boxe.local/ns/" + cuNS + "/direct/" + cuPod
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
kubectl --context %[1]s -n %[2]s create secret generic cu-shared --from-file=key=%[3]s/key --from-file=token=%[3]s/token --dry-run=client -o yaml | kubectl --context %[1]s label --local -f - boxe.dev/credential=true -o yaml | kubectl --context %[1]s apply -f - >/dev/null
kubectl --context %[1]s -n %[2]s create secret generic cu-unlabelled --from-file=key=%[3]s/unlabelled --dry-run=client -o yaml | kubectl --context %[1]s apply -f - >/dev/null`,
		dlCtx, cuSharedNS, f))
	e2eGrant(t, cuNS, cuSharedNS)
	dlKubectl(t, "apply", "-f", "test/e2e/curi/manifests.yaml")
	if got := dlKubectl(t, "-n", cuNS, "get", "egresspolicy", "cu-main", "-o", "jsonpath={.spec.rules[4].http.effects.replaceHeaders[0].sandboxJwt.expirationSeconds}"); got != "600" {
		t.Fatalf("effects not stored as written (%q): is the CRD current?", got)
	}
	dlEventually(t, 5*time.Minute, "Sandbox pod exists", func() (bool, string) {
		out, err := dlTry("-n", cuNS, "get", "pod", cuPod)
		return err == nil, out
	})
	dlKubectl(t, "-n", cuNS, "wait", "pod/"+cuPod, "pod/cu-origin", "--for=condition=Ready", "--timeout=300s")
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

	t.Run("removing the grant refuses it live, without a restart", func(t *testing.T) {
		before := cpProviderPods(t)
		e2eRevoke(t, cuNS)
		r := cuProbe(t, shared, "/shared/revoked", "X-Api-Key: placeholder-revoked")
		if r.Status != 403 || r.Reason != "credential_refused" {
			t.Fatalf("after the revoke: %s", r.raw)
		}
		if seen := cuOrigin(t, "/shared/revoked"); len(seen) != 0 {
			t.Fatalf("origin saw %+v", seen)
		}
		hcExpect(t, hcEvent(t, since, shared, "/shared/revoked"), map[string]string{"decision": "deny", "reason": "credential_refused",
			"credential.failure": "NAMESPACE_NOT_GRANTED", "credential.headers.x-api-key.failure": "NAMESPACE_NOT_GRANTED"})
		if after := cpProviderPods(t); after != before {
			t.Fatalf("provider pods changed:\nbefore %s\nafter  %s", before, after)
		}
		e2eRegrant(t, cuNS, cuSharedNS)
		r = cuProbe(t, shared, "/shared/regranted", "X-Api-Key: placeholder-again")
		if r.Status != 200 || len(cuOrigin(t, "/shared/regranted")) != 1 {
			t.Fatalf("granted again: %s", r.raw)
		}
	})

	t.Run("an unlabelled Secret in a granted namespace is refused (D11)", func(t *testing.T) {
		host := cuHost("cu-unlabelled")
		r := cuProbe(t, host, "/unlabelled", "X-Api-Key: placeholder-unlabelled")
		if r.Status != 403 || r.Reason != "credential_refused" || len(cuOrigin(t, "/unlabelled")) != 0 {
			t.Fatalf("response %s", r.raw)
		}
		hcExpect(t, hcEvent(t, since, host, "/unlabelled"), map[string]string{"reason": "credential_refused", "credential.failure": "SECRET_NOT_ENABLED"})
	})

	t.Run("an unregistered provider host is refused with its own reason", func(t *testing.T) {
		host := cuHost("cu-unknown")
		r := cuProbe(t, host, "/unknown", "X-Api-Key: placeholder-unknown")
		if r.Status != 403 || r.Reason != "credential_provider_unknown" || len(cuOrigin(t, "/unknown")) != 0 {
			t.Fatalf("response %s", r.raw)
		}
		hcExpect(t, hcEvent(t, since, host, "/unknown"), map[string]string{"decision": "deny", "reason": "credential_provider_unknown",
			"credential.failure": "PROVIDER_NOT_REGISTERED", "credential.headers.x-api-key.provider": "nobody.example.com"})
		// No provider was asked.
		for _, p := range dlPods(t, "app.kubernetes.io/name=boxe-credprovider-k8s") {
			if logs := dlKubectl(t, "-n", dlInstallNS, "logs", p, "-c", "server", "--since=10m"); strings.Contains(logs, "nobody.example.com") {
				t.Errorf("provider %s was called for an unregistered provider's URI", p)
			}
		}
	})

	t.Run("a CredentialProvider registers, pins and unregisters its host live", func(t *testing.T) {
		const provider = "e2e-registered.example.com"
		host := cuHost("cu-registered")
		t.Cleanup(func() { _, _ = dlTry("delete", "credentialprovider", provider, "--ignore-not-found") })
		// Each probe takes a fresh path; the gateway applies a change
		// within its watch latency, so each state is waited for.
		expect := func(what string, status int, reason, failure string) {
			t.Helper()
			var path string
			dlEventually(t, time.Minute, what, func() (bool, string) {
				path = hcRandom("/registered-")
				r := cuProbe(t, host, path, "X-Api-Key: placeholder-registered")
				return r.Status == status && r.Reason == reason, r.raw
			})
			if seen := cuOrigin(t, path); len(seen) != 0 {
				t.Fatalf("%s: origin saw %+v", what, seen)
			}
			hcExpect(t, hcEvent(t, since, host, path), map[string]string{"decision": "deny", "reason": reason,
				"credential.failure": failure, "credential.headers.x-api-key.provider": provider})
		}
		apply := func(sa string) {
			t.Helper()
			manifest := fmt.Sprintf(`{"apiVersion":"boxe.samueltorres.github.io/v1alpha1","kind":"CredentialProvider","metadata":{"name":%q},
"spec":{"address":"boxe-credprovider-k8s.boxe-system.svc:9443","serviceAccount":%q,"rpcs":["FetchSecret"]}}`, provider, sa)
			if out, err := crRun(manifest, "--context", dlCtx, "apply", "--server-side", "--field-manager=boxe-e2e", "--force-conflicts", "-f", "-"); err != nil {
				t.Fatalf("applying CredentialProvider: %v\n%s", err, out)
			}
		}
		providerSaw := func() bool {
			for _, p := range dlPods(t, "app.kubernetes.io/name=boxe-credprovider-k8s") {
				if strings.Contains(dlKubectl(t, "-n", dlInstallNS, "logs", p, "-c", "server", "--since-time="+since.UTC().Format(time.RFC3339)), provider) {
					return true
				}
			}
			return false
		}

		expect("unregistered", 403, "credential_provider_unknown", "PROVIDER_NOT_REGISTERED")

		// Registered, but pinned to boxe-credprovider-aws's identity while
		// the address serves boxe-credprovider-k8s: the handshake fails.
		apply("boxe-credprovider-aws")
		dlEventually(t, time.Minute, "Accepted", func() (bool, string) {
			out, _ := dlTry("get", "credentialprovider", provider, "-o", `jsonpath={.status.conditions[?(@.type=="Accepted")].status}`)
			return strings.TrimSpace(out) == "True", out
		})
		expect("pinned to the wrong identity", 503, "credential_unavailable", "PROVIDER_ERROR")
		if providerSaw() {
			t.Fatal("the provider received an RPC through a connection pinned to another identity")
		}

		// Pinned right: the k8s provider is called, and refuses a URI of
		// another host (REFERENCE_UNSUPPORTED).
		apply("boxe-credprovider-k8s")
		expect("pinned right", 403, "credential_refused", "REFERENCE_UNSUPPORTED")
		if !providerSaw() {
			t.Fatal("the provider logged no refusal for the registered host")
		}

		dlKubectl(t, "delete", "credentialprovider", provider, "--wait=true")
		expect("deleted", 403, "credential_provider_unknown", "PROVIDER_NOT_REGISTERED")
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
		for _, reason := range []string{"credential_provider_unknown", "NAMESPACE_NOT_GRANTED", "SECRET_NOT_ENABLED"} {
			if !strings.Contains(all, reason) {
				t.Errorf("the scanned corpus holds no %s: the scan missed the refusals", reason)
			}
		}
	})
}
