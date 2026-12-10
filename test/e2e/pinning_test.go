//go:build e2e

// Provider pinning, end to end: the Egress Gateway accepts a Credential
// Provider only with the SPIFFE ID its credentialProviders entry pins, the
// component ID of the entry's service account in boxe-system. Every other
// component certificate chains to the same trust bundle, so the pin is the
// only thing that refuses it.
//
// From inside a Kata Guest, with the k8s.boxe.ai provider able to read the
// Secret under either service account (the test binds the provider's
// ClusterRole to its second one, boxe-e2e-pin-provider), it shows all four
// pairings of what the entry pins and what the provider runs as:
//
//   - the shipped selection, the provider under its own service account: the
//     credential is injected (the positive control);
//   - the shipped selection, the provider under boxe-e2e-pin-provider: 503
//     credential_unavailable, the request is not forwarded, the gateway's
//     refusal names the provider's ID as not authorized, and the provider is
//     never called;
//   - a second selection, installed as the gate installs (hack/helm-deploy.sh,
//     an upgrade that changes boxe-install) with the k8s.boxe.ai entry
//     pinned to boxe-e2e-pin-provider, the gateway restarted to read it: the
//     provider under its own service account is refused the same way;
//   - the second selection, the provider under boxe-e2e-pin-provider: the
//     credential is injected, so the entry's serviceAccount is what the
//     gateway pins.
//
// Then it installs the shipped selection again, restarts the gateway, and
// checks boxe-install is as it found it and the credential is injected. Once
// the second selection has been installed, its cleanup installs the shipped
// one again if boxe-install still differs, always restarts the gateway, and
// reports an error unless every gateway pod's start-up log pins the shipped
// service account. No secret value reaches the Guest, the gateway's log or
// the provider's.
//
// The run needs more than go test's default 10-minute timeout, which kills
// the binary without running cleanups: run it with -timeout. Before each
// disruptive step it fails unless the step and the cleanup still fit before
// the deadline. A killed run leaves the second service account and its
// ClusterRoleBinding, which hack/e2e-clean.sh deletes; the gate's deploy
// installs the shipped selection and the provider's service account again
// and restarts the gateway.
//
// Namespace boxe-e2e-pin, service account and ClusterRoleBinding
// boxe-e2e-pin-provider are deleted afterwards (BOXE_E2E_KEEP=1 keeps the
// namespace).
//
//	go test -tags e2e ./test/e2e/ -run '^TestProviderPinning$' -count=1 -v -timeout 30m
package e2e

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

const (
	pinNS    = "boxe-e2e-pin"
	pinPod   = "pin-guest"
	pinURI   = "boxe-secret://k8s.boxe.ai/" + pinNS + "/pin-token/token"
	pinName  = "k8s.boxe.ai"
	pinOwnSA = "boxe-credprovider-k8s"
	// pinOtherSA is the second service account in boxe-system a provider
	// runs as, and the second selection pins.
	pinOtherSA     = "boxe-e2e-pin-provider"
	pinOtherSecret = pinOtherSA + "-id"
	pinProvider    = "deploy/boxe-credprovider-k8s"
	pinRefusal     = "credential not applied; request refused"
	// pinCleanupRoom is the time kept for the cleanup: the provider's
	// rollout, a helm-deploy.sh run, the gateway's rollout and its pin
	// check.
	pinCleanupRoom = 8 * time.Minute
	// pinStepRoom is the time kept for one disruptive step.
	pinStepRoom = 4 * time.Minute
)

// pinRoom fails the test before a disruptive step unless the step and the
// cleanup still fit before go test's deadline: a binary killed by -timeout
// runs no cleanup, and leaves the install changed.
func pinRoom(t *testing.T, step string) {
	t.Helper()
	if d, ok := t.Deadline(); ok {
		if left := time.Until(d); left < pinStepRoom+pinCleanupRoom {
			t.Fatalf("%s left before go test's deadline, %s needed for %q and the cleanup: run with -timeout 30m",
				left.Round(time.Second), pinStepRoom+pinCleanupRoom, step)
		}
	}
}

func pinHost(svc string) string { return svc + "." + pinNS + ".svc.cluster.local" }

// pinGuestSaw collects everything the Guest received, for the leak check.
var pinGuestSaw strings.Builder

// pinProbe sends one GET over inspected TLS from the Guest to svc.
func pinProbe(t *testing.T, svc, path string, headers ...string) hcResult {
	t.Helper()
	args := append([]string{"-n", pinNS, "exec", pinPod, "-c", "c", "--", "python3", "/t/creds_probe.py", "tls", pinHost(svc), "443", "GET", path}, headers...)
	out, err := dlTry(args...)
	pinGuestSaw.WriteString(out)
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "{") {
			var r hcResult
			if json.Unmarshal([]byte(l), &r) == nil {
				r.raw = l
				return r
			}
		}
	}
	t.Fatalf("probe %s %s: %v\n%s", svc, path, err, out)
	return hcResult{}
}

// pinOrigin is what the origin received for path (paths are unique).
func pinOrigin(t *testing.T, path string) []hcSeen {
	t.Helper()
	var out []hcSeen
	for _, l := range strings.Split(dlKubectl(t, "-n", pinNS, "logs", "pin-origin"), "\n") {
		var s hcSeen
		if json.Unmarshal([]byte(l), &s) == nil && s.Path == path {
			out = append(out, s)
		}
	}
	return out
}

// pinSettings is boxe-install's data.
func pinSettings() (map[string]string, error) {
	out, err := dlTry("-n", dlInstallNS, "get", "configmap", "boxe-install", "-o", "jsonpath={.data}")
	if err != nil {
		return nil, fmt.Errorf("%v: %s", err, out)
	}
	var m map[string]string
	if err := json.Unmarshal([]byte(out), &m); err != nil {
		return nil, fmt.Errorf("boxe-install data %q: %v", out, err)
	}
	return m, nil
}

// pinSelection is the selection raw with the k8s.boxe.ai entry's
// serviceAccount set to sa, as JSON for helm --set-json, and the service
// account raw pins it to.
func pinSelection(t *testing.T, raw, sa string) (selection, pinned string) {
	t.Helper()
	raw = strings.TrimSpace(raw)
	var entries []map[string]any
	if strings.HasPrefix(raw, "{") {
		raw = "[" + raw + "]"
	}
	if err := json.Unmarshal([]byte(raw), &entries); err != nil {
		t.Fatalf("credentialProviders %q: %v", raw, err)
	}
	found := false
	for _, e := range entries {
		if e["name"] != pinName {
			continue
		}
		found = true
		pinned = pinOwnSA
		if s, ok := e["serviceAccount"].(string); ok && s != "" {
			pinned = s
		}
		e["serviceAccount"] = sa
	}
	if !found {
		t.Fatalf("credentialProviders %s selects no %s: this suite needs the shipped selection", raw, pinName)
	}
	b, err := json.Marshal(entries)
	if err != nil {
		t.Fatal(err)
	}
	return string(b), pinned
}

// pinDeploy installs this tree's chart as make gate does
// (hack/helm-deploy.sh), at the cluster's timings, with extra helm
// arguments.
func pinDeploy(extra ...string) (string, error) {
	timing := "test"
	if liveTiming().Production {
		timing = "production"
	}
	cmd := exec.Command("hack/helm-deploy.sh", extra...)
	cmd.Dir = dlRoot
	cmd.Env = append(os.Environ(), "CTX="+dlCtx, "BOXE_TIMING="+timing)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// pinRestartGateway restarts boxe-egress, which reads credentialProviders
// only at start, and waits for the rollout.
func pinRestartGateway() error {
	for _, args := range [][]string{
		{"-n", dlInstallNS, "rollout", "restart", "deploy/boxe-egress"},
		{"-n", dlInstallNS, "rollout", "status", "deploy/boxe-egress", "--timeout=300s"},
	} {
		if out, err := dlTry(args...); err != nil {
			return fmt.Errorf("kubectl %s: %v: %s", strings.Join(args, " "), err, out)
		}
	}
	return nil
}

// pinEnsureOtherIDSecret mints a component certificate for pinOtherSA signed
// directly by the cluster's boxe-component-ca-intermediate Secret and writes it
// to Secret pinOtherSecret in boxe-system. Signing directly in the test avoids
// creating a cert-manager Certificate referencing boxe-component-ca-intermediate
// (which boxe-ca-issuer-guard restricts to the installed components).
func pinEnsureOtherIDSecret(t *testing.T, td string) {
	t.Helper()
	var raw map[string]string
	if err := json.Unmarshal([]byte(dlKubectl(t, "-n", dlInstallNS, "get", "secret", "boxe-component-ca-intermediate", "-o", "jsonpath={.data}")), &raw); err != nil {
		t.Fatalf("reading boxe-component-ca-intermediate Secret: %v", err)
	}
	caCertPEM, err := base64.StdEncoding.DecodeString(raw["tls.crt"])
	if err != nil {
		t.Fatalf("decoding intermediate tls.crt: %v", err)
	}
	caKeyPEM, err := base64.StdEncoding.DecodeString(raw["tls.key"])
	if err != nil {
		t.Fatalf("decoding intermediate tls.key: %v", err)
	}
	caPair, err := tls.X509KeyPair(caCertPEM, caKeyPEM)
	if err != nil {
		t.Fatalf("parsing intermediate key pair: %v", err)
	}
	caLeaf := caPair.Leaf
	if caLeaf == nil {
		caLeaf, err = x509.ParseCertificate(caPair.Certificate[0])
		if err != nil {
			t.Fatalf("parsing intermediate leaf: %v", err)
		}
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generating leaf key: %v", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatalf("generating serial: %v", err)
	}
	notAfter := time.Now().Add(2 * time.Hour)
	if notAfter.After(caLeaf.NotAfter) {
		notAfter = caLeaf.NotAfter
	}
	u, err := url.Parse("spiffe://" + td + "/ns/" + dlInstallNS + "/sa/" + pinOtherSA)
	if err != nil {
		t.Fatalf("parsing SPIFFE URI: %v", err)
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber:          serial,
		NotBefore:             time.Now().Add(-5 * time.Minute),
		NotAfter:              notAfter,
		URIs:                  []*url.URL{u},
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}, caLeaf, &leafKey.PublicKey, caPair.PrivateKey)
	if err != nil {
		t.Fatalf("signing %s leaf certificate: %v", pinOtherSA, err)
	}
	chainPEM := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}), caCertPEM...)
	keyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		t.Fatalf("marshaling leaf key: %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})

	secObj := map[string]any{
		"apiVersion": "v1",
		"kind":       "Secret",
		"type":       "kubernetes.io/tls",
		"metadata":   map[string]any{"name": pinOtherSecret, "namespace": dlInstallNS},
		"data": map[string]string{
			"tls.crt": base64.StdEncoding.EncodeToString(chainPEM),
			"tls.key": base64.StdEncoding.EncodeToString(keyPEM),
		},
	}
	secJSON, err := json.Marshal(secObj)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("kubectl", "--context", dlCtx, "apply", "-f", "-")
	cmd.Dir = dlRoot
	cmd.Stdin = strings.NewReader(string(secJSON))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("applying Secret %s/%s: %v\n%s", dlInstallNS, pinOtherSecret, err, out)
	}
}

// pinRunProviderAs runs boxe-credprovider-k8s under service account sa with
// component certificate Secret <sa>-id, and waits until every pod left runs
// under it.
func pinRunProviderAs(sa string) error {
	secretName := sa + "-id"
	patch := fmt.Sprintf(
		`{"spec":{"template":{"spec":{"serviceAccountName":%q,"volumes":[{"name":"id","projected":{"sources":[{"secret":{"name":%q,"items":[{"key":"tls.crt","path":"tls.crt"},{"key":"tls.key","path":"tls.key"}]}},{"clusterTrustBundle":{"signerName":"boxe.ai/component-identity","labelSelector":{},"path":"ca.pem"}}]}}]}}}}`,
		sa, secretName,
	)
	for _, args := range [][]string{
		{"-n", dlInstallNS, "patch", pinProvider, "--type=strategic", "--field-manager=boxe-e2e", "-p", patch},
		{"-n", dlInstallNS, "rollout", "status", pinProvider, "--timeout=180s"},
	} {
		if out, err := dlTry(args...); err != nil {
			return fmt.Errorf("kubectl %s: %v: %s", strings.Join(args, " "), err, out)
		}
	}
	deadline := time.Now().Add(2 * time.Minute)
	for {
		out, err := dlTry("-n", dlInstallNS, "get", "pods", "-l", "app.kubernetes.io/name=boxe-credprovider-k8s",
			"-o", `jsonpath={range .items[*]}{.spec.serviceAccountName}{"\n"}{end}`)
		sas := strings.Fields(out)
		done := err == nil && len(sas) > 0
		for _, s := range sas {
			done = done && s == sa
		}
		if done {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("provider pods run as %v, want only %s", sas, sa)
		}
		time.Sleep(2 * time.Second)
	}
}

// pinLogLines are the JSON log lines of container c of every running pod
// matching selector in boxe-system for which match is true.
func pinLogLines(t *testing.T, selector, c string, match func(map[string]any) bool) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, p := range dlPods(t, selector) {
		logs := dlKubectl(t, "-n", dlInstallNS, "logs", p, "-c", c)
		sc := bufio.NewScanner(strings.NewReader(logs))
		sc.Buffer(make([]byte, 1<<20), 1<<20)
		for sc.Scan() {
			var m map[string]any
			if json.Unmarshal(sc.Bytes(), &m) == nil && match(m) {
				out = append(out, m)
			}
		}
	}
	return out
}

// pinGatewayPins waits until every running gateway pod has dialled
// k8s.boxe.ai pinned to id, and only to id: its start-up log names the
// peer it accepts.
func pinGatewayPins(t *testing.T, id string) {
	t.Helper()
	if err := pinGatewayPinsErr(id); err != nil {
		t.Fatal(err)
	}
	t.Logf("ok: every gateway pod pins %s to %s", pinName, id)
}

// pinGatewayPinsErr is pinGatewayPins returning its failure, for the
// cleanup, which must go on after it.
func pinGatewayPinsErr(id string) error {
	const timeout = 3 * time.Minute
	deadline := time.Now().Add(timeout)
	for {
		ok, last := pinGatewayPinsNow(id)
		if ok {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("timed out after %s waiting for every gateway pod to pin %s to %s (last: %s)", timeout, pinName, id, last)
		}
		time.Sleep(2 * time.Second)
	}
}

// pinGatewayPinsNow is whether every running gateway pod pins id now, and
// if not, why.
func pinGatewayPinsNow(id string) (bool, string) {
	out, err := dlTry("-n", dlInstallNS, "get", "pods", "-l", "app.kubernetes.io/name=boxe-egress",
		"--field-selector=status.phase=Running", "-o", "jsonpath={.items[*].metadata.name}")
	if err != nil {
		return false, out
	}
	pods := strings.Fields(out)
	if len(pods) == 0 {
		return false, "no gateway pod"
	}
	for _, p := range pods {
		logs, err := dlTry("-n", dlInstallNS, "logs", p, "-c", "extproc")
		if err != nil {
			return false, p + ": " + logs
		}
		var peers []string
		for _, l := range strings.Split(logs, "\n") {
			var m map[string]any
			if json.Unmarshal([]byte(l), &m) == nil && m["msg"] == "credential provider" && m["name"] == pinName {
				peers = append(peers, dlStr(m, "peer"))
			}
		}
		if len(peers) != 1 || peers[0] != id {
			return false, fmt.Sprintf("%s pins %v", p, peers)
		}
	}
	return true, ""
}

// pinInjected waits until a request from the Guest reaches the origin with
// the secret injected: after a provider or gateway change, the gateway's
// connection to the provider may still be backing off from a refused
// handshake.
func pinInjected(t *testing.T, secret string) {
	t.Helper()
	dlEventually(t, 4*time.Minute, "the credential is injected", func() (bool, string) {
		path := hcRandom("/pin/ok-")
		r := pinProbe(t, "pin-origin", path, "Authorization: Bearer placeholder-pin")
		seen := pinOrigin(t, path)
		if r.Status != 200 || len(seen) != 1 {
			if len(seen) > 0 {
				t.Fatalf("refused (%s) but forwarded: the origin saw %d requests", r.raw, len(seen))
			}
			return false, r.raw
		}
		if got := seen[0].Headers["authorization"]; len(got) != 1 || got[0] != "Bearer "+secret {
			// Never print what it saw: it may hold the secret.
			t.Fatalf("the origin saw %d Authorization values, not exactly Bearer <secret>", len(got))
		}
		return true, ""
	})
}

// pinRefused shows the gateway refuses the provider, running as service
// account actual, because its ID is not the pinned one: the request is
// refused 503 credential_unavailable and not forwarded, each refusal the
// gateway logs names actual's ID as not authorized, and the provider is
// never called.
func pinRefused(t *testing.T, actual string) {
	t.Helper()
	notAuthorized := actual + " is not authorized"
	refusals := func(pinned bool) int {
		return len(pinLogLines(t, "app.kubernetes.io/name=boxe-egress", "extproc", func(m map[string]any) bool {
			return m["msg"] == pinRefusal && m["credential_uri"] == pinURI &&
				(!pinned || strings.Contains(dlStr(m, "detail"), notAuthorized))
		}))
	}
	calls := func() int {
		return len(pinLogLines(t, "app.kubernetes.io/name=boxe-credprovider-k8s", "server", func(m map[string]any) bool {
			return m["uri"] == pinURI
		}))
	}
	probe := func(path string) (hcResult, int) {
		r := pinProbe(t, "pin-origin", path, "Authorization: Bearer placeholder-pin")
		return r, len(pinOrigin(t, path))
	}
	// Until the gateway's connections to provider pods it trusted are gone
	// (those still inject), and its refusals are the pin's.
	dlEventually(t, 3*time.Minute, "the gateway refuses the provider as "+actual, func() (bool, string) {
		before := refusals(true)
		r, seen := probe(hcRandom("/pin/wait-"))
		return seen == 0 && r.Status == 503 && r.Reason == "credential_unavailable" && refusals(true) > before, r.raw
	})
	all, pinned, called := refusals(false), refusals(true), calls()
	const n = 3
	for range n {
		r, seen := probe(hcRandom("/pin/refused-"))
		if seen != 0 {
			t.Fatalf("forwarded (%s): the origin saw %d requests", r.raw, seen)
		}
		if r.Status != 503 || r.Reason != "credential_unavailable" {
			t.Fatalf("response %s, want 503 credential_unavailable", r.raw)
		}
	}
	// The gateway logs a refusal once its pods have written it.
	dlEventually(t, 30*time.Second, "the gateway logs each refusal as the pin's", func() (bool, string) {
		a, p := refusals(false), refusals(true)
		if a-all > n || p-pinned != a-all {
			t.Fatalf("%d refusals logged, %d of them naming %s", a-all, p-pinned, notAuthorized)
		}
		return a-all == n, fmt.Sprintf("%d of %d refusals logged", a-all, n)
	})
	if c := calls(); c != called {
		t.Fatalf("the provider logged %d calls for %s while the gateway refused it", c-called, pinURI)
	}
	// The Guest is still served: only the credential is refused.
	if r := pinProbe(t, "pin-plain", hcRandom("/pin/plain-")); r.Status != 200 || !strings.Contains(r.Body, "BOXE-PIN-ORIGIN") {
		t.Fatalf("a host with no credential: %s", r.raw)
	}
}

// Disruptive, runs alone: binds a ClusterRole to a second service account,
// runs boxe-credprovider-k8s under it, upgrades boxe-install to a second
// selection and restarts boxe-egress, then restores all of it.
func TestProviderPinning(t *testing.T) {
	if _, err := exec.LookPath("helm"); err != nil {
		t.Fatal("helm 4 is needed: the suite installs a second selection as make gate installs the first")
	}
	for _, d := range []string{"deploy/boxe-egress", pinProvider} {
		dlKubectl(t, "-n", dlInstallNS, "rollout", "status", d, "--timeout=120s")
	}
	orig, err := pinSettings()
	if err != nil {
		t.Fatal(err)
	}
	td := orig["trustDomain"]
	component := func(sa string) string { return "spiffe://" + td + "/ns/" + dlInstallNS + "/sa/" + sa }
	second, shippedSA := pinSelection(t, orig["credentialProviders"], pinOtherSA)
	if shippedSA != pinOwnSA {
		t.Fatalf("the shipped selection pins %s to %s, want %s", pinName, shippedSA, pinOwnSA)
	}
	ownID, otherID := component(pinOwnSA), component(pinOtherSA)
	liveTiming() // read before anything changes
	pinRoom(t, "set-up")

	// secondInstalled is set before the second selection is installed and
	// cleared once the gateway pins the shipped one again. While it is set,
	// gateway pods may pin the second service account even after
	// boxe-install is restored (an install that succeeded but a restart
	// that did not), and then every k8s.boxe.ai credential is refused.
	secondInstalled := false

	// Registered first, so it runs last: the provider back under its own
	// service account, the shipped selection back and the gateway restarted
	// on it, then the second service account gone.
	t.Cleanup(func() {
		if err := pinRunProviderAs(pinOwnSA); err != nil {
			t.Errorf("restoring the provider's service account: %v", err)
		}
		cur, err := pinSettings()
		differs := err != nil || cur["credentialProviders"] != orig["credentialProviders"]
		if differs {
			if out, err := pinDeploy(); err != nil {
				t.Errorf("restoring the shipped selection: %v\n%s", err, out)
			}
		}
		if secondInstalled || differs {
			if err := pinRestartGateway(); err != nil {
				t.Errorf("restarting the gateway on the shipped selection: %v", err)
			}
			if err := pinGatewayPinsErr(ownID); err != nil {
				t.Errorf("THE GATEWAY MAY STILL PIN %s TO %s: every k8s.boxe.ai credential is refused until boxe-egress restarts on the shipped selection (make gate's deploy does): %v",
					pinName, pinOtherSA, err)
			}
		}
		_, _ = dlTry("delete", "clusterrolebinding", pinOtherSA, "--ignore-not-found")
		_, _ = dlTry("-n", dlInstallNS, "delete", "rolebinding", pinOtherSA, "--ignore-not-found")
		_, _ = dlTry("-n", dlInstallNS, "delete", "serviceaccount", pinOtherSA, "--ignore-not-found")
		_, _ = dlTry("-n", dlInstallNS, "delete", "secret", pinOtherSecret, "--ignore-not-found")
		if os.Getenv("BOXE_E2E_KEEP") == "" {
			_, _ = dlTry("delete", "namespace", pinNS, "--ignore-not-found", "--wait=false")
		}
	})

	// The second service account may read namespace Secrets and watch the
	// namespace policy ConfigMap exactly as the provider's own: only the
	// identity differs.
	hcBash(t, fmt.Sprintf(`
kubectl --context %[1]s -n %[2]s create serviceaccount %[3]s --dry-run=client -o yaml | kubectl --context %[1]s apply -f - >/dev/null
kubectl --context %[1]s create clusterrolebinding %[3]s --clusterrole=%[4]s --serviceaccount=%[2]s:%[3]s --dry-run=client -o yaml | kubectl --context %[1]s apply -f - >/dev/null
kubectl --context %[1]s -n %[2]s create rolebinding %[3]s --role=%[4]s --serviceaccount=%[2]s:%[3]s --dry-run=client -o yaml | kubectl --context %[1]s apply -f - >/dev/null`,
		dlCtx, dlInstallNS, pinOtherSA, pinOwnSA))
	pinEnsureOtherIDSecret(t, td)

	secret := hcRandom("boxe-e2e-pin-")
	pki := t.TempDir()
	_, certFile, keyFile := e2eOriginPKI(t, pki, []string{pinHost("pin-origin"), pinHost("pin-plain")})
	e2eCreateSandboxNS(t, pinNS)
	hcBash(t, fmt.Sprintf(`
kubectl --context %[1]s -n %[2]s create secret tls pin-origin-tls --cert=%[3]s --key=%[4]s --dry-run=client -o yaml | kubectl --context %[1]s apply -f - >/dev/null
kubectl --context %[1]s -n %[2]s create configmap pin-probe --from-file=creds_probe.py=test/e2e/testdata/creds_probe.py --dry-run=client -o yaml | kubectl --context %[1]s apply -f - >/dev/null`,
		dlCtx, pinNS, certFile, keyFile))
	hcSecretIn(t, pinNS, "pin-token", "token", secret)
	e2eGrant(t, pinNS, pinNS)
	e2eApplyBackendFile(t, "test/e2e/testdata/pinning.yaml")
	dlEventually(t, 5*time.Minute, "Sandbox pod exists", func() (bool, string) {
		out, err := dlTry("-n", pinNS, "get", "pod", pinPod)
		return err == nil, out
	})
	dlKubectl(t, "-n", pinNS, "wait", "pod/"+pinPod, "pod/pin-origin", "--for=condition=Ready", "--timeout=300s")
	waitServiceEndpoints(t, pinNS, 2*time.Minute)
	served := func(t *testing.T) {
		t.Helper()
		dlEventually(t, 3*time.Minute, "the gateway serves the Guest", func() (bool, string) {
			r := pinProbe(t, "pin-plain", hcRandom("/pin/warmup-"))
			return r.Status == 200 && strings.Contains(r.Body, "BOXE-PIN-ORIGIN"), r.raw
		})
	}
	served(t)

	step := func(name string, f func(t *testing.T)) {
		pinRoom(t, name)
		if !t.Run(name, f) {
			t.FailNow()
		}
	}
	step("shipped selection, provider as its own service account: injected", func(t *testing.T) {
		pinGatewayPins(t, ownID)
		pinInjected(t, secret)
	})
	step("shipped selection, provider as another service account: refused", func(t *testing.T) {
		if err := pinRunProviderAs(pinOtherSA); err != nil {
			t.Fatal(err)
		}
		pinRefused(t, otherID)
		if err := pinRunProviderAs(pinOwnSA); err != nil {
			t.Fatal(err)
		}
		pinInjected(t, secret)
	})
	step("second selection pins another service account: the provider as its own is refused", func(t *testing.T) {
		secondInstalled = true
		if out, err := pinDeploy("--set-json", "settings.credentialProviders="+second); err != nil {
			t.Fatalf("installing the second selection: %v\n%s", err, out)
		}
		cur, err := pinSettings()
		if err != nil {
			t.Fatal(err)
		}
		if cur["credentialProviders"] == orig["credentialProviders"] || !strings.Contains(cur["credentialProviders"], pinOtherSA) {
			t.Fatalf("boxe-install selects %s, want the second selection", cur["credentialProviders"])
		}
		if err := pinRestartGateway(); err != nil {
			t.Fatal(err)
		}
		pinGatewayPins(t, otherID)
		served(t)
		pinRefused(t, ownID)
	})
	step("second selection, provider as the pinned service account: injected", func(t *testing.T) {
		if err := pinRunProviderAs(pinOtherSA); err != nil {
			t.Fatal(err)
		}
		pinInjected(t, secret)
	})
	step("shipped selection restored", func(t *testing.T) {
		if err := pinRunProviderAs(pinOwnSA); err != nil {
			t.Fatal(err)
		}
		if out, err := pinDeploy(); err != nil {
			t.Fatalf("installing the shipped selection: %v\n%s", err, out)
		}
		if err := pinRestartGateway(); err != nil {
			t.Fatal(err)
		}
		cur, err := pinSettings()
		if err != nil {
			t.Fatal(err)
		}
		for k, v := range orig {
			if cur[k] != v {
				t.Errorf("boxe-install %s = %q, want %q as found", k, cur[k], v)
			}
		}
		if len(cur) != len(orig) {
			t.Errorf("boxe-install has keys %v, found with %v", cur, orig)
		}
		pinGatewayPins(t, ownID)
		secondInstalled = false
		served(t)
		pinInjected(t, secret)
	})

	t.Run("no secret in the Guest's responses or the logs", func(t *testing.T) {
		var corpus strings.Builder
		corpus.WriteString(pinGuestSaw.String())
		for _, s := range []struct{ selector, container string }{
			{"app.kubernetes.io/name=boxe-egress", "extproc"},
			{"app.kubernetes.io/name=boxe-egress", "envoy"},
			{"app.kubernetes.io/name=boxe-credprovider-k8s", "server"},
		} {
			for _, p := range dlPods(t, s.selector) {
				corpus.WriteString(dlKubectl(t, "-n", dlInstallNS, "logs", p, "-c", s.container))
			}
		}
		if strings.Contains(corpus.String(), secret) {
			t.Error("the secret is in a Guest response or a gateway or provider log")
		}
	})
}
