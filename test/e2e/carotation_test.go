//go:build e2e

// CA intermediate renewal end to end, from inside a Kata Guest through the
// real Egress Gateway. Each boxe CA is a root that verifiers trust and an
// intermediate the signer holds, which cert-manager renews with a new key
// (deploy/charts/boxe/templates/boxe-ca.yaml).
//
// Guest A makes an inspected HTTPS request every two seconds for the whole
// test. The test renews the interception CA's and the component CA's
// intermediates as cert-manager does at renewBefore (each Secret is deleted,
// so cert-manager issues a new one from the same root). For each:
//
//   - the published bundle does not change: the root stays;
//   - the signer loads the new intermediate without a restart;
//   - interception CA: the chain a Guest sees is the leaf and the new
//     intermediate, and the leaf ends no later than the intermediate;
//   - component CA: boxe-identity, restarted, gets a component certificate
//     from the new intermediate, served with it, ending no later than it,
//     and C, started afterwards, reaches example.com.
//
// Not one of A's requests fails: a renewal has no gap. The negative cases:
// no boxe service account other than boxe-credprovider-k8s (which holds
// cluster-wide get on Secrets for namespace Secrets and refuses boxe-system
// via its default-deny namespace policy) can read a CA root's Secret, and no
// root is served in a chain. That a leaf never outlives its intermediate when
// the intermediate ends first, and that verifiers refuse a chain without its
// intermediate or from another root, are held by the unit tests of
// internal/localca, internal/identity, internal/certminter
// and internal/tlsconfig; re-keying a root is TestGuestTrust's.
//
// It scales Deployment boxe-ca-publish to zero (the bundles must not change) and
// renews the cluster's intermediates, so it runs alone. Needs internet
// access to example.com. Namespace boxe-e2e-carot (BOXE_E2E_KEEP=1 keeps
// it).
//
//	go test -tags e2e ./test/e2e/ -run TestCARotation -count=1 -timeout 30m -v
package e2e

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	carNS  = "boxe-e2e-carot"
	carSys = "boxe-system"
)

func carKubectlTry(stdin string, args ...string) (string, error) {
	cmd := exec.Command("kubectl", append([]string{"--context", "kind-boxe"}, args...)...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func carKubectl(t *testing.T, stdin string, args ...string) string {
	t.Helper()
	out, err := carKubectlTry(stdin, args...)
	if err != nil {
		t.Fatalf("kubectl %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return out
}

func carEventually(t *testing.T, timeout time.Duration, what string, cond func() (bool, string)) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	last := ""
	for {
		ok, detail := cond()
		if ok {
			t.Logf("ok: %s", what)
			return
		}
		last = detail
		if time.Now().After(deadline) {
			t.Fatalf("timed out after %s waiting for %s; last: %s", timeout, what, last)
		}
		time.Sleep(3 * time.Second)
	}
}

// carCurl is one HTTPS request from a Guest through the Egress Gateway; it
// returns the HTTP status, or "000" when the connection failed.
func carCurl(sandbox string) string {
	// Stdout only: kubectl exec reports curl's exit status on stderr.
	out, _ := exec.Command("kubectl", "--context", "kind-boxe", "-n", carNS, "exec", sandbox, "-c", "main", "--",
		"curl", "-s", "-o", "/dev/null", "-m", "10", "-w", "%{http_code}", "https://example.com/").Output()
	return strings.TrimSpace(string(out))
}

func carSandbox(t *testing.T, name string) {
	t.Helper()
	carKubectl(t, fmt.Sprintf(`apiVersion: boxe.ai/v1alpha1
kind: Sandbox
metadata: {name: %s, namespace: %s}
spec:
  className: e2e-carot
  args: [sleep, infinity]
`, name, carNS), "apply", "-f", "-")
	carKubectl(t, "", "-n", carNS, "wait", "--for=condition=Ready", "sandbox.boxe.ai/"+name, "--timeout=300s")
	carEventually(t, 2*time.Minute, name+" reaches example.com", func() (bool, string) {
		code := carCurl(name)
		return code == "200", code
	})
}

// carCerts parses every certificate of PEM text (other text is skipped).
func carCerts(text []byte) []*x509.Certificate {
	var out []*x509.Certificate
	for {
		var b *pem.Block
		b, text = pem.Decode(text)
		if b == nil {
			return out
		}
		if c, err := x509.ParseCertificate(b.Bytes); err == nil {
			out = append(out, c)
		}
	}
}

// carSecretCerts returns every certificate of key in a boxe-system Secret.
func carSecretCerts(secret, key string) []*x509.Certificate {
	out, err := carKubectlTry("", "-n", carSys, "get", "secret", secret, "-o", "jsonpath={.data."+strings.ReplaceAll(key, ".", `\.`)+"}")
	if err != nil {
		return nil
	}
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(out))
	if err != nil {
		return nil
	}
	return carCerts(b)
}

// carSecretCert is the first certificate of key in a boxe-system Secret,
// or nil.
func carSecretCert(secret, key string) *x509.Certificate {
	if cs := carSecretCerts(secret, key); len(cs) > 0 {
		return cs[0]
	}
	return nil
}

// carBundle is a ClusterTrustBundle's PEM.
func carBundle(t *testing.T, name string) string {
	t.Helper()
	return carKubectl(t, "", "get", "clustertrustbundle", name, "-o", "jsonpath={.spec.trustBundle}")
}

// carRenew renews an intermediate as cert-manager does at renewBefore: its
// Secret is deleted and cert-manager issues a new one, with a new key,
// from the same root. It returns the new intermediate.
func carRenew(t *testing.T, secret string) *x509.Certificate {
	t.Helper()
	old := carSecretCert(secret, "tls.crt")
	root := carSecretCert(secret, "ca.crt")
	if old == nil || root == nil {
		t.Fatalf("no intermediate in Secret %s", secret)
	}
	carKubectl(t, "", "-n", carSys, "delete", "secret", secret)
	var renewed *x509.Certificate
	carEventually(t, 2*time.Minute, "cert-manager issues a new "+secret, func() (bool, string) {
		renewed = carSecretCert(secret, "tls.crt")
		return renewed != nil && !renewed.Equal(old), ""
	})
	if r := carSecretCert(secret, "ca.crt"); r == nil || !r.Equal(root) {
		t.Fatalf("%s: the renewed intermediate is not from the same root", secret)
	}
	if bytes.Equal(renewed.RawSubjectPublicKeyInfo, old.RawSubjectPublicKeyInfo) {
		t.Fatalf("%s: renewed with the same key", secret)
	}
	if err := renewed.CheckSignatureFrom(root); err != nil {
		t.Fatalf("%s: the renewed intermediate does not chain to the root: %v", secret, err)
	}
	return renewed
}

// carLastLines is the end of a kubectl logs output, for a timeout's message.
func carLastLines(out string, err error, n int) string {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	if err != nil {
		return fmt.Sprintf("kubectl logs: %v: %s", err, strings.Join(lines, " | "))
	}
	return strings.Join(lines, " | ")
}

// Disruptive, runs alone: scales Deployment boxe-ca-publish to zero and renews the cluster's intermediates.
func TestCARotation(t *testing.T) {
	// The bundles must not change while the intermediates renew: the
	// publisher is scaled to zero so that nothing else could explain it.
	carKubectl(t, "", "-n", carSys, "scale", "deployment", "boxe-ca-publish", "--replicas=0")
	_, _ = carKubectlTry("", "-n", carSys, "wait", "--for=delete", "pod", "-l", "app.kubernetes.io/name=boxe-ca-publish", "--timeout=60s")
	t.Cleanup(func() {
		_, _ = carKubectlTry("", "-n", carSys, "scale", "deployment", "boxe-ca-publish", "--replicas=1")
		_, _ = carKubectlTry("", "-n", carSys, "rollout", "status", "deployment/boxe-ca-publish", "--timeout=120s")
		if os.Getenv("BOXE_E2E_KEEP") == "" {
			_, _ = carKubectlTry("", "delete", "namespace", carNS, "--ignore-not-found", "--wait=false")
			_, _ = carKubectlTry("", "delete", "sandboxclass.boxe.ai", "e2e-carot", "--ignore-not-found")
		}
	})

	// The negative case first: no boxe service account except
	// boxe-credprovider-k8s (which holds cluster-wide get on Secrets for
	// namespace Secrets and refuses boxe-system by default) can read a root.
	sas := strings.Fields(carKubectl(t, "", "-n", carSys, "get", "serviceaccounts", "-o", `jsonpath={.items[*].metadata.name}`))
	for _, ca := range []string{"boxe-component-ca", "boxe-egress-mitm-ca"} {
		for _, sa := range sas {
			if sa == "boxe-credprovider-k8s" {
				continue
			}
			out, _ := carKubectlTry("", "auth", "can-i", "get", "secret/"+ca+"-root", "-n", carSys, "--as=system:serviceaccount:"+carSys+":"+sa)
			if strings.TrimSpace(out) != "no" {
				t.Errorf("service account %s can read the root Secret %s-root: %s", sa, ca, out)
			}
		}
	}

	e2eCreateSandboxNS(t, carNS)
	carKubectl(t, fmt.Sprintf(`apiVersion: v1
kind: Namespace
metadata: {name: %[1]s, labels: {boxe.ai/enabled: "true"}}
---
apiVersion: boxe.ai/v1alpha1
kind: SandboxClass
metadata: {name: e2e-carot}
spec:
  runtimeClassName: kata-qemu
  image: {default: "curlimages/curl:8.17.0"}
  resources:
    default: {cpu: 500m, memory: 512Mi}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: use-e2e-carot, namespace: %[1]s}
rules:
- {apiGroups: [boxe.ai], resources: [sandboxclasses], resourceNames: [e2e-carot], verbs: [use]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: use-e2e-carot, namespace: %[1]s}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: use-e2e-carot}
subjects: [{apiGroup: rbac.authorization.k8s.io, kind: Group, name: "system:authenticated"}]
---
apiVersion: boxe.ai/v1alpha1
kind: EgressPolicy
metadata: {name: e2e-carot, namespace: %[1]s}
spec:
  sandboxSelector: {matchLabels: {boxe.ai/class: e2e-carot}}
  rules:
  - https:
      hosts: [example.com]
      routes: [{methods: [GET]}]
`, carNS), "apply", "-f", "-")

	bundles := map[string]string{}
	for _, b := range []string{"boxe.ai:component-identity:primary", "boxe.ai:egress-mitm:primary", "boxe.ai:guest-trust:primary"} {
		bundles[b] = carBundle(t, b)
	}

	// A, on the current intermediates, requests every two seconds until the
	// end; every request must succeed.
	carSandbox(t, "car-a")
	var (
		mu       sync.Mutex
		requests int
		failures []string
	)
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			case <-time.After(2 * time.Second):
			}
			code := carCurl("car-a")
			mu.Lock()
			requests++
			if code != "200" {
				failures = append(failures, time.Now().Format(time.TimeOnly)+" "+code)
			}
			mu.Unlock()
		}
	}()
	var once sync.Once
	halt := func() { once.Do(func() { close(stop); <-done }) }
	t.Cleanup(halt)

	t.Run("the interception CA intermediate renews", func(t *testing.T) {
		renewed := carRenew(t, "boxe-egress-mitm-ca-intermediate")
		// The chain a Guest is served: the leaf and the intermediate, from
		// the renewed intermediate once boxe-certminter re-read its Secret
		// and the leaf it cached (15 minutes at most) was replaced.
		var chain []*x509.Certificate
		carEventually(t, 20*time.Minute, "a Guest is served a leaf from the renewed interception intermediate", func() (bool, string) {
			out, _ := exec.Command("kubectl", "--context", "kind-boxe", "-n", carNS, "exec", "car-a", "-c", "main", "--",
				"curl", "-s", "-o", "/dev/null", "-m", "10", "-w", "%{certs}", "https://example.com/").Output()
			chain = carCerts(out)
			return len(chain) == 2 && chain[1].Equal(renewed), fmt.Sprintf("%d certificates", len(chain))
		})
		leaf := chain[0]
		if err := leaf.CheckSignatureFrom(renewed); err != nil {
			t.Fatalf("the leaf is not signed by the renewed intermediate: %v", err)
		}
		if leaf.NotAfter.After(renewed.NotAfter) {
			t.Fatalf("the leaf ends %s, after its intermediate %s", leaf.NotAfter, renewed.NotAfter)
		}
		for _, c := range chain {
			if c.IsCA && bytes.Equal(c.RawSubject, c.RawIssuer) {
				t.Fatal("a root was served in the chain")
			}
		}
	})

	t.Run("the component CA intermediate renews", func(t *testing.T) {
		renewed := carRenew(t, "boxe-component-ca-intermediate")
		// Delete boxe-identity-id so cert-manager reissues it from the renewed
		// intermediate; boxe-identity reloads it without a restart.
		carKubectl(t, "", "-n", carSys, "delete", "secret", "boxe-identity-id")
		var chain []*x509.Certificate
		carEventually(t, 2*time.Minute, "cert-manager reissues boxe-identity-id from the renewed intermediate", func() (bool, string) {
			chain = carSecretCerts("boxe-identity-id", "tls.crt")
			return len(chain) >= 2 && chain[1].Equal(renewed), fmt.Sprintf("%d certificates", len(chain))
		})
		if err := chain[0].CheckSignatureFrom(renewed); err != nil {
			t.Fatalf("boxe-identity's component certificate is not signed by the renewed intermediate: %v", err)
		}
		if chain[0].NotAfter.After(renewed.NotAfter) {
			t.Fatalf("the component certificate ends %s, after its intermediate %s", chain[0].NotAfter, renewed.NotAfter)
		}
		serial := chain[0].SerialNumber.Text(16)
		carEventually(t, 3*time.Minute, "boxe-identity loads component certificate "+serial, func() (bool, string) {
			out, err := carKubectlTry("", "-n", carSys, "logs", "deploy/boxe-identity", "-c", "server", "--since=10m")
			return err == nil && strings.Contains(out, "component certificate loaded") && strings.Contains(out, serial), carLastLines(out, err, 3)
		})
		// A new Sandbox runs cleanly with the renewed component intermediate.
		carSandbox(t, "car-c")
	})

	t.Run("the token issuer serving certificate renews", func(t *testing.T) {
		old := carSecretCert("boxe-identity-issuer-tls", "tls.crt")
		if old == nil {
			t.Fatal("no certificate in Secret boxe-identity-issuer-tls")
		}
		carKubectl(t, "", "-n", carSys, "delete", "secret", "boxe-identity-issuer-tls")
		var renewed *x509.Certificate
		carEventually(t, 2*time.Minute, "cert-manager issues a new boxe-identity-issuer-tls", func() (bool, string) {
			renewed = carSecretCert("boxe-identity-issuer-tls", "tls.crt")
			return renewed != nil && !renewed.Equal(old), ""
		})
		serial := renewed.SerialNumber.Text(16)
		carEventually(t, 3*time.Minute, "boxe-identity loads issuer serving certificate "+serial, func() (bool, string) {
			out, err := carKubectlTry("", "-n", carSys, "logs", "deploy/boxe-identity", "-c", "server", "--since=10m")
			return err == nil && strings.Contains(out, "issuer serving certificate loaded") && strings.Contains(out, serial), ""
		})
	})

	halt()
	for b, before := range bundles {
		if after := carBundle(t, b); after != before {
			t.Errorf("ClusterTrustBundle %s changed while only intermediates renewed", b)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	t.Logf("A made %d requests during the renewals", requests)
	if requests < 30 {
		t.Errorf("only %d requests from A: the no-gap check proved little", requests)
	}
	if len(failures) > 0 {
		t.Fatalf("A's requests failed during the renewals (%d of %d): %v", len(failures), requests, failures)
	}
}
