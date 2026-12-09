//go:build e2e

// CA intermediate renewal end to end, from inside a Kata Guest through the
// real Egress Gateway. Each boxe CA is a root that verifiers trust and an
// intermediate the signer holds, which cert-manager renews with a new key
// (deploy/charts/boxe/templates/boxe-ca.yaml).
//
// Guest A makes an inspected HTTPS request every two seconds for the whole
// test. The test renews, one after the other, the Sandbox CA's, the
// interception CA's and the component CA's intermediate as cert-manager does
// at renewBefore (its Secret is deleted, so cert-manager issues a new one
// from the same root). For each:
//
//   - the published bundle does not change: the root stays;
//   - the signer loads the new intermediate without a restart;
//   - Sandbox CA: B, started afterwards, gets a certificate from the new
//     intermediate and reaches example.com, as A does on its certificate
//     from the old one;
//   - interception CA: the chain a Guest sees is the leaf and the new
//     intermediate, and the leaf ends no later than the intermediate;
//   - component CA: boxe-identity, restarted, gets a component certificate
//     from the new intermediate, served with it, ending no later than it,
//     and boxe-node (whose certificate is from the old intermediate) still
//     gets Sandbox Certificates from it: C, started afterwards, reaches
//     example.com.
//
// Not one of A's requests fails: a renewal has no gap. The negative cases:
// no boxe service account other than boxe-credprovider-k8s (which holds
// cluster-wide get on Secrets for Team credentials and refuses boxe-system
// via its default-deny namespace policy) can read a CA root's Secret, and no
// root is served in a chain. That a leaf never outlives its intermediate when
// the intermediate ends first, and that verifiers refuse a chain without its
// intermediate or from another root, are held by the unit tests of
// internal/localca, internal/podcert, internal/identity, internal/certminter
// and internal/tlsconfig; re-keying a root is TestGuestTrust's.
//
// It suspends the CronJob boxe-ca-publish (the bundles must not change) and
// renews the cluster's intermediates, so it runs alone. Needs internet
// access to example.com. Namespace boxe-e2e-carot (BOXE_E2E_KEEP=1 keeps
// it).
//
//	go test -tags e2e ./test/e2e/ -run TestCARotation -count=1 -timeout 30m -v
package e2e

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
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
	carKubectl(t, fmt.Sprintf(`apiVersion: boxe.boxeai.github.io/v1alpha1
kind: Sandbox
metadata: {name: %s, namespace: %s}
spec:
  className: e2e-carot
  args: [sleep, infinity]
`, name, carNS), "apply", "-f", "-")
	carKubectl(t, "", "-n", carNS, "wait", "--for=condition=Ready", "sandbox.boxe.boxeai.github.io/"+name, "--timeout=300s")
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

// carSecretCert is the first certificate of key in a boxe-system Secret,
// or nil.
func carSecretCert(secret, key string) *x509.Certificate {
	out, err := carKubectlTry("", "-n", carSys, "get", "secret", secret, "-o", "jsonpath={.data."+strings.ReplaceAll(key, ".", `\.`)+"}")
	if err != nil {
		return nil
	}
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(out))
	if err != nil {
		return nil
	}
	if cs := carCerts(b); len(cs) > 0 {
		return cs[0]
	}
	return nil
}

// carCAID is the ID a signer logs for an intermediate (localca.Parse).
func carCAID(c *x509.Certificate) string {
	sum := sha256.Sum256(c.Raw)
	return c.Subject.CommonName + " " + hex.EncodeToString(sum[:6])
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

// carLoaded waits until a Deployment's container logged that it loaded
// the intermediate as its signing CA.
func carLoaded(t *testing.T, deploy, container string, c *x509.Certificate) {
	t.Helper()
	id := carCAID(c)
	carEventually(t, 3*time.Minute, deploy+" loads "+id, func() (bool, string) {
		out, err := carKubectlTry("", "-n", carSys, "logs", "deploy/"+deploy, "-c", container, "--since=10m")
		return err == nil && strings.Contains(out, id), ""
	})
}

// Disruptive, runs alone: suspends the CronJob boxe-ca-publish and renews the cluster's intermediates.
func TestCARotation(t *testing.T) {
	// The bundles must not change while the intermediates renew: the
	// publisher is suspended so that nothing else could explain it.
	carKubectl(t, "", "-n", carSys, "patch", "cronjob", "boxe-ca-publish", "-p", `{"spec":{"suspend":true}}`)
	t.Cleanup(func() {
		_, _ = carKubectlTry("", "-n", carSys, "patch", "cronjob", "boxe-ca-publish", "-p", `{"spec":{"suspend":false}}`)
		if os.Getenv("BOXE_E2E_KEEP") == "" {
			_, _ = carKubectlTry("", "delete", "namespace", carNS, "--ignore-not-found", "--wait=false")
			_, _ = carKubectlTry("", "delete", "sandboxclass.boxe.boxeai.github.io", "e2e-carot", "--ignore-not-found")
		}
	})

	// The negative case first: no boxe service account except
	// boxe-credprovider-k8s (which holds cluster-wide get on Secrets for
	// Team credentials and refuses boxe-system by default) can read a root.
	sas := strings.Fields(carKubectl(t, "", "-n", carSys, "get", "serviceaccounts", "-o", `jsonpath={.items[*].metadata.name}`))
	for _, ca := range []string{"boxe-component-ca", "boxe-sandbox-ca", "boxe-ingress-serving-ca", "boxe-egress-mitm-ca"} {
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

	e2eCreateTeamNS(t, carNS)
	carKubectl(t, fmt.Sprintf(`apiVersion: v1
kind: Namespace
metadata: {name: %[1]s, labels: {boxe.dev/team: "true"}}
---
apiVersion: boxe.boxeai.github.io/v1alpha1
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
- {apiGroups: [boxe.boxeai.github.io], resources: [sandboxclasses], resourceNames: [e2e-carot], verbs: [use]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: use-e2e-carot, namespace: %[1]s}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: use-e2e-carot}
subjects: [{apiGroup: rbac.authorization.k8s.io, kind: Group, name: "system:authenticated"}]
---
apiVersion: boxe.boxeai.github.io/v1alpha1
kind: EgressPolicy
metadata: {name: e2e-carot, namespace: %[1]s}
spec:
  sandboxSelector: {matchLabels: {boxe.dev/class: e2e-carot}}
  rules:
  - https:
      hosts: [example.com]
      routes: [{methods: [GET]}]
`, carNS), "apply", "-f", "-")

	bundles := map[string]string{}
	for _, b := range []string{"boxe.dev:component-identity:primary", "boxe.dev:sandbox-identity:primary", "boxe.dev:egress-mitm:primary", "boxe.dev:guest-trust:primary"} {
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

	t.Run("the Sandbox CA intermediate renews", func(t *testing.T) {
		renewed := carRenew(t, "boxe-sandbox-ca-intermediate")
		carLoaded(t, "boxe-identity", "server", renewed)
		// B's certificate is signed by the renewed intermediate; the
		// gateway verifies it against the unchanged root.
		carSandbox(t, "car-b")
		if code := carCurl("car-a"); code != "200" {
			t.Fatalf("A, on the old intermediate, failed after the renewal: %s", code)
		}
	})

	t.Run("the interception CA intermediate renews", func(t *testing.T) {
		renewed := carRenew(t, "boxe-egress-mitm-ca-intermediate")
		// The chain a Guest is served: the leaf and the intermediate, from
		// the renewed intermediate once boxe-certminter re-read its Secret
		// and the leaf it cached (15 minutes at most) was replaced.
		var chain []*x509.Certificate
		carEventually(t, 20*time.Minute, "a Guest is served a leaf from the renewed interception intermediate", func() (bool, string) {
			out, _ := exec.Command("kubectl", "--context", "kind-boxe", "-n", carNS, "exec", "car-b", "-c", "main", "--",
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
		carLoaded(t, "boxe-podcert", "signer", renewed)
		// boxe-identity, restarted, gets a component certificate from the
		// renewed intermediate; boxe-node's is still from the old one.
		carKubectl(t, "", "-n", carSys, "rollout", "restart", "deploy/boxe-identity")
		carKubectl(t, "", "-n", carSys, "rollout", "status", "deploy/boxe-identity", "--timeout=180s")
		pod := strings.TrimSpace(carKubectl(t, "", "-n", carSys, "get", "pods", "-l", "app.kubernetes.io/name=boxe-identity",
			"--field-selector=status.phase=Running", "-o", "jsonpath={.items[0].metadata.name}"))
		var chain []*x509.Certificate
		carEventually(t, 2*time.Minute, pod+" has a component certificate", func() (bool, string) {
			out, _ := carKubectlTry("", "-n", carSys, "get", "podcertificaterequests", "-o",
				fmt.Sprintf(`jsonpath={range .items[?(@.spec.podName=="%s")]}{.status.certificateChain}{end}`, pod))
			chain = carCerts([]byte(out))
			return len(chain) >= 2, fmt.Sprintf("%d certificates", len(chain))
		})
		if !chain[1].Equal(renewed) || chain[0].CheckSignatureFrom(renewed) != nil {
			t.Fatal("boxe-identity's component certificate is not from the renewed intermediate, served with it")
		}
		if chain[0].NotAfter.After(renewed.NotAfter) {
			t.Fatalf("the component certificate ends %s, after its intermediate %s", chain[0].NotAfter, renewed.NotAfter)
		}
		// boxe-node (old intermediate) and boxe-identity (new) authenticate
		// each other: C gets its Sandbox Certificate.
		carSandbox(t, "car-c")
	})

	t.Run("the ingress serving CA intermediate renews", func(t *testing.T) {
		renewed := carRenew(t, "boxe-ingress-serving-ca-intermediate")
		if len(renewed.PermittedDNSDomains) == 0 || !renewed.PermittedDNSDomainsCritical {
			t.Fatalf("renewed ingress serving intermediate lacks critical name constraints: %v", renewed.PermittedDNSDomains)
		}
		carLoaded(t, "boxe-ingress", "certs", renewed)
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
