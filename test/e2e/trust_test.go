//go:build e2e

// End-to-end: inside a Guest claimed from the base-image template
// (test/e2e/testdata/sandbox-base.yaml) running the base image (images/sandbox-base),
// curl, Python requests, Node fetch, git clone over HTTPS, docker pull and a
// docker build with network RUN steps all succeed against Inspect hosts with
// no flags at all, and each connection really is intercepted by the boxe
// egress gateway (issuer is the MITM root; without that root the same request
// fails certificate verification). A host outside the policy still fails,
// from the Guest and from a nested container.
//
// Uses the real egress path (boxe-node Tunnel, DNS relay, boxe-egress) and
// real internet hosts (example.com, github.com, Docker Hub, Alpine's CDN,
// PyPI), so it needs outbound internet from the cluster. It builds
// localhost:5001/boxe/sandbox-base:dev, publishes the public-roots ClusterTrustBundle
// (hack/public-roots.sh) and runs in namespace boxe-e2e-trust, deleted at the
// end (BOXE_E2E_KEEP=1 keeps it).
//
//	go test -tags e2e ./test/e2e/ -run TrustBundle -count=1 -v
package e2e

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	tbNS     = "boxe-e2e-trust"
	tbBundle = "/etc/boxe/trust/ca-bundle.pem"
	// tbIssuer and tbIssuerCA are how curl -v prints the MITM root's
	// subject: O=boxe, and a CN naming egress-mitm (cert-manager's
	// "boxe egress-mitm CA", or an older pool's "egress-mitm-<date>").
	tbIssuer   = "issuer: O=boxe; CN="
	tbIssuerCA = "egress-mitm"
)

// tbVars are the trust variables the sample template sets.
var tbVars = []string{
	"SSL_CERT_FILE", "NODE_EXTRA_CA_CERTS", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE",
	"GIT_SSL_CAINFO", "PIP_CERT", "AWS_CA_BUNDLE", "CARGO_HTTP_CAINFO", "DENO_CERT",
	"GRPC_DEFAULT_SSL_ROOTS_FILE_PATH", "CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE",
}

type tbGuest struct {
	e   *env
	pod string
}

// sh runs script in the Guest's main container; stdin may be nil. -i only
// with stdin: kubectl exec -i on an empty stdin can hang on large output.
func (g tbGuest) sh(stdin []byte, script string) (string, error) {
	args := []string{"--context", ctx, "-n", tbNS, "exec", g.pod, "-c", "main"}
	if stdin != nil {
		args = append(args, "-i")
	}
	return g.e.run(stdin, "kubectl", append(args, "--", "sh", "-c", script)...)
}

func (g tbGuest) must(t *testing.T, stdin []byte, script string) string {
	t.Helper()
	out, err := g.sh(stdin, script)
	if err != nil {
		t.Fatalf("%s: %v\n%s", script, err, out)
	}
	return out
}

func tbContains(t *testing.T, out string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(out, w) {
			t.Errorf("output lacks %q:\n%s", w, out)
		}
	}
}

// Isolated: its own namespace; republishes the public roots it reads.
func TestTrustBundle(t *testing.T) {
	parallelSuite(t, guestMiB(2, 2048), tbNS)
	e := &env{t: t, env: dockerEnv(t)}
	e.must(nil, "make", "-C", root, "sandbox-base-image")
	e.must(nil, filepath.Join(root, "hack", "public-roots.sh"))
	e.mustKubectl("get", "clustertrustbundle", "boxe.dev:egress-mitm:primary")

	_, _ = e.kubectl("delete", "ns", tbNS, "--wait=true", "--timeout=120s")
	e2eCreateTeamNS(t, tbNS)
	if os.Getenv("BOXE_E2E_KEEP") == "" {
		t.Cleanup(func() { _, _ = e.kubectl("delete", "ns", tbNS, "--wait=false") })
	}
	td := filepath.Join(root, "test", "e2e", "trust")
	e.mustKubectl("apply", "-f", filepath.Join(td, "policy.yaml"))
	e.mustKubectl(append(asBoxeController, "-n", tbNS, "apply", "-f", filepath.Join(root, "test", "e2e", "testdata", "sandbox-base.yaml"))...)
	e.mustKubectl(append(asBoxeController, "apply", "-f", filepath.Join(td, "sandbox.yaml"))...)

	claimUID := eventually(t, "claim uid", time.Minute, func() (bool, string) {
		uid := e.jsonpath("sandboxclaim", "trust", tbNS, "{.metadata.uid}")
		return uid != "", uid
	})
	g := tbGuest{e: e}
	g.pod = eventually(t, "claimed pod", 3*time.Minute, func() (bool, string) {
		out, err := e.kubectl("-n", tbNS, "get", "pod", "-l", "agents.x-k8s.io/claim-uid="+claimUID,
			"-o", "jsonpath={.items[*].metadata.name}")
		return err == nil && strings.TrimSpace(out) != "", strings.TrimSpace(out)
	})
	e.waitPodReady(tbNS, g.pod, 5*time.Minute)
	// The claimed pod's egress starts once boxe-node registers it.
	eventually(t, "egress from the Guest", time.Minute, func() (bool, string) {
		out, err := g.sh(nil, "curl -sS -m 10 -o /dev/null -w '%{http_code}' https://example.com/")
		return err == nil && out == "200", out
	})

	mitm := e.mustKubectl("get", "clustertrustbundle", "boxe.dev:egress-mitm:primary", "-o", "jsonpath={.spec.trustBundle}")

	t.Run("one-bundle", func(t *testing.T) {
		bundle := g.must(t, nil, "cat "+tbBundle)
		// Certificate by certificate: the kubelet sorts a projected bundle.
		have := gtFingerprints(bundle)
		for _, fp := range gtFingerprints(mitm) {
			if !slices.Contains(have, fp) {
				t.Errorf("%s does not contain the MITM root %s", tbBundle, fp[:12])
			}
		}
		if n := strings.Count(bundle, "BEGIN CERTIFICATE"); n < 100 {
			t.Errorf("%s holds %d certificates; want the public roots too", tbBundle, n)
		}
		env := g.must(t, nil, "env")
		for _, v := range tbVars {
			tbContains(t, env, v+"="+tbBundle+"\n")
		}
		// The system store too, for tools that ignore the variables.
		store := gtFingerprints(g.must(t, nil, "cat /etc/ssl/certs/ca-certificates.crt"))
		for _, fp := range gtFingerprints(mitm) {
			if !slices.Contains(store, fp) {
				t.Errorf("the system store does not contain the MITM root %s", fp[:12])
			}
		}
	})

	t.Run("curl", func(t *testing.T) {
		out := g.must(t, nil, "curl -sS -m 20 -v -o /dev/null -w 'status=%{http_code}\\n' https://example.com/ 2>&1")
		tbContains(t, out, tbIssuer, tbIssuerCA, "status=200")
	})

	t.Run("curl-system-store", func(t *testing.T) {
		// No variables at all: only the system store can make this work.
		out := g.must(t, nil, "env -i PATH=/usr/bin:/bin curl -sS -m 20 -o /dev/null -w 'status=%{http_code}\\n' https://example.com/")
		tbContains(t, out, "status=200")
	})

	t.Run("python-requests", func(t *testing.T) {
		out := g.must(t, nil, `python3 -c 'import requests; r = requests.get("https://example.com/", timeout=20); print("status=%d" % r.status_code)'`)
		tbContains(t, out, "status=200")
	})

	t.Run("node-fetch", func(t *testing.T) {
		out := g.must(t, nil, `node -e 'fetch("https://example.com/").then(r => console.log("status=" + r.status)).catch(e => { console.error(e.cause || e); process.exit(1) })'`)
		tbContains(t, out, "status=200")
	})

	t.Run("git-clone", func(t *testing.T) {
		out := g.must(t, nil, "rm -rf /tmp/hw && git clone -q --depth 1 https://github.com/octocat/Hello-World.git /tmp/hw && cat /tmp/hw/README")
		tbContains(t, out, "Hello World")
	})

	t.Run("docker-pull", func(t *testing.T) {
		out := g.must(t, nil, "docker rmi -f alpine:3.22 >/dev/null 2>&1; docker pull alpine:3.22 2>&1")
		tbContains(t, out, "Downloaded newer image for alpine:3.22")
	})

	t.Run("docker-build", func(t *testing.T) {
		df, err := os.ReadFile(filepath.Join(td, "Dockerfile"))
		if err != nil {
			t.Fatal(err)
		}
		// Two execs: kubectl exec -i has returned empty output for a long command.
		g.must(t, df, "rm -rf /tmp/build && mkdir -p /tmp/build && cat >/tmp/build/Dockerfile")
		out := g.must(t, nil, "cd /tmp/build && docker build --no-cache --progress=plain -t boxe-trust-test . 2>&1")
		tbContains(t, out, "curl in RUN: 200", "pip in RUN: 1.17.0")
		// The bundle's mountpoint must not have been committed into a layer.
		g.must(t, nil, "docker run --rm -e BOXE_NESTED_TRUST=off boxe-trust-test sh -c 'test ! -e /dev/boxe && test ! -e /etc/boxe'")
	})

	t.Run("docker-run", func(t *testing.T) {
		out := g.must(t, nil, "docker run --rm boxe-trust-test curl -sS -m 20 -v -o /dev/null -w 'status=%{http_code}\\n' https://example.com/ 2>&1")
		tbContains(t, out, tbIssuer, tbIssuerCA, "status=200")
	})

	// The successes above are interception, not a bypass: the same request
	// without the MITM root fails verification, and an uncovered host fails.
	t.Run("negative", func(t *testing.T) {
		// The Guest's bundle minus the MITM root(s): the public roots alone
		// (and no CA directory, which now holds the MITM root as well).
		pubOnly := `python3 -c 'import re; b = open("` + tbBundle + `").read(); m = open("/etc/boxe/trust/boxe-mitm.pem").read(); ` +
			`open("/tmp/public-only.pem", "w").write("\n".join(c for c in re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", b, re.S) if c not in m))' && ` +
			"mkdir -p /tmp/no-capath && curl -sS -m 20 --cacert /tmp/public-only.pem --capath /tmp/no-capath -o /dev/null https://example.com/ 2>&1; echo rc=$?"
		tbContains(t, g.must(t, nil, pubOnly), "rc=60")
		tbContains(t, g.must(t, nil, "curl -sS -m 20 -o /dev/null https://www.google.com/ 2>&1; echo rc=$?"), "Could not resolve host", "rc=6\n")
		tbContains(t, g.must(t, nil, "docker run --rm -e BOXE_NESTED_TRUST=off boxe-trust-test curl -sS -m 20 -o /dev/null https://example.com/ 2>&1; echo rc=$?"), "rc=60")
		tbContains(t, g.must(t, nil, "docker run --rm boxe-trust-test curl -sS -m 20 -o /dev/null https://www.google.com/ 2>&1; echo rc=$?"), "Could not resolve host", "rc=6\n")
	})
}

// tbRoots splits a PEM bundle into its certificates, each as PEM text.
func tbRoots(bundle string) []string {
	var roots []string
	for _, part := range strings.SplitAfter(strings.TrimSpace(bundle), "-----END CERTIFICATE-----") {
		if p := strings.TrimSpace(part); p != "" {
			roots = append(roots, p)
		}
	}
	return roots
}
