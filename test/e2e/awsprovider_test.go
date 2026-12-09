//go:build e2e

// End-to-end: the aws Credential Provider against the Floci simulator
// on the kind cluster.
//
// It needs boxe-podcert and boxe-identity deployed (with the issuer). It
// builds and loads the provider image and the test client
// (test/e2e/awsprovider/client), deploys Floci (test/e2e/awsprovider/sim.yaml,
// pinned by digest) with a certificate from a CA the test generates and
// trusting the boxe issuer's serving CA, applies
// deploy/charts/boxe/templates/boxe-credprovider-aws.yaml pointed at Floci's STS, and sets
// Floci up: an OIDC provider for https://boxe-identity-issuer.boxe-system.svc
// with client ID sts.amazonaws.com, and role awp-research whose trust policy
// admits <issuer host>:sub like spiffe://boxe.local/ns/boxe-e2e-awsp/* and
// aud sts.amazonaws.com. It then shows, with real component certificates,
// real Sandbox Tokens and Floci verifying them against the issuer's JWKS:
//
//   - the provider gets role credentials for Sandbox awp-a in
//     boxe-e2e-awsp; GetCallerIdentity with them names the role and the
//     Sandbox as the session; a second call is served from the cache;
//   - Sandbox awp-b in boxe-e2e-awsp-other naming the same role is refused
//     by Floci (the trust policy's sub condition): PERMISSION_DENIED;
//   - static keys (a k8s.boxe.dev URI, served by boxe-credprovider-k8s) in
//     a namespace its namespace policy grants are served, and
//     GetCallerIdentity with them names the static user; another
//     namespace's are refused before any read (PERMISSION_DENIED); a URI
//     sent to the provider of the other kind is refused (INVALID_ARGUMENT);
//     every refusal is a plain gRPC status with no details;
//   - a Team pod without the client label cannot reach the provider (its
//     NetworkPolicy); a labelled boxe-system pod with another component
//     identity is refused as not the Egress Gateway (the RPC check,
//     UNAUTHENTICATED);
//   - awp-a deleted and re-created (same name and SPIFFE ID, new UID) gets
//     new credentials, never its predecessor's cached ones;
//   - the provider's log holds no credential and no token.
//
// Floci's built-in test/test key is never used: setup bootstraps through
// Floci's seeded deployer under a key ID of the test's, and deletes it.
//
// Namespaces boxe-e2e-awsp, boxe-e2e-awsp-other and boxe-e2e-awsp-sim are
// deleted afterwards and the provider Deployment is reset to the manifest
// (BOXE_E2E_KEEP=1 keeps them).
//
//	go test -tags e2e ./test/e2e/ -run AWSProvider -count=1 -v
package e2e

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

const (
	awpCtx       = "kind-boxe"
	awpNS        = "boxe-e2e-awsp"
	awpOtherNS   = "boxe-e2e-awsp-other"
	awpSimNS     = "boxe-e2e-awsp-sim"
	awpInstallNS = "boxe-system"
	awpGateway   = "boxe-e2e-awsp-gateway"
	awpIntruder  = "boxe-e2e-awsp-intruder"
	awpProvider  = "boxe-credprovider-aws"
	awpSimHost   = "floci." + awpSimNS + ".svc"
	awpEndpoint  = "https://" + awpSimHost
	awpRole      = "awp-research"
	awpDeployer  = "AKIABOXEE2EDEPLOYER1"
	awpCAPath    = "/var/run/sim-ca/ca.pem"
)

var awpRoot = func() string {
	_, f, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(f), "..", "..")
}()

func awpTry(name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	cmd.Dir = awpRoot
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func awpRun(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := awpTry(name, args...)
	if err != nil {
		t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
	}
	return out
}

func awpKubectl(t *testing.T, args ...string) string {
	t.Helper()
	return awpRun(t, "kubectl", append([]string{"--context", awpCtx}, args...)...)
}

// awpApplyStdin applies a manifest from stdin without echoing it (it may
// hold simulator keys).
func awpApplyStdin(t *testing.T, manifest string) {
	t.Helper()
	cmd := exec.Command("kubectl", "--context", awpCtx, "apply", "-f", "-")
	cmd.Stdin = strings.NewReader(manifest)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("kubectl apply: %v\n%s", err, out)
	}
}

func awpJSONPath(namespace, kind, name, path string) string {
	out, _ := awpTry("kubectl", "--context", awpCtx, "-n", namespace, "get", kind, name, "-o", "jsonpath="+path)
	return strings.TrimSpace(out)
}

func awpEventually(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out after %s waiting for: %s", timeout, what)
		}
		time.Sleep(3 * time.Second)
	}
	t.Logf("ok: %s", what)
}

func awpBuildImage(t *testing.T, pkg, name string) {
	t.Helper()
	bin := t.TempDir()
	build := exec.Command("go", "build", "-o", filepath.Join(bin, name), "./"+pkg)
	build.Dir = awpRoot
	build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+runtime.GOARCH)
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building %s: %v\n%s", pkg, err, out)
	}
	awpRun(t, "bash", "-c", fmt.Sprintf(`set -e; eval "$(hack/env.sh)"
docker build -q --build-arg CMD=%[1]s -t boxe/%[1]s:dev -f Dockerfile %[2]s >/dev/null
hack/image-push.sh boxe/%[1]s:dev`, name, bin))
}

// awpSimCerts returns a test CA and a serving leaf for the simulator's
// Service name, all PEM. RSA, PKCS#8, which Floci's TLS stack reads.
func awpSimCerts(t *testing.T) (caPEM, certPEM, keyPEM string) {
	t.Helper()
	caKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "boxe e2e awsp simulator CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: awpSimHost},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		DNSNames:    []string{awpSimHost, awpSimHost + ".cluster.local", "sts.amazonaws.com", "iam.amazonaws.com"},
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	k8, _ := x509.MarshalPKCS8PrivateKey(key)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})),
		string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: k8}))
}

func awpIndent(s string) string {
	return "    " + strings.ReplaceAll(strings.TrimSpace(s), "\n", "\n    ")
}

type awpResult struct {
	OK          bool              `json:"ok"`
	Code        string            `json:"code"`
	Reason      string            `json:"reason"`
	Domain      string            `json:"domain"`
	Metadata    map[string]string `json:"metadata"`
	Details     int               `json:"details"`
	Message     string            `json:"message"`
	HTTPStatus  int               `json:"http_status"`
	KeyIDSHA256 string            `json:"key_id_sha256"`
	HasSecret   bool              `json:"has_secret"`
	HasSession  bool              `json:"has_session_token"`
	Expire      string            `json:"expire_time"`
	CallerARN   string            `json:"caller_arn"`
	CallerError string            `json:"caller_error"`
}

func awpFetch(t *testing.T, clientNS, clientPod string, args ...string) awpResult {
	t.Helper()
	out := awpKubectl(t, append([]string{"-n", clientNS, "exec", clientPod, "--", "/app", "fetch",
		"--verify-endpoint=" + awpEndpoint, "--ca=" + awpCAPath}, args...)...)
	var r awpResult
	if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &r); err != nil {
		t.Fatalf("client output %q: %v", out, err)
	}
	t.Logf("%s/%s %v -> ok=%v code=%s reason=%s msg=%q caller=%s %s key=%.12s expire=%s",
		clientNS, clientPod, args, r.OK, r.Code, r.Reason, r.Message, r.CallerARN, r.CallerError, r.KeyIDSHA256, r.Expire)
	return r
}

func awpRefused(t *testing.T, r awpResult, code string, httpStatus int) {
	t.Helper()
	if r.OK {
		t.Fatalf("served, want %s", code)
	}
	if r.Code != code || r.Details != 0 || r.HTTPStatus != httpStatus {
		t.Fatalf("refused with %s (%d details, HTTP %d), want %s HTTP %d, no details",
			r.Code, r.Details, r.HTTPStatus, code, httpStatus)
	}
}

// Disruptive, runs alone: re-renders and restarts boxe-credprovider-aws.
func TestAWSProvider(t *testing.T) {
	awpBuildImage(t, "cmd/boxe-credprovider-aws", awpProvider)
	awpBuildImage(t, "test/e2e/awsprovider/client", "e2e-awsp")

	awpKubectl(t, "-n", awpInstallNS, "rollout", "status", "deploy/boxe-podcert", "--timeout=60s")
	awpKubectl(t, "-n", awpInstallNS, "rollout", "status", "deploy/boxe-identity", "--timeout=60s")
	awpEventually(t, time.Minute, "the component bundle, which the issuer's certificate chains to, is published", func() bool {
		out, err := awpTry("kubectl", "--context", awpCtx, "get", "clustertrustbundle", "boxe.dev:component-identity:primary", "-o", "jsonpath={.spec.signerName}")
		return err == nil && out == "boxe.dev/component-identity"
	})

	t.Cleanup(func() {
		if os.Getenv("BOXE_E2E_KEEP") != "" {
			return
		}
		_, _ = awpTry("kubectl", "--context", awpCtx, "-n", awpInstallNS, "delete", "pod", awpGateway, awpIntruder, "--ignore-not-found", "--wait=false")
		_, _ = awpTry("kubectl", "--context", awpCtx, "-n", awpInstallNS, "delete", "serviceaccount", awpIntruder, "--ignore-not-found")
		_, _ = awpTry("kubectl", "--context", awpCtx, "-n", awpInstallNS, "delete", "configmap", "awp-sim-ca", "--ignore-not-found")
		_, _ = awpTry("kubectl", "--context", awpCtx, "replace", "-f", installManifest("boxe-credprovider-aws.yaml"))
		_, _ = awpTry("kubectl", "--context", awpCtx, "delete", "namespace", awpNS, awpOtherNS, awpSimNS, "--ignore-not-found", "--wait=false")
	})

	// A fresh simulator each run: its state is in memory.
	awpKubectl(t, "delete", "namespace", awpSimNS, awpNS, awpOtherNS, "--ignore-not-found", "--wait=true", "--timeout=180s")

	// The simulator, on a certificate from the test's own CA.
	caPEM, certPEM, keyPEM := awpSimCerts(t)
	awpKubectl(t, "apply", "-f", "test/e2e/awsprovider/sim.yaml")
	awpApplyStdin(t, fmt.Sprintf(`apiVersion: v1
kind: Secret
metadata: {name: awp-floci-tls, namespace: %s}
type: kubernetes.io/tls
stringData:
  tls.crt: |
%s
  tls.key: |
%s
---
apiVersion: v1
kind: ConfigMap
metadata: {name: awp-sim-ca, namespace: %s}
data:
  ca.pem: |
%s
`, awpSimNS, awpIndent(certPEM), awpIndent(keyPEM), awpInstallNS, awpIndent(caPEM)))

	// The provider, pointed at the simulator's STS and its CA.
	awpKubectl(t, "apply", "-f", installManifest(awpProvider+".yaml"))
	awpKubectl(t, "-n", awpInstallNS, "patch", "deploy/"+awpProvider, "--type=json", "-p", `[
 {"op":"test","path":"/spec/template/spec/containers/0/args/6","value":"--sts-endpoint=https://sts.amazonaws.com"},
 {"op":"replace","path":"/spec/template/spec/containers/0/args/6","value":"--sts-endpoint=`+awpEndpoint+`"},
 {"op":"add","path":"/spec/template/spec/containers/0/args/-","value":"--sts-ca-file=`+awpCAPath+`"},
 {"op":"add","path":"/spec/template/spec/containers/0/volumeMounts/-","value":{"name":"sim-ca","mountPath":"/var/run/sim-ca","readOnly":true}},
 {"op":"add","path":"/spec/template/spec/volumes/-","value":{"name":"sim-ca","configMap":{"name":"awp-sim-ca"}}}]`)
	if args := awpJSONPath(awpInstallNS, "deploy", awpProvider, "{.spec.template.spec.containers[0].args}"); !strings.Contains(args, "--sts-endpoint="+awpEndpoint) ||
		strings.Contains(args, "sts.amazonaws.com") {
		t.Fatalf("provider args %s", args)
	}
	awpKubectl(t, "-n", awpInstallNS, "rollout", "restart", "deploy/"+awpProvider)

	awpKubectl(t, "apply", "-f", "test/e2e/awsprovider/clients.yaml")
	awpKubectl(t, append(asBoxeController, "apply", "-f", "test/e2e/awsprovider/sandboxes.yaml")...)
	awpKubectl(t, "-n", awpInstallNS, "rollout", "status", "deploy/"+awpProvider, "--timeout=120s")
	awpKubectl(t, "-n", awpSimNS, "rollout", "status", "deploy/floci", "--timeout=300s")
	awpKubectl(t, "-n", awpInstallNS, "wait", "pod/"+awpGateway, "--for=condition=Ready", "--timeout=120s")
	awpKubectl(t, "-n", awpNS, "wait", "pod/intruder", "--for=condition=Ready", "--timeout=120s")
	awpKubectl(t, "-n", awpInstallNS, "wait", "pod/"+awpIntruder, "--for=condition=Ready", "--timeout=120s")

	// Simulator setup, from the gateway stand-in (which has the CA).
	var setup struct {
		RoleARN         string `json:"role_arn"`
		OIDCProviderARN string `json:"oidc_provider_arn"`
		StaticKeyID     string `json:"static_access_key_id"`
		StaticSecret    string `json:"static_secret_access_key"`
		StaticUserARN   string `json:"static_user_arn"`
		DeployerRetired bool   `json:"deployer_retired"`
	}
	issuerHost := "boxe-identity-issuer.boxe-system.svc"
	var out string
	awpEventually(t, 2*time.Minute, "simulator setup", func() bool {
		var err error
		out, err = awpTry("kubectl", "--context", awpCtx, "-n", awpInstallNS, "exec", awpGateway, "--", "/app", "setup",
			"--endpoint="+awpEndpoint, "--ca="+awpCAPath, "--deployer-key-id="+awpDeployer,
			"--role="+awpRole, "--sub=spiffe://boxe.local/ns/"+awpNS+"/*")
		if err == nil {
			return true
		}
		// Only a simulator not yet reachable is retried: setup is not
		// idempotent once it has created anything.
		if !strings.Contains(out, "connection refused") {
			t.Fatalf("setup: %v\n%s", err, out)
		}
		return false
	})
	if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &setup); err != nil {
		t.Fatalf("setup output: %v", err) // never print it: it holds the static key
	}
	if setup.RoleARN != "arn:aws:iam::000000000000:role/"+awpRole || !setup.DeployerRetired ||
		!strings.HasSuffix(setup.OIDCProviderARN, "oidc-provider/"+issuerHost) || setup.StaticKeyID == "" || setup.StaticSecret == "" ||
		setup.StaticKeyID == "test" {
		t.Fatalf("setup: role %s, OIDC provider %s, deployer retired %v, static user %s", setup.RoleARN, setup.OIDCProviderARN, setup.DeployerRetired, setup.StaticUserARN)
	}
	t.Logf("simulator: role %s trusts sub spiffe://boxe.local/ns/%s/* from %s; static user %s; seeded deployer key deleted",
		setup.RoleARN, awpNS, setup.OIDCProviderARN, setup.StaticUserARN)
	awpApplyStdin(t, fmt.Sprintf(`apiVersion: v1
kind: Secret
metadata: {name: awp-s3, namespace: %s}
stringData: {AWS_ACCESS_KEY_ID: %q, AWS_SECRET_ACCESS_KEY: %q}
---
apiVersion: v1
kind: Secret
metadata: {name: awp-s3, namespace: %s}
stringData: {AWS_ACCESS_KEY_ID: %q, AWS_SECRET_ACCESS_KEY: %q}
`, awpNS, setup.StaticKeyID, setup.StaticSecret, awpOtherNS, setup.StaticKeyID, setup.StaticSecret))

	running := func(ns, pod string) bool { return awpJSONPath(ns, "pod", pod, "{.status.phase}") == "Running" }
	awpEventually(t, 5*time.Minute, "Sandboxes awp-a and awp-b are running", func() bool {
		return running(awpNS, "awp-a") && running(awpOtherNS, "awp-b")
	})
	aUID := awpJSONPath(awpNS, "sandboxes.agents.x-k8s.io", "awp-a", "{.metadata.uid}")
	bUID := awpJSONPath(awpOtherNS, "sandboxes.agents.x-k8s.io", "awp-b", "{.metadata.uid}")
	aID := "spiffe://boxe.local/ns/" + awpNS + "/sandbox/awp-a"
	bID := "spiffe://boxe.local/ns/" + awpOtherNS + "/sandbox/awp-b"
	gw := func(args ...string) awpResult { return awpFetch(t, awpInstallNS, awpGateway, args...) }
	role := func(id, name, uid string) awpResult {
		return gw("--sandbox="+id, "--sandbox-name="+name, "--sandbox-uid="+uid, "--role-arn="+setup.RoleARN)
	}
	sessionARN := "arn:aws:sts::000000000000:assumed-role/" + awpRole + "/awp-a"

	var first awpResult
	t.Run("role credentials for a Sandbox the trust policy admits", func(t *testing.T) {
		// The pod may have just started; the identity service mints only
		// for a running pod.
		awpEventually(t, time.Minute, "credentials for awp-a", func() bool {
			first = role(aID, "awp-a", aUID)
			return first.OK || first.Code != "FailedPrecondition"
		})
		if !first.OK || !first.HasSecret || !first.HasSession || first.Expire == "" {
			t.Fatalf("not served role credentials: %+v", first)
		}
		if first.CallerARN != sessionARN || first.CallerError != "" {
			t.Fatalf("GetCallerIdentity with the credentials: %q %s, want %s", first.CallerARN, first.CallerError, sessionARN)
		}
		exp, err := time.Parse(time.RFC3339, first.Expire)
		if err != nil || time.Until(exp) < 5*time.Minute {
			t.Fatalf("expiry %s", first.Expire)
		}
	})
	t.Run("a second call is served from the cache", func(t *testing.T) {
		again := role(aID, "awp-a", aUID)
		if !again.OK || again.KeyIDSHA256 != first.KeyIDSHA256 || again.Expire != first.Expire {
			t.Fatalf("not the cached credentials: %+v", again)
		}
	})
	t.Run("a Sandbox in another namespace naming the same role is refused by the simulator", func(t *testing.T) {
		var r awpResult
		awpEventually(t, time.Minute, "an answer for awp-b", func() bool {
			r = role(bID, "awp-b", bUID)
			return r.OK || r.Code != "FailedPrecondition"
		})
		awpRefused(t, r, "PermissionDenied", 403)
		if !strings.Contains(r.Message, "STS refused role "+setup.RoleARN) || !strings.Contains(r.Message, "AccessDenied") {
			t.Fatalf("refusal %+v: want the simulator's AccessDenied for the role", r)
		}
	})
	t.Run("static keys from a granted namespace", func(t *testing.T) {
		e2eGrant(t, awpNS, awpNS)
		r := gw("--sandbox="+aID, "--sandbox-name=awp-a", "--sandbox-uid="+aUID, "--secret-namespace="+awpNS, "--secret-name=awp-s3")
		if !r.OK || !r.HasSecret || r.HasSession || r.Expire != "" || r.CallerARN != setup.StaticUserARN {
			t.Fatalf("static keys: %+v, want caller %s", r, setup.StaticUserARN)
		}
		// Another namespace's Secret, though it exists.
		r = gw("--sandbox="+aID, "--sandbox-name=awp-a", "--sandbox-uid="+aUID, "--secret-namespace="+awpOtherNS, "--secret-name=awp-s3")
		awpRefused(t, r, "PermissionDenied", 403)
		// Each provider serves its own URIs: the wrong kind is refused,
		// reading nothing.
		r = gw("--sandbox="+aID, "--sandbox-name=awp-a", "--sandbox-uid="+aUID, "--uri=boxe-secret://k8s.boxe.dev/"+awpNS+"/awp-s3",
			"--addr=boxe-credprovider-aws.boxe-system.svc:9443")
		awpRefused(t, r, "InvalidArgument", 403)
		r = gw("--sandbox="+aID, "--sandbox-name=awp-a", "--sandbox-uid="+aUID, "--uri=boxe-secret://aws.boxe.dev/role/"+setup.RoleARN,
			"--addr=boxe-credprovider-k8s.boxe-system.svc:9443")
		awpRefused(t, r, "InvalidArgument", 403)
	})
	t.Run("NetworkPolicy: an unlabelled Team pod cannot connect", func(t *testing.T) {
		r := awpFetch(t, awpNS, "intruder", "--sandbox="+aID, "--sandbox-name=awp-a", "--sandbox-uid="+aUID, "--role-arn="+setup.RoleARN)
		if r.OK || (r.Code != "Unavailable" && r.Code != "DeadlineExceeded") {
			t.Fatalf("want a connection failure with no provider answer, got %+v", r)
		}
	})
	t.Run("RPC: a labelled pod that is not the Egress Gateway", func(t *testing.T) {
		r := awpFetch(t, awpInstallNS, awpIntruder, "--sandbox="+aID, "--sandbox-name=awp-a", "--sandbox-uid="+aUID, "--role-arn="+setup.RoleARN)
		awpRefused(t, r, "Unauthenticated", 403)
		r = awpFetch(t, awpInstallNS, awpIntruder, "--sandbox="+aID, "--sandbox-name=awp-a", "--sandbox-uid="+aUID, "--secret-namespace="+awpNS, "--secret-name=awp-s3")
		awpRefused(t, r, "Unauthenticated", 403)
	})

	// Delete and re-create awp-a: same name and SPIFFE ID, new UID.
	// Deleting the claim deletes its Sandbox; applying it again (as
	// boxe-controller) makes a new one of the same name.
	awpKubectl(t, "-n", awpNS, "delete", "sandboxclaims.extensions.agents.x-k8s.io", "awp-a", "--wait=true", "--timeout=120s")
	awpEventually(t, 2*time.Minute, "Sandbox awp-a is gone", func() bool {
		return awpJSONPath(awpNS, "sandboxes.agents.x-k8s.io", "awp-a", "{.metadata.uid}") != aUID
	})
	awpKubectl(t, append(asBoxeController, "apply", "-f", "test/e2e/awsprovider/sandboxes.yaml")...)
	var newUID string
	awpEventually(t, time.Minute, "awp-a is re-created with a new UID", func() bool {
		newUID = awpJSONPath(awpNS, "sandboxes.agents.x-k8s.io", "awp-a", "{.metadata.uid}")
		return newUID != "" && newUID != aUID
	})
	t.Run("a re-created Sandbox gets new credentials, not its predecessor's", func(t *testing.T) {
		var r awpResult
		awpEventually(t, 5*time.Minute, "credentials for the new awp-a", func() bool {
			r = role(aID, "awp-a", newUID)
			if !r.OK && r.Code != "FailedPrecondition" {
				t.Fatalf("unexpected refusal %+v", r)
			}
			return r.OK
		})
		if r.KeyIDSHA256 == first.KeyIDSHA256 || r.CallerARN != sessionARN {
			t.Fatalf("re-created Sandbox: %+v (predecessor key %.12s)", r, first.KeyIDSHA256)
		}
	})

	// The provider logs references and outcomes, never credentials or tokens.
	logs := awpKubectl(t, "-n", awpInstallNS, "logs", "deploy/"+awpProvider, "--tail=-1")
	for _, s := range []string{setup.StaticKeyID, setup.StaticSecret, "ASIA", "eyJ", "SessionToken", "SecretAccessKey"} {
		if strings.Contains(logs, s) {
			t.Errorf("provider log contains %.4s...", s)
		}
	}
	for _, s := range []string{`"source":"cache"`, `"source":"sts"`, `"code":"PermissionDenied"`, `"code":"Unauthenticated"`} {
		if !strings.Contains(logs, s) {
			t.Errorf("provider log lacks %s:\n%s", s, logs)
		}
	}
}
