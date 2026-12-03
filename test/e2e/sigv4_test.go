//go:build e2e

// P3.4 end-to-end: the awsSigV4 effect, from inside Kata Guests through
// boxe-node's Tunnel and boxe-egress, against Floci (the phase 3 simulator,
// test/e2e/awsprovider/sim.yaml) serving the real AWS hostnames, which the
// test points cluster DNS at. The Guests run the unmodified AWS CLI v2 and
// boto3 (test/e2e/sigv4/guest) with Placeholder keys (AKIABOXEPLACEHOLDER;
// never test/test, which Floci always accepts). Floci checks every
// signature and accepts only keys it issued. The test shows:
//
//   - sv-alice, a claimed Sandbox under a role rule: with the CLI, STS
//     GetCallerIdentity (query protocol, body buffered and signed) names the
//     role and the claim's name as the session (D36); S3 create, put, get,
//     list, delete with virtual-hosted addressing (payload hash header,
//     streamed); a multipart upload of 24 MiB, far above the 1 MiB buffer
//     cap; DynamoDB create, put, get, list (JSON protocol, buffered); a
//     DynamoDB item over the cap is refused 413 by the gateway; with boto3
//     the same calls, including a 2 MiB put_object that sends
//     Expect: 100-continue; role credentials are served from the gateway's
//     cache after the first request;
//   - sv-bob, a direct Sandbox: a route rule with static keys limits it to
//     bucket sv-one (path-style); sv-two is refused route_not_matched and
//     never reaches the store; the role rule's trust policy does not match
//     its SPIFFE ID, so STS refuses the role (403 credential_refused) and
//     its request is not forwarded;
//   - Guest signatures the gateway cannot re-sign are 400 sigv4_invalid;
//   - neither the role credentials (read back from the provider's cache
//     through a stand-in gateway) nor the static keys appear in any log,
//     event, metric or response.
//
// It changes, and restores at the end: CoreDNS's Corefile (a us-east-1
// zone answering Floci's address), ConfigMap boxe-egress-upstream-ca (the
// simulator's CA; boxe-egress restarted), boxe-credprovider-aws (its STS
// endpoint and CA; reset to the manifest). Needs the stack deployed with
// this package's CRD and images. BOXE_E2E_KEEP=1 keeps the namespaces.
//
//	go test -tags e2e ./test/e2e/ -run SigV4 -count=1 -v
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
	"strings"
	"testing"
	"time"
)

const (
	svNS       = "boxe-e2e-sigv4"
	svSimNS    = "boxe-e2e-sigv4-sim"
	svSimHost  = "floci." + svSimNS + ".svc"
	svEndpoint = "https://" + svSimHost
	svRole     = "sv-agent"
	svRoleARN  = "arn:aws:iam::000000000000:role/" + svRole
	svGateway  = "boxe-e2e-sv-gateway"
	svCAPath   = "/var/run/sim-ca/ca.pem"
	svAlice    = "sv-alice"
	svBob      = "sv-bob"
	svImage    = "localhost:5001/boxe/e2e-sv-guest:dev"
)

// svNames are the AWS hostnames Floci serves for the test, all us-east-1.
var svNames = []string{"s3.us-east-1.amazonaws.com", "*.s3.us-east-1.amazonaws.com", "sts.us-east-1.amazonaws.com",
	"dynamodb.us-east-1.amazonaws.com", "sts.amazonaws.com", svSimHost, svSimHost + ".cluster.local"}

func svCerts(t *testing.T) (caPEM, certPEM, keyPEM string) {
	t.Helper()
	return svSimCerts(t, svSimHost, svNames)
}

// svSimCerts returns a test CA and a serving leaf for a simulator named cn
// that also serves names, all PEM: RSA, PKCS#8, which Floci's TLS stack
// reads.
func svSimCerts(t *testing.T, cn string, names []string) (caPEM, certPEM, keyPEM string) {
	t.Helper()
	caKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "boxe e2e sigv4 simulator CA"},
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
	leafTmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: cn},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), DNSNames: names,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	k8, _ := x509.MarshalPKCS8PrivateKey(key)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})),
		string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: k8}))
}

// svGuestSaw is everything the Guests received, for the leak scan.
var svGuestSaw strings.Builder

// svSh runs a shell script in a Guest and returns its combined output and
// exit status.
func svSh(t *testing.T, pod, script string) (string, error) {
	t.Helper()
	out, err := dlTry("-n", svNS, "exec", pod, "-c", "c", "--", "sh", "-c", script)
	svGuestSaw.WriteString(out)
	return out, err
}

func svMustSh(t *testing.T, pod, script string) string {
	t.Helper()
	out, err := svSh(t, pod, script)
	if err != nil {
		t.Fatalf("%s: %s: %v\n%s", pod, script, err, out)
	}
	return out
}

// svEvents are the request events for host since t0 whose path starts with
// prefix.
func svEvents(t *testing.T, since time.Time, host, prefix string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, ev := range dlLines(t, "boxe.decision", since) {
		if dlStr(ev, "stage") == "request" && dlStr(ev, "destination.host") == host && strings.HasPrefix(dlStr(ev, "request.path"), prefix) {
			out = append(out, ev)
		}
	}
	return out
}

// svWaitEvents waits until cond holds for the events of host since t0.
func svWaitEvents(t *testing.T, since time.Time, host, prefix, what string, cond func([]map[string]any) bool) []map[string]any {
	t.Helper()
	var evs []map[string]any
	deadline := time.Now().Add(20 * time.Second)
	for {
		evs = svEvents(t, since, host, prefix)
		if cond(evs) {
			t.Logf("ok: %s (%d events)", what, len(evs))
			return evs
		}
		if time.Now().After(deadline) {
			b, _ := json.Marshal(evs)
			t.Fatalf("%s: events %s", what, b)
		}
		time.Sleep(time.Second)
	}
}

func svAll(evs []map[string]any, want map[string]string) bool {
	if len(evs) == 0 {
		return false
	}
	for _, ev := range evs {
		for k, v := range want {
			if dlStr(ev, k) != v {
				return false
			}
		}
	}
	return true
}

func svAny(evs []map[string]any, want map[string]string) bool {
	for _, ev := range evs {
		ok := true
		for k, v := range want {
			ok = ok && dlStr(ev, k) == v
		}
		if ok {
			return true
		}
	}
	return false
}

func svApplyStdin(t *testing.T, manifest string) {
	t.Helper()
	cmd := exec.Command("kubectl", "--context", dlCtx, "apply", "-f", "-")
	cmd.Stdin = strings.NewReader(manifest)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("kubectl apply: %v\n%s", err, out)
	}
}

// Disruptive, runs alone: changes CoreDNS, boxe-credprovider-aws and boxe-egress-upstream-ca.
func TestSigV4(t *testing.T) {
	awpBuildImage(t, "test/e2e/awsprovider/client", "e2e-awsp")
	hcBash(t, fmt.Sprintf(`eval "$(hack/env.sh)"
docker build -q -t %[1]s test/e2e/sigv4/guest >/dev/null
hack/image-push.sh %[1]s`, svImage))
	for _, d := range []string{"deploy/boxe-egress", "ds/boxe-node", "deploy/boxe-identity", "deploy/boxe-podcert"} {
		dlKubectl(t, "-n", dlInstallNS, "rollout", "status", d, "--timeout=120s")
	}

	corefile := dlKubectl(t, "-n", "kube-system", "get", "configmap", "coredns", "-o", "jsonpath={.data.Corefile}")
	if strings.Contains(corefile, "us-east-1.amazonaws.com") {
		t.Fatalf("CoreDNS already serves us-east-1.amazonaws.com (a previous run not cleaned up?):\n%s", corefile)
	}
	t.Cleanup(func() {
		if os.Getenv("BOXE_E2E_SV_DEBUG") != "" {
			// Leave everything in place for inspection; the original
			// Corefile is printed to restore by hand.
			t.Logf("BOXE_E2E_SV_DEBUG: nothing restored; original Corefile:\n%s", corefile)
			return
		}
		svSetCorefile(t, corefile)
		_, _ = dlTry("-n", dlInstallNS, "delete", "pod", svGateway, "--ignore-not-found", "--wait=false")
		_, _ = dlTry("-n", dlInstallNS, "delete", "configmap", "sv-sim-ca", "--ignore-not-found")
		_, _ = dlTry("replace", "-f", installManifest("boxe-credprovider-aws.yaml"))
		_, _ = dlTry("-n", dlInstallNS, "delete", "configmap", "boxe-egress-upstream-ca", "--ignore-not-found")
		_, _ = dlTry("-n", dlInstallNS, "rollout", "restart", "deploy/boxe-egress")
		if os.Getenv("BOXE_E2E_KEEP") == "" {
			_, _ = dlTry("delete", "namespace", svNS, svSimNS, "--ignore-not-found", "--wait=false")
		}
		_, _ = dlTry("-n", dlInstallNS, "rollout", "status", "deploy/boxe-egress", "--timeout=180s")
	})
	dlKubectl(t, "delete", "namespace", svNS, svSimNS, "--ignore-not-found", "--wait=true", "--timeout=180s")

	// The simulator, in its own namespace, on a certificate for the AWS
	// names from the test's CA.
	sim, err := os.ReadFile(filepath.Join(dlRoot, "test/e2e/awsprovider/sim.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	caPEM, certPEM, keyPEM := svCerts(t)
	svApplyStdin(t, strings.ReplaceAll(string(sim), awpSimNS, svSimNS))
	svApplyStdin(t, fmt.Sprintf(`apiVersion: v1
kind: Secret
metadata: {name: awp-floci-tls, namespace: %[1]s}
type: kubernetes.io/tls
stringData:
  tls.crt: |
%[2]s
  tls.key: |
%[3]s
---
apiVersion: v1
kind: ConfigMap
metadata: {name: sv-sim-ca, namespace: %[5]s}
data:
  ca.pem: |
%[4]s
---
apiVersion: v1
kind: ConfigMap
metadata: {name: boxe-egress-upstream-ca, namespace: %[5]s}
data:
  ca.pem: |
%[4]s
---
apiVersion: v1
kind: ConfigMap
metadata: {name: sv-sim-ca, namespace: %[1]s}
data:
  ca.pem: |
%[4]s
`, svSimNS, awpIndent(certPEM), awpIndent(keyPEM), awpIndent(caPEM), dlInstallNS))
	dlKubectl(t, "-n", svSimNS, "rollout", "status", "deploy/floci", "--timeout=300s")
	flociIP := strings.TrimSpace(dlKubectl(t, "-n", svSimNS, "get", "svc", "floci", "-o", "jsonpath={.spec.clusterIP}"))

	// Cluster DNS: the us-east-1 AWS names are Floci, for the Guests (through
	// the DNS relay) and for the gateway alike.
	svSetCorefile(t, corefile+fmt.Sprintf(`
us-east-1.amazonaws.com:53 {
    errors
    template IN A {
        answer "{{ .Name }} 30 IN A %s"
    }
    template IN AAAA {
        rcode NOERROR
    }
}
`, flociIP))

	// The gateway trusts the simulator's CA; the aws provider calls its STS.
	dlKubectl(t, "-n", dlInstallNS, "rollout", "restart", "deploy/boxe-egress")
	dlKubectl(t, "apply", "-f", installManifest("boxe-credprovider-aws.yaml"))
	dlKubectl(t, "-n", dlInstallNS, "patch", "deploy/boxe-credprovider-aws", "--type=json", "-p", `[
 {"op":"test","path":"/spec/template/spec/containers/0/args/6","value":"--sts-endpoint=https://sts.amazonaws.com"},
 {"op":"replace","path":"/spec/template/spec/containers/0/args/6","value":"--sts-endpoint=`+svEndpoint+`"},
 {"op":"add","path":"/spec/template/spec/containers/0/args/-","value":"--sts-ca-file=`+svCAPath+`"},
 {"op":"add","path":"/spec/template/spec/containers/0/volumeMounts/-","value":{"name":"sim-ca","mountPath":"/var/run/sim-ca","readOnly":true}},
 {"op":"add","path":"/spec/template/spec/volumes/-","value":{"name":"sim-ca","configMap":{"name":"sv-sim-ca"}}}]`)
	dlKubectl(t, "-n", dlInstallNS, "rollout", "restart", "deploy/boxe-credprovider-aws")

	// The setup client and a stand-in gateway (for the leak scan: it reads
	// the role credentials back from the provider's cache).
	svApplyStdin(t, svClients())
	dlKubectl(t, "-n", dlInstallNS, "rollout", "status", "deploy/boxe-egress", "--timeout=180s")
	dlKubectl(t, "-n", dlInstallNS, "rollout", "status", "deploy/boxe-credprovider-aws", "--timeout=120s")
	dlKubectl(t, "-n", svSimNS, "wait", "pod/sv-setup", "--for=condition=Ready", "--timeout=120s")
	dlKubectl(t, "-n", dlInstallNS, "wait", "pod/"+svGateway, "--for=condition=Ready", "--timeout=120s")

	var setup struct {
		RoleARN       string `json:"role_arn"`
		StaticKeyID   string `json:"static_access_key_id"`
		StaticSecret  string `json:"static_secret_access_key"`
		StaticUserARN string `json:"static_user_arn"`
		Retired       bool   `json:"deployer_retired"`
	}
	perms := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:*","dynamodb:*"],"Resource":"*"}]}`
	var out string
	dlEventually(t, 2*time.Minute, "simulator setup", func() (bool, string) {
		var err error
		out, err = dlTry("-n", svSimNS, "exec", "sv-setup", "--", "/app", "setup", "--endpoint="+svEndpoint, "--ca=/var/run/sim-ca/ca.pem",
			"--deployer-key-id="+awpDeployer, "--role="+svRole, "--sub=spiffe://boxe.local/ns/"+svNS+"/sandbox/*", "--policy="+perms)
		if err != nil && !strings.Contains(out, "connection refused") {
			t.Fatalf("setup: %v\n%s", err, out)
		}
		return err == nil, "simulator not reachable yet"
	})
	if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &setup); err != nil {
		t.Fatalf("setup output: %v", err) // never print it: it holds the static key
	}
	if setup.RoleARN != svRoleARN || !setup.Retired || setup.StaticKeyID == "" || setup.StaticKeyID == "test" {
		t.Fatalf("setup: role %s, deployer retired %v, static user %s", setup.RoleARN, setup.Retired, setup.StaticUserARN)
	}
	svApplyStdin(t, fmt.Sprintf(`apiVersion: v1
kind: Namespace
metadata: {name: %[1]s}
---
apiVersion: v1
kind: Secret
metadata: {name: sv-static, namespace: %[1]s}
stringData: {AWS_ACCESS_KEY_ID: %[2]q, AWS_SECRET_ACCESS_KEY: %[3]q}
`, svNS, setup.StaticKeyID, setup.StaticSecret))
	// Static keys are the k8s provider's, under its namespace policy.
	e2eGrant(t, svNS, svNS)
	dlKubectl(t, "apply", "-f", "test/e2e/sigv4/sandboxes.yaml")
	if got := dlKubectl(t, "-n", svNS, "get", "egresspolicy", "sv-role", "-o", "jsonpath={.spec.rules[0].https.effects.resignAwsSigV4.credentialUri}"); got != "boxe-secret://aws.boxe.dev/role/"+svRoleARN {
		t.Fatalf("resignAwsSigV4 not stored as written (%q): is the CRD current?", got)
	}

	// sv-alice: the claim adopts the warm pool's Sandbox.
	var alicePod string
	dlEventually(t, 5*time.Minute, "claim sv-alice is bound to a running pod", func() (bool, string) {
		uid := strings.TrimSpace(dlKubectl(t, "-n", svNS, "get", "sandboxclaim", svAlice, "-o", "jsonpath={.metadata.uid}"))
		out, err := dlTry("-n", svNS, "get", "pods", "-l", "agents.x-k8s.io/claim-uid="+uid, "--field-selector=status.phase=Running",
			"-o", "jsonpath={.items[*].metadata.name}")
		alicePod = strings.TrimSpace(out)
		return err == nil && uid != "" && alicePod != "" && !strings.Contains(alicePod, " "), out
	})
	dlKubectl(t, "-n", svNS, "wait", "pod/"+alicePod, "pod/"+svBob, "--for=condition=Ready", "--timeout=300s")
	aliceUID := strings.TrimSpace(dlKubectl(t, "-n", svNS, "get", "sandboxes.agents.x-k8s.io", alicePod, "-o", "jsonpath={.metadata.uid}"))
	t.Logf("sv-alice is Sandbox %s (%s)", alicePod, aliceUID)

	sessionARN := "arn:aws:sts::000000000000:assumed-role/" + svRole + "/" + svAlice
	since := time.Now().Add(-2 * time.Second)
	var identity string
	dlEventually(t, svSTSWait(), "STS through the gateway (DNS and policy settled)", func() (bool, string) {
		out, err := svSh(t, alicePod, "aws sts get-caller-identity --query Arn --output text 2>&1")
		identity = strings.TrimSpace(out)
		if err != nil {
			for _, ev := range svEvents(t, since, "sts.us-east-1.amazonaws.com", "/") {
				b, _ := json.Marshal(ev)
				t.Logf("event: %s", b)
			}
		}
		return err == nil, fmt.Sprintf("%v: %s", err, out)
	})

	t.Run("STS GetCallerIdentity (query protocol): the role, with the claim's name as the session (D36)", func(t *testing.T) {
		if identity != sessionARN {
			t.Fatalf("caller %q, want %q (session name is the claim name, not the Sandbox's %s)", identity, sessionARN, alicePod)
		}
		svWaitEvents(t, since, "sts.us-east-1.amazonaws.com", "/", "STS allowed and signed over its buffered body", func(evs []map[string]any) bool {
			return svAny(evs, map[string]string{"decision": "allow", "reason": "rule_matched", "credential.type": "resignAwsSigV4",
				"credential.credential_uri": "boxe-secret://aws.boxe.dev/role/" + svRoleARN, "credential.injected": "true", "credential.body": "buffer"})
		})
	})

	t.Run("S3 with the CLI: create, put, get, list, delete; virtual-hosted, streamed", func(t *testing.T) {
		svMustSh(t, alicePod, "aws s3api create-bucket --bucket sv-one >/dev/null && aws s3api create-bucket --bucket sv-two >/dev/null")
		svMustSh(t, alicePod, "printf 'hello from sv-alice' >/work/small.txt && aws s3 cp /work/small.txt s3://sv-one/cli/small.txt")
		if got := svMustSh(t, alicePod, "aws s3 cp s3://sv-one/cli/small.txt -"); got != "hello from sv-alice" {
			t.Fatalf("read back %q", got)
		}
		if got := svMustSh(t, alicePod, "aws s3 ls s3://sv-one/cli/"); !strings.Contains(got, "small.txt") {
			t.Fatalf("list %q", got)
		}
		svWaitEvents(t, since, "sv-one.s3.us-east-1.amazonaws.com", "/cli/", "S3 object requests streamed and re-signed", func(evs []map[string]any) bool {
			return len(evs) >= 2 && svAll(evs, map[string]string{"decision": "allow", "credential.body": "stream", "credential.injected": "true"})
		})
	})

	t.Run("multipart upload of 24 MiB, above the 1 MiB buffer cap", func(t *testing.T) {
		out := svMustSh(t, alicePod, `set -e
head -c 25165824 /dev/urandom >/work/big.bin
aws s3 cp /work/big.bin s3://sv-one/cli/big.bin >/dev/null
aws s3api head-object --bucket sv-one --key cli/big.bin --query ContentLength --output text
aws s3 cp s3://sv-one/cli/big.bin /work/back.bin >/dev/null
sha256sum /work/big.bin /work/back.bin | awk '{print $1}' | uniq | wc -l`)
		lines := strings.Fields(out)
		if len(lines) != 2 || lines[0] != "25165824" || lines[1] != "1" {
			t.Fatalf("multipart: %q (want the length and one distinct hash)", out)
		}
		evs := svWaitEvents(t, since, "sv-one.s3.us-east-1.amazonaws.com", "/cli/big.bin", "UploadPart requests streamed", func(evs []map[string]any) bool {
			return svAny(evs, map[string]string{"request.method": "PUT", "credential.body": "stream", "decision": "allow"}) &&
				svAny(evs, map[string]string{"request.method": "POST", "decision": "allow"})
		})
		parts := 0
		for _, ev := range evs {
			if dlStr(ev, "request.method") == "PUT" && dlField(ev, "request.query_present") == true {
				parts++
			}
		}
		if parts < 3 {
			t.Fatalf("%d UploadPart requests, want a multipart upload", parts)
		}
		svMustSh(t, alicePod, "aws s3 rm s3://sv-one/cli/big.bin >/dev/null && aws s3 rm s3://sv-one/cli/small.txt >/dev/null")
		if got := svMustSh(t, alicePod, "aws s3 ls s3://sv-one/cli/ || true"); strings.TrimSpace(got) != "" {
			t.Fatalf("after delete: %q", got)
		}
	})

	t.Run("DynamoDB (JSON protocol): buffered and signed over the body", func(t *testing.T) {
		svMustSh(t, alicePod, `aws dynamodb create-table --table-name sv-table --attribute-definitions AttributeName=k,AttributeType=S \
  --key-schema AttributeName=k,KeyType=HASH --billing-mode PAY_PER_REQUEST >/dev/null`)
		svMustSh(t, alicePod, `aws dynamodb put-item --table-name sv-table --item '{"k":{"S":"a"},"v":{"S":"from sv-alice"}}'`)
		if got := svMustSh(t, alicePod, `aws dynamodb get-item --table-name sv-table --key '{"k":{"S":"a"}}' --query Item.v.S --output text`); strings.TrimSpace(got) != "from sv-alice" {
			t.Fatalf("get-item %q", got)
		}
		if got := svMustSh(t, alicePod, "aws dynamodb list-tables --query TableNames --output text"); !strings.Contains(got, "sv-table") {
			t.Fatalf("list-tables %q", got)
		}
		svWaitEvents(t, since, "dynamodb.us-east-1.amazonaws.com", "/", "DynamoDB buffered", func(evs []map[string]any) bool {
			return len(evs) >= 4 && svAny(evs, map[string]string{"decision": "allow", "credential.body": "buffer", "credential.injected": "true"})
		})
	})

	t.Run("a body over the cap without a payload hash: 413, not forwarded", func(t *testing.T) {
		t0 := time.Now().Add(-time.Second)
		out, err := svSh(t, alicePod, `python3 -c "import json; print(json.dumps({'k':{'S':'big'},'v':{'S':'x'*1100000}}))" >/work/big.json
aws dynamodb put-item --table-name sv-table --item file:///work/big.json 2>&1`)
		if err == nil || !strings.Contains(out, "413") {
			t.Fatalf("want a 413: %v %q", err, out)
		}
		svWaitEvents(t, t0, "dynamodb.us-east-1.amazonaws.com", "/", "the 413 event", func(evs []map[string]any) bool {
			return svAny(evs, map[string]string{"decision": "deny", "reason": "body_too_large", "credential.failure": "BODY_TOO_LARGE"})
		})
		if got := svMustSh(t, alicePod, `aws dynamodb get-item --table-name sv-table --key '{"k":{"S":"big"}}' --output json`); strings.Contains(got, "Item") {
			t.Fatalf("the refused item reached the store: %q", got)
		}
	})

	t.Run("boto3: STS, S3 put (Expect: 100-continue) get list delete, DynamoDB", func(t *testing.T) {
		out := svMustSh(t, alicePod, "python3 /usr/local/bin/sv-probe.py sv-one boto3")
		var ops []map[string]any
		for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
			var m map[string]any
			if err := json.Unmarshal([]byte(l), &m); err != nil {
				t.Fatalf("probe line %q", l)
			}
			ops = append(ops, m)
			if m["ok"] != true {
				t.Errorf("boto3 %v failed: %v", m["op"], m)
			}
		}
		if len(ops) != 6 {
			t.Fatalf("%d boto3 operations", len(ops))
		}
		if ops[0]["arn"] != sessionARN {
			t.Errorf("boto3 caller %v", ops[0]["arn"])
		}
		if ops[1]["sent_expect"] != "100-continue" || ops[1]["sent_sha256"] == "" {
			t.Errorf("put_object sent Expect %q and payload hash %q: want an Expect: 100-continue upload with a hash header", ops[1]["sent_expect"], ops[1]["sent_sha256"])
		}
		if ops[2]["same"] != true {
			t.Errorf("read back differs")
		}
		t.Logf("boto3 put_object: Expect %v, x-amz-content-sha256 %v", ops[1]["sent_expect"], ops[1]["sent_sha256"])
	})

	t.Run("role credentials come from the gateway's cache after the first request", func(t *testing.T) {
		evs := svEvents(t, since, "sv-one.s3.us-east-1.amazonaws.com", "/")
		if !svAny(evs, map[string]string{"credential.cached": "true"}) {
			t.Fatalf("no cached request among %d", len(evs))
		}
	})

	t.Run("sv-bob: a route rule with static keys limits it to one bucket", func(t *testing.T) {
		svMustSh(t, svBob, "printf 'from sv-bob' >/tmp/b.txt && aws s3 cp /tmp/b.txt s3://sv-one/bob/b.txt >/dev/null")
		if got := svMustSh(t, svBob, "aws s3 cp s3://sv-one/bob/b.txt -"); got != "from sv-bob" {
			t.Fatalf("read back %q", got)
		}
		if got := svMustSh(t, svBob, "aws s3 ls s3://sv-one/bob/"); !strings.Contains(got, "b.txt") {
			t.Fatalf("list %q", got)
		}
		svWaitEvents(t, since, "s3.us-east-1.amazonaws.com", "/sv-one", "path-style requests signed with the static keys", func(evs []map[string]any) bool {
			return svAll(evs, map[string]string{"decision": "allow", "credential.credential_uri": "boxe-secret://k8s.boxe.dev/" + svNS + "/sv-static", "credential.provider": "k8s.boxe.dev",
				"credential.injected": "true", "policy.name": "sv-static"})
		})
		t0 := time.Now().Add(-time.Second)
		if out, err := svSh(t, svBob, "aws s3 ls s3://sv-two/ 2>&1"); err == nil {
			t.Fatalf("listing sv-two succeeded: %q", out)
		}
		if out, err := svSh(t, svBob, "aws s3 cp /tmp/b.txt s3://sv-two/b.txt 2>&1"); err == nil {
			t.Fatalf("writing sv-two succeeded: %q", out)
		}
		svWaitEvents(t, t0, "s3.us-east-1.amazonaws.com", "/sv-two", "sv-two refused by route", func(evs []map[string]any) bool {
			return svAll(evs, map[string]string{"decision": "deny", "reason": "route_not_matched"})
		})
		if got := svMustSh(t, alicePod, "aws s3 ls s3://sv-two/ --recursive"); strings.TrimSpace(got) != "" {
			t.Fatalf("sv-two holds %q", got)
		}
	})

	t.Run("sv-bob: a role whose trust policy does not match its SPIFFE ID gets nothing", func(t *testing.T) {
		t0 := time.Now().Add(-time.Second)
		// The gateway's 403 has an empty body, which the CLI reports as an
		// unparsable response; the event says why.
		if out, err := svSh(t, svBob, "aws sts get-caller-identity 2>&1"); err == nil || strings.Contains(out, "assumed-role") {
			t.Fatalf("want a refusal: %v %q", err, out)
		}
		svWaitEvents(t, t0, "sts.us-east-1.amazonaws.com", "/", "role refused", func(evs []map[string]any) bool {
			return svAll(evs, map[string]string{"decision": "deny", "reason": "credential_refused", "credential.failure": "",
				"credential.injected": "false"})
		})
	})

	t.Run("TRACE to an awsSigV4 host: 403, no FetchAWSCredentials call (D59)", func(t *testing.T) {
		t0 := time.Now().Add(-time.Second)
		before := svProviderCalls(t)
		out := svMustSh(t, alicePod, `python3 - <<'EOF'
import ssl, urllib.request, botocore.session
from botocore.awsrequest import AWSRequest
from botocore.auth import SigV4Auth
r = AWSRequest(method="TRACE", url="https://sv-one.s3.us-east-1.amazonaws.com/trace", headers={"x-amz-content-sha256": "UNSIGNED-PAYLOAD"})
SigV4Auth(botocore.session.get_session().get_credentials(), "s3", "us-east-1").add_auth(r)
try:
    urllib.request.urlopen(urllib.request.Request(r.url, method="TRACE", headers=dict(r.headers.items())),
                           context=ssl.create_default_context(cafile="/trust/mitm.pem"))
    print("200")
except urllib.error.HTTPError as e:
    print(e.code, e.headers.get("boxe-deny-reason"))
EOF`)
		if strings.TrimSpace(out) != "403 route_not_matched" {
			t.Fatalf("TRACE: %q", out)
		}
		svWaitEvents(t, t0, "sv-one.s3.us-east-1.amazonaws.com", "/trace", "the TRACE refusal", func(evs []map[string]any) bool {
			return svAll(evs, map[string]string{"decision": "deny", "reason": "route_not_matched", "credential.type": ""})
		})
		if after := svProviderCalls(t); after != before {
			t.Fatalf("the provider answered %d calls during TRACE", after-before)
		}
	})

	t.Run("a signature the gateway cannot re-sign faithfully: 400 sigv4_invalid", func(t *testing.T) {
		t0 := time.Now().Add(-time.Second)
		// A presigned URL made in the Guest, and a raw '+' in the query (D9).
		out := svMustSh(t, alicePod, `url=$(aws s3 presign s3://sv-one/x --expires-in 60)
SV_URL="$url" python3 - <<'EOF'
import os, ssl, urllib.request, botocore.session
from botocore.awsrequest import AWSRequest
from botocore.auth import SigV4Auth
ctx = ssl.create_default_context(cafile="/trust/mitm.pem")
def get(url, headers):
    try:
        urllib.request.urlopen(urllib.request.Request(url, headers=headers), context=ctx)
        return "200 -"
    except urllib.error.HTTPError as e:
        return "%d %s" % (e.code, e.headers.get("boxe-deny-reason"))
r = AWSRequest(method="GET", url="https://sv-one.s3.us-east-1.amazonaws.com/?prefix=a+b", headers={"x-amz-content-sha256": "UNSIGNED-PAYLOAD"})
SigV4Auth(botocore.session.get_session().get_credentials(), "s3", "us-east-1").add_auth(r)
print(get(os.environ["SV_URL"], {}), get(r.url, dict(r.headers.items())))
EOF`)
		if strings.TrimSpace(out) != "400 sigv4_invalid 400 sigv4_invalid" {
			t.Fatalf("responses %q", out)
		}
		svWaitEvents(t, t0, "sv-one.s3.us-east-1.amazonaws.com", "/", "the 400 events", func(evs []map[string]any) bool {
			return svAny(evs, map[string]string{"reason": "sigv4_invalid", "credential.failure": "SIGV4_PRESIGNED"}) &&
				svAny(evs, map[string]string{"reason": "sigv4_invalid", "credential.failure": "SIGV4_PATH"})
		})
	})

	t.Run("no credential in any log, event, metric or response", func(t *testing.T) {
		// The role credentials the gateway signed with: the provider's
		// cached entry for (sv-alice's UID, role), read through a stand-in
		// gateway. Kept in memory only.
		rout := dlKubectl(t, "-n", dlInstallNS, "exec", svGateway, "--", "/app", "fetch", "--reveal",
			"--sandbox=spiffe://boxe.local/ns/"+svNS+"/sandbox/"+svAlice, "--sandbox-name="+alicePod, "--sandbox-uid="+aliceUID, "--role-arn="+svRoleARN)
		var r struct {
			OK       bool `json:"ok"`
			Revealed *struct {
				AccessKeyID     string `json:"access_key_id"`
				SecretAccessKey string `json:"secret_access_key"`
				SessionToken    string `json:"session_token"`
			} `json:"revealed"`
		}
		if err := json.Unmarshal([]byte(strings.TrimSpace(rout)), &r); err != nil || !r.OK || r.Revealed == nil || r.Revealed.SessionToken == "" {
			t.Fatalf("could not read back the role credentials (ok %v)", r.OK)
		}
		var corpus strings.Builder
		corpus.WriteString(svGuestSaw.String())
		for _, sel := range []struct{ selector, container string }{
			{"app.kubernetes.io/name=boxe-egress", "extproc"},
			{"app.kubernetes.io/name=boxe-egress", "envoy"},
			{"app.kubernetes.io/name=boxe-egress", "certminter"},
			{"app.kubernetes.io/name=boxe-credprovider-aws", "server"},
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
		corpus.WriteString(dlKubectl(t, "-n", svNS, "get", "events", "-o", "json"))
		corpus.WriteString(dlKubectl(t, "-n", dlInstallNS, "get", "events", "-o", "json"))
		all := corpus.String()
		for _, want := range []string{`boxe_credential_fetches_total{result="ok"}`, `boxe_credential_fetches_total{result="403"}`,
			`boxe_credential_fetches_total{result="BODY_TOO_LARGE"}`, "credential_refused", "body_too_large", "sigv4_invalid"} {
			if !strings.Contains(all, want) {
				t.Errorf("the scanned corpus holds no %s", want)
			}
		}
		for name, v := range map[string]string{"role access key ID": r.Revealed.AccessKeyID, "role secret key": r.Revealed.SecretAccessKey,
			"role session token": r.Revealed.SessionToken, "static access key ID": setup.StaticKeyID, "static secret key": setup.StaticSecret} {
			if v != "" && strings.Contains(all, v) {
				t.Errorf("%s found in a log, metric, event or response", name)
			}
		}
		t.Logf("scanned %d bytes of Guest output, logs, metrics and events", len(all))
	})
}

// svSetCorefile replaces CoreDNS's Corefile and waits for CoreDNS to load
// it (its reload plugin checks every 30 s).
func svSetCorefile(t *testing.T, corefile string) {
	t.Helper()
	b, _ := json.Marshal(map[string]any{"data": map[string]string{"Corefile": corefile}})
	if out, err := dlTry("-n", "kube-system", "patch", "configmap", "coredns", "--type=merge", "-p", string(b)); err != nil {
		t.Errorf("patching CoreDNS: %v\n%s", err, out)
		return
	}
	// A restart takes effect at once, rather than after the kubelet's
	// ConfigMap sync and the reload interval.
	_, _ = dlTry("-n", "kube-system", "rollout", "restart", "deploy/coredns")
	_, _ = dlTry("-n", "kube-system", "rollout", "status", "deploy/coredns", "--timeout=120s")
}

// svClients is the simulator setup pod and a stand-in gateway (service
// account boxe-egress, the client label), both from the aws provider
// test's client image.
func svClients() string {
	pod := func(name, ns, sa, labels, volumes, mounts string) string {
		return fmt.Sprintf(`apiVersion: v1
kind: Pod
metadata: {name: %s, namespace: %s, labels: {%s}}
spec:
  serviceAccountName: %s
  nodeSelector: {kubernetes.io/hostname: boxe-control-plane}
  tolerations: [{key: node-role.kubernetes.io/control-plane, operator: Exists, effect: NoSchedule}]
  terminationGracePeriodSeconds: 1
  securityContext: {runAsNonRoot: true, seccompProfile: {type: RuntimeDefault}}
  containers:
  - name: client
    image: localhost:5001/boxe/e2e-awsp:dev
    imagePullPolicy: IfNotPresent
    args: [serve]
    resources: {limits: {memory: 64Mi}}
    securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
    volumeMounts: [%s]
  volumes: [%s]
`, name, ns, labels, sa, mounts, volumes)
	}
	id := `{name: id, projected: {sources: [{podCertificate: {signerName: boxe.dev/component-identity, keyType: ECDSAP256, credentialBundlePath: credentialbundle.pem}}, {clusterTrustBundle: {signerName: boxe.dev/component-identity, labelSelector: {}, path: ca.pem}}]}}`
	return pod("sv-setup", svSimNS, "default", "app: sv-setup", "{name: sim-ca, configMap: {name: sv-sim-ca}}",
		"{name: sim-ca, mountPath: /var/run/sim-ca, readOnly: true}") + "---\n" +
		pod(svGateway, dlInstallNS, "boxe-egress", `app: boxe-e2e-sv-client, boxe.dev/credential-client: "true"`, id,
			"{name: id, mountPath: /var/run/boxe-id, readOnly: true}")
}

// svProviderCalls counts the FetchAWSCredentials calls the aws provider
// has logged (one line per call, served or refused).
func svProviderCalls(t *testing.T) int {
	t.Helper()
	n := 0
	for _, p := range dlPods(t, "app.kubernetes.io/name=boxe-credprovider-aws") {
		out, _ := dlTry("-n", dlInstallNS, "logs", p, "-c", "server", "--tail=-1")
		n += strings.Count(out, `"msg":"served credential"`) + strings.Count(out, `"msg":"refused credential"`)
	}
	return n
}

// svSTSWait bounds the first request's wait (DNS and policy settling);
// short in debug mode.
func svSTSWait() time.Duration {
	if os.Getenv("BOXE_E2E_SV_DEBUG") != "" {
		return 45 * time.Second
	}
	return 3 * time.Minute
}
