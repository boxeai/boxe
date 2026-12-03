//go:build e2e

// P3.G, the phase 3 gate: the lines of P3.G that
// no other suite proves exactly as written, on kind, against Floci (the
// phase 3 simulator, test/e2e/awsprovider/sim.yaml) serving the real AWS
// hostnames with signature checks, S3 auth and IAM enforcement on. The
// other lines are proved by suites in the same `make gate` run:
//
//   - S3 put, get, list, a 24 MiB multipart upload (cap 1 MiB) and delete
//     with virtual-hosted addressing; DynamoDB and STS GetCallerIdentity;
//     a route rule limiting a Sandbox to one bucket; GetCallerIdentity
//     naming the role and the claim as the session; no leaks: TestSigV4
//     (sigv4_test.go).
//   - The aws provider's role flow, cache and re-creation: TestAWSProvider.
//
// This suite adds, in namespace boxe-e2e-gate3 (testdata in test/e2e/gate3)
// with its own simulator in boxe-e2e-gate3-sim:
//
//  1. D33: MintSandboxToken succeeds for a claimed Sandbox, and the issuer's
//     discovery document and JWKS each answer 200 when fetched directly
//     (not through readiness), the JWKS naming the token's kid.
//  2. The simulator verifies the Sandbox Token against the boxe issuer's
//     JWKS: the minted token is exchanged by AssumeRoleWithWebIdentity for
//     the role, and the same token with its signature altered, or re-signed
//     by a foreign key under the same kid, is refused. Floci holds no copy
//     of the issuer's key but what it fetched from the JWKS.
//  3. The store accepts only keys it issued: the unmodified AWS CLI with the
//     Guests' Placeholder keys (never test/test), talking to Floci directly
//     rather than through the gateway, is refused by STS, S3 and DynamoDB.
//  4. The role flow from a Guest: g3-alice's CLI GetCallerIdentity shows
//     assumed-role/g3-agent/g3-alice; the provider logged credentials from
//     STS for it; S3 (virtual-hosted) works with them.
//  5. Negative: g3-mallory, a claimed Sandbox in the same namespace, under
//     the same policy, with the same template, whose SPIFFE ID the role's
//     trust policy does not match, gets no credentials and its requests are
//     denied (403 credential_refused, the provider's PERMISSION_DENIED) and
//     never reach the store.
//     The denial is the trust policy's: boxe-identity mints its token and
//     go-oidc validates it, STS answers that token AccessDenied (not
//     InvalidIdentityToken) for the role it granted g3-alice, and the
//     provider's refusal carries STS's AccessDenied.
//
// It changes, and restores at the end: CoreDNS's Corefile (a us-east-1 zone
// answering this suite's Floci), ConfigMap boxe-egress-upstream-ca (the
// simulator's CA; boxe-egress restarted) and boxe-credprovider-aws (its STS
// endpoint and CA; reset to the manifest). BOXE_E2E_KEEP=1 keeps the
// namespaces.
//
//	go test -tags e2e ./test/e2e/ -run 'TestGatePhase3$' -count=1 -v -timeout 40m
package e2e

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	g3NS       = "boxe-e2e-gate3"
	g3SimNS    = "boxe-e2e-gate3-sim"
	g3SimHost  = "floci." + g3SimNS + ".svc"
	g3Endpoint = "https://" + g3SimHost
	g3Role     = "g3-agent"
	g3RoleARN  = "arn:aws:iam::000000000000:role/" + g3Role
	g3Alice    = "g3-alice"
	g3Mallory  = "g3-mallory"
	g3Minter   = "boxe-e2e-g3-minter"
	g3Outside  = "g3-outside"
	g3Bucket   = "g3-bucket"
	g3Issuer   = "https://boxe-identity-issuer.boxe-system.svc"
	g3TD       = "boxe.local"
)

// g3Exchange and g3Mint are what test/e2e/sandboxtoken/client call
// --sts-endpoint prints.
type g3Exchange struct {
	HTTPStatus     int    `json:"http_status"`
	Code           string `json:"code"`
	Message        string `json:"message"`
	AssumedRoleARN string `json:"assumed_role_arn"`
	Subject        string `json:"subject"`
	HasCredentials bool   `json:"has_credentials"`
}

type g3Mint struct {
	OK           bool   `json:"ok"`
	Code         string `json:"code"`
	Reason       string `json:"reason"`
	Message      string `json:"message"`
	SPIFFEID     string `json:"spiffe_id"`
	SandboxUID   string `json:"sandbox_uid"`
	KeyID        string `json:"kid"`
	OIDCVerified bool   `json:"oidc_verified"`
	OIDCError    string `json:"oidc_error"`
	Documents    *struct {
		DiscoveryStatus int      `json:"discovery_status"`
		DiscoveryIssuer string   `json:"discovery_issuer"`
		JWKSURI         string   `json:"jwks_uri"`
		JWKSStatus      int      `json:"jwks_status"`
		JWKSKids        []string `json:"jwks_kids"`
	} `json:"documents"`
	Exchanges map[string]g3Exchange `json:"exchanges"`
}

// g3Guest is one claimed Sandbox of the suite.
type g3Guest struct{ claim, pod, uid, spiffe string }

func g3Sh(pod, ns, script string) (string, error) {
	return dlTry("-n", ns, "exec", pod, "-c", "c", "--", "sh", "-c", script)
}

// g3MintAndExchange mints a Sandbox Token for g as the Egress Gateway's
// identity and presents it to the simulator's STS for the role.
func g3MintAndExchange(t *testing.T, g g3Guest) g3Mint {
	t.Helper()
	out := dlKubectl(t, "-n", dlInstallNS, "exec", g3Minter, "--", "/app", "call",
		"--namespace="+g3NS, "--sandbox-name="+g.pod, "--sandbox-uid="+g.uid, "--audience=sts.amazonaws.com",
		"--sts-endpoint="+g3Endpoint, "--sts-ca=/var/run/sim-ca/ca.pem", "--role-arn="+g3RoleARN, "--session-name="+g.claim)
	var m g3Mint
	if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &m); err != nil {
		t.Fatalf("minter output %q: %v", out, err)
	}
	b, _ := json.Marshal(m)
	t.Logf("%s: %s", g.claim, b)
	return m
}

// g3Events are the request events of the Sandbox spiffe for host since t0.
func g3Events(t *testing.T, since time.Time, host, spiffe string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, ev := range svEvents(t, since, host, "/") {
		if dlStr(ev, "sandbox.spiffe_id") == spiffe {
			out = append(out, ev)
		}
	}
	return out
}

func g3WaitEvents(t *testing.T, since time.Time, host, spiffe, what string, cond func([]map[string]any) bool) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for {
		evs := g3Events(t, since, host, spiffe)
		if cond(evs) {
			t.Logf("ok: %s (%d events)", what, len(evs))
			return
		}
		if time.Now().After(deadline) {
			b, _ := json.Marshal(evs)
			t.Fatalf("%s: events %s", what, b)
		}
		time.Sleep(time.Second)
	}
}

// g3ProviderLines are the aws provider's log lines (JSON) with msg for the
// Sandbox named sandboxName since t0. A refusal line carries the refusal's
// text under "detail".
func g3ProviderLines(t *testing.T, since time.Time, msg, sandboxName string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, p := range dlPods(t, "app.kubernetes.io/name=boxe-credprovider-aws") {
		logs, _ := dlTry("-n", dlInstallNS, "logs", p, "-c", "server", "--since-time="+since.UTC().Format(time.RFC3339))
		for _, l := range strings.Split(logs, "\n") {
			var m map[string]any
			if !strings.Contains(l, `"msg":"`+msg+`"`) || json.Unmarshal([]byte(l), &m) != nil {
				continue
			}
			if m["sandbox_name"] == sandboxName {
				out = append(out, m)
			}
		}
	}
	return out
}

// Disruptive, runs alone: changes CoreDNS, boxe-credprovider-aws and boxe-egress-upstream-ca.
func TestGatePhase3(t *testing.T) {
	awpBuildImage(t, "test/e2e/awsprovider/client", "e2e-awsp")
	awpBuildImage(t, "test/e2e/sandboxtoken/client", "e2e-token")
	hcBash(t, fmt.Sprintf(`eval "$(hack/env.sh)"
docker build -q -t %[1]s test/e2e/sigv4/guest >/dev/null
hack/image-push.sh %[1]s`, svImage))
	for _, d := range []string{"deploy/boxe-egress", "ds/boxe-node", "deploy/boxe-identity", "deploy/boxe-podcert"} {
		dlKubectl(t, "-n", dlInstallNS, "rollout", "status", d, "--timeout=120s")
	}
	if td := strings.TrimSpace(dlKubectl(t, "-n", dlInstallNS, "get", "configmap", "boxe-install", "-o", "jsonpath={.data.trustDomain}")); td != g3TD {
		t.Fatalf("install trust domain %q, the suite assumes %q", td, g3TD)
	}

	corefile := dlKubectl(t, "-n", "kube-system", "get", "configmap", "coredns", "-o", "jsonpath={.data.Corefile}")
	if strings.Contains(corefile, "us-east-1.amazonaws.com") {
		t.Fatalf("CoreDNS already serves us-east-1.amazonaws.com (a previous run not cleaned up?):\n%s", corefile)
	}
	t.Cleanup(func() {
		svSetCorefile(t, corefile)
		_, _ = dlTry("-n", dlInstallNS, "delete", "pod", g3Minter, "--ignore-not-found", "--wait=false")
		_, _ = dlTry("-n", dlInstallNS, "delete", "configmap", "g3-sim-ca", "--ignore-not-found")
		_, _ = dlTry("replace", "-f", installManifest("boxe-credprovider-aws.yaml"))
		_, _ = dlTry("-n", dlInstallNS, "delete", "configmap", "boxe-egress-upstream-ca", "--ignore-not-found")
		_, _ = dlTry("-n", dlInstallNS, "rollout", "restart", "deploy/boxe-egress")
		if os.Getenv("BOXE_E2E_KEEP") == "" {
			_, _ = dlTry("delete", "namespace", g3NS, g3SimNS, "--ignore-not-found", "--wait=false")
		}
		_, _ = dlTry("-n", dlInstallNS, "rollout", "status", "deploy/boxe-egress", "--timeout=180s")
		_, _ = dlTry("-n", dlInstallNS, "rollout", "status", "deploy/boxe-credprovider-aws", "--timeout=120s")
	})
	dlKubectl(t, "delete", "namespace", g3NS, g3SimNS, "--ignore-not-found", "--wait=true", "--timeout=180s")

	// The simulator, fresh (its state is in memory), on a certificate for
	// the AWS names from this run's CA.
	sim, err := os.ReadFile(filepath.Join(dlRoot, "test/e2e/awsprovider/sim.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	names := []string{"s3.us-east-1.amazonaws.com", "*.s3.us-east-1.amazonaws.com", "sts.us-east-1.amazonaws.com",
		"dynamodb.us-east-1.amazonaws.com", g3SimHost, g3SimHost + ".cluster.local"}
	caPEM, certPEM, keyPEM := svSimCerts(t, g3SimHost, names)
	svApplyStdin(t, strings.ReplaceAll(string(sim), awpSimNS, g3SimNS))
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
metadata: {name: g3-sim-ca, namespace: %[1]s}
data:
  ca.pem: |
%[4]s
---
apiVersion: v1
kind: ConfigMap
metadata: {name: g3-sim-ca, namespace: %[5]s}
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
`, g3SimNS, awpIndent(certPEM), awpIndent(keyPEM), awpIndent(caPEM), dlInstallNS))
	dlKubectl(t, "-n", g3SimNS, "rollout", "status", "deploy/floci", "--timeout=300s")
	flociIP := strings.TrimSpace(dlKubectl(t, "-n", g3SimNS, "get", "svc", "floci", "-o", "jsonpath={.spec.clusterIP}"))

	// Cluster DNS: the us-east-1 AWS names are this suite's Floci.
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
 {"op":"replace","path":"/spec/template/spec/containers/0/args/6","value":"--sts-endpoint=`+g3Endpoint+`"},
 {"op":"add","path":"/spec/template/spec/containers/0/args/-","value":"--sts-ca-file=/var/run/sim-ca/ca.pem"},
 {"op":"add","path":"/spec/template/spec/containers/0/volumeMounts/-","value":{"name":"sim-ca","mountPath":"/var/run/sim-ca","readOnly":true}},
 {"op":"add","path":"/spec/template/spec/volumes/-","value":{"name":"sim-ca","configMap":{"name":"g3-sim-ca"}}}]`)
	dlKubectl(t, "-n", dlInstallNS, "rollout", "restart", "deploy/boxe-credprovider-aws")

	svApplyStdin(t, g3Pods())
	dlKubectl(t, "-n", dlInstallNS, "rollout", "status", "deploy/boxe-egress", "--timeout=180s")
	dlKubectl(t, "-n", dlInstallNS, "rollout", "status", "deploy/boxe-credprovider-aws", "--timeout=120s")
	dlKubectl(t, "-n", g3SimNS, "wait", "pod/g3-setup", "pod/"+g3Outside, "--for=condition=Ready", "--timeout=180s")
	dlKubectl(t, "-n", dlInstallNS, "wait", "pod/"+g3Minter, "--for=condition=Ready", "--timeout=120s")

	// Simulator setup: the boxe issuer as an OIDC provider (audience
	// sts.amazonaws.com) and role g3-agent whose trust policy admits only
	// g3-alice's SPIFFE ID.
	aliceID := "spiffe://" + g3TD + "/ns/" + g3NS + "/sandbox/" + g3Alice
	malloryID := "spiffe://" + g3TD + "/ns/" + g3NS + "/sandbox/" + g3Mallory
	var setup struct {
		RoleARN         string `json:"role_arn"`
		OIDCProviderARN string `json:"oidc_provider_arn"`
		StaticKeyID     string `json:"static_access_key_id"`
		StaticSecret    string `json:"static_secret_access_key"`
		StaticUserARN   string `json:"static_user_arn"`
		Retired         bool   `json:"deployer_retired"`
	}
	perms := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:*"],"Resource":"*"}]}`
	var out string
	dlEventually(t, 2*time.Minute, "simulator setup", func() (bool, string) {
		var err error
		out, err = dlTry("-n", g3SimNS, "exec", "g3-setup", "--", "/app", "setup", "--endpoint="+g3Endpoint, "--ca=/var/run/sim-ca/ca.pem",
			"--deployer-key-id="+awpDeployer, "--issuer="+g3Issuer, "--role="+g3Role, "--sub="+aliceID, "--policy="+perms)
		if err != nil && !strings.Contains(out, "connection refused") {
			t.Fatalf("setup: %v\n%s", err, out)
		}
		return err == nil, "simulator not reachable yet"
	})
	if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &setup); err != nil {
		t.Fatalf("setup output: %v", err) // never print it: it holds a static key
	}
	if setup.RoleARN != g3RoleARN || !setup.Retired || !strings.HasSuffix(setup.OIDCProviderARN, "oidc-provider/boxe-identity-issuer.boxe-system.svc") {
		t.Fatalf("setup: role %s, OIDC provider %s, deployer retired %v", setup.RoleARN, setup.OIDCProviderARN, setup.Retired)
	}
	t.Logf("simulator: %s trusts %s:sub = %s, aud sts.amazonaws.com", setup.RoleARN, setup.OIDCProviderARN, aliceID)

	dlKubectl(t, "apply", "-f", "test/e2e/gate3/manifests.yaml")
	guests := map[string]*g3Guest{g3Alice: {claim: g3Alice, spiffe: aliceID}, g3Mallory: {claim: g3Mallory, spiffe: malloryID}}
	for _, g := range guests {
		dlEventually(t, 6*time.Minute, "claim "+g.claim+" is bound to a running pod", func() (bool, string) {
			uid := strings.TrimSpace(dlKubectl(t, "-n", g3NS, "get", "sandboxclaim", g.claim, "-o", "jsonpath={.metadata.uid}"))
			out, err := dlTry("-n", g3NS, "get", "pods", "-l", "agents.x-k8s.io/claim-uid="+uid, "--field-selector=status.phase=Running",
				"-o", "jsonpath={.items[*].metadata.name}")
			g.pod = strings.TrimSpace(out)
			return err == nil && uid != "" && g.pod != "" && !strings.Contains(g.pod, " "), out
		})
		dlKubectl(t, "-n", g3NS, "wait", "pod/"+g.pod, "--for=condition=Ready", "--timeout=300s")
		g.uid = strings.TrimSpace(dlKubectl(t, "-n", g3NS, "get", "sandboxes.agents.x-k8s.io", g.pod, "-o", "jsonpath={.metadata.uid}"))
		t.Logf("%s is Sandbox %s (%s)", g.claim, g.pod, g.uid)
	}
	alice, mallory := *guests[g3Alice], *guests[g3Mallory]

	var aliceMint g3Mint
	t.Run("D33-mint-and-both-issuer-documents-directly", func(t *testing.T) {
		aliceMint = g3MintAndExchange(t, alice)
		if !aliceMint.OK || aliceMint.SPIFFEID != aliceID || aliceMint.SandboxUID != alice.uid || aliceMint.KeyID == "" {
			t.Fatalf("MintSandboxToken: ok %v %s/%s %q, spiffe %s uid %s kid %q", aliceMint.OK, aliceMint.Code, aliceMint.Reason,
				aliceMint.Message, aliceMint.SPIFFEID, aliceMint.SandboxUID, aliceMint.KeyID)
		}
		if !aliceMint.OIDCVerified {
			t.Fatalf("go-oidc did not validate the token: %s", aliceMint.OIDCError)
		}
		d := aliceMint.Documents
		if d == nil || d.DiscoveryStatus != 200 || d.DiscoveryIssuer != g3Issuer || !strings.HasPrefix(d.JWKSURI, g3Issuer+"/") {
			t.Fatalf("discovery document: %+v", d)
		}
		if d.JWKSStatus != 200 || !slices.Contains(d.JWKSKids, aliceMint.KeyID) {
			t.Fatalf("JWKS %s: status %d, kids %v, want the token's kid %s", d.JWKSURI, d.JWKSStatus, d.JWKSKids, aliceMint.KeyID)
		}
		t.Logf("discovery %d (issuer %s), JWKS %s %d with kids %v", d.DiscoveryStatus, d.DiscoveryIssuer, d.JWKSURI, d.JWKSStatus, d.JWKSKids)
	})

	t.Run("simulator-verifies-the-sandbox-token-against-the-boxe-JWKS", func(t *testing.T) {
		if aliceMint.Exchanges == nil {
			t.Fatal("no exchanges (the D33 subtest failed)")
		}
		ok := aliceMint.Exchanges["minted"]
		if ok.HTTPStatus != 200 || !ok.HasCredentials || ok.AssumedRoleARN != "arn:aws:sts::000000000000:assumed-role/"+g3Role+"/"+g3Alice ||
			ok.Subject != aliceID {
			t.Fatalf("the minted token: %+v", ok)
		}
		for _, k := range []string{"signature_altered", "foreign_key_same_kid"} {
			e := aliceMint.Exchanges[k]
			if e.HTTPStatus == 200 || e.HasCredentials || e.Code == "" || e.Code == "AccessDenied" {
				t.Fatalf("%s: %+v, want a token verification refusal", k, e)
			}
			t.Logf("%s: %d %s: %s", k, e.HTTPStatus, e.Code, e.Message)
		}
	})

	t.Run("the-store-accepts-only-keys-it-issued", func(t *testing.T) {
		// The unmodified CLI with the Guests' own Placeholder keys, straight
		// to the simulator (not through the gateway): every service refuses.
		env := strings.TrimSpace(dlKubectl(t, "-n", g3NS, "get", "pod", alice.pod, "-o",
			`jsonpath={.spec.containers[0].env[?(@.name=="AWS_ACCESS_KEY_ID")].value}/{.spec.containers[0].env[?(@.name=="AWS_SECRET_ACCESS_KEY")].value}`))
		if env != "AKIABOXEPLACEHOLDER/boxe-placeholder-not-a-secret" || strings.Contains(env, "test") {
			t.Fatalf("Guest Placeholders %q", env)
		}
		for _, c := range []struct{ cmd, want string }{
			{"aws sts get-caller-identity", "InvalidClientTokenId"},
			{"aws s3api list-objects-v2 --bucket " + g3Bucket, "InvalidAccessKeyId"},
			{"aws s3api put-object --bucket " + g3Bucket + " --key outside --body /etc/hostname", "InvalidAccessKeyId"},
			{"aws dynamodb list-tables", "UnrecognizedClientException"},
		} {
			out, err := g3Sh(g3Outside, g3SimNS, c.cmd+" 2>&1")
			if err == nil || !strings.Contains(out, c.want) {
				t.Errorf("%s with the Placeholders: %v %q, want %s", c.cmd, err, out, c.want)
			}
			t.Logf("%s with the Placeholders, directly: %s", c.cmd, strings.TrimSpace(out))
		}
		// Control: the same CLI, pod and endpoint with a key the store
		// issued (setup's static user), given on stdin so it is in no
		// command line.
		out, err := g4Kubectl(setup.StaticKeyID+"\n"+setup.StaticSecret+"\n", "-n", g3SimNS, "exec", "-i", g3Outside, "-c", "c", "--", "sh", "-c",
			"read id; read sec; AWS_ACCESS_KEY_ID=$id AWS_SECRET_ACCESS_KEY=$sec aws sts get-caller-identity --query Arn --output text 2>&1")
		if err != nil || strings.TrimSpace(out) != setup.StaticUserARN {
			t.Errorf("control with an issued key: %v %q, want %s", err, out, setup.StaticUserARN)
		}
		t.Logf("control: an issued key, same CLI and endpoint: %s", strings.TrimSpace(out))
	})

	since := time.Now().Add(-2 * time.Second)
	t.Run("role-flow-from-a-guest-names-the-role-and-session", func(t *testing.T) {
		var identity string
		dlEventually(t, 3*time.Minute, "STS through the gateway (DNS and policy settled)", func() (bool, string) {
			out, err := g3Sh(alice.pod, g3NS, "aws sts get-caller-identity --query Arn --output text 2>&1")
			identity = strings.TrimSpace(out)
			return err == nil, fmt.Sprintf("%v: %s", err, out)
		})
		if want := "arn:aws:sts::000000000000:assumed-role/" + g3Role + "/" + g3Alice; identity != want {
			t.Fatalf("caller %q, want %q", identity, want)
		}
		g3WaitEvents(t, since, "sts.us-east-1.amazonaws.com", aliceID, "alice's STS call re-signed with the role", func(evs []map[string]any) bool {
			return svAny(evs, map[string]string{"decision": "allow", "credential.type": "resignAwsSigV4", "credential.credential_uri": "boxe-secret://aws.boxe.dev/role/" + g3RoleARN, "credential.provider": "aws.boxe.dev",
				"credential.injected": "true"})
		})
		served := g3ProviderLines(t, since.Add(-time.Minute), "served credential", alice.pod)
		if len(served) == 0 || !slices.ContainsFunc(served, func(m map[string]any) bool {
			return m["source"] == "sts" && m["uri"] == "boxe-secret://aws.boxe.dev/role/"+g3RoleARN && m["sandbox_spiffe_id"] == aliceID
		}) {
			t.Fatalf("the provider logged no credentials from STS for alice: %v", served)
		}
		out, err := g3Sh(alice.pod, g3NS, "aws s3api create-bucket --bucket "+g3Bucket+" >/dev/null && printf alice | aws s3 cp - s3://"+g3Bucket+"/alice.txt && aws s3 cp s3://"+g3Bucket+"/alice.txt -")
		if err != nil || out != "alice" {
			t.Fatalf("S3 with the role: %v %q", err, out)
		}
		g3WaitEvents(t, since, g3Bucket+".s3.us-east-1.amazonaws.com", aliceID, "virtual-hosted S3 re-signed with the role", func(evs []map[string]any) bool {
			return svAll(evs, map[string]string{"decision": "allow", "credential.credential_uri": "boxe-secret://aws.boxe.dev/role/" + g3RoleARN, "credential.injected": "true"})
		})
	})

	t.Run("negative-trust-policy-refuses-a-sandbox-it-does-not-name", func(t *testing.T) {
		t0 := time.Now().Add(-2 * time.Second)
		out, err := g3Sh(mallory.pod, g3NS, "aws sts get-caller-identity 2>&1")
		if err == nil || strings.Contains(out, "assumed-role") {
			t.Fatalf("mallory got an identity: %v %q", err, out)
		}
		if out, err := g3Sh(mallory.pod, g3NS, "printf mallory | aws s3 cp - s3://"+g3Bucket+"/mallory.txt 2>&1"); err == nil {
			t.Fatalf("mallory wrote to the store: %q", out)
		}
		for _, host := range []string{"sts.us-east-1.amazonaws.com", g3Bucket + ".s3.us-east-1.amazonaws.com"} {
			g3WaitEvents(t, t0, host, malloryID, "mallory denied at "+host, func(evs []map[string]any) bool {
				return svAll(evs, map[string]string{"decision": "deny", "reason": "credential_refused", "credential.failure": "",
					"credential.injected": "false", "credential.credential_uri": "boxe-secret://aws.boxe.dev/role/" + g3RoleARN})
			})
		}
		if got, err := g3Sh(alice.pod, g3NS, "aws s3 ls s3://"+g3Bucket+"/"); err != nil || strings.Contains(got, "mallory") || !strings.Contains(got, "alice.txt") {
			t.Fatalf("bucket listing %v %q: mallory's object must be absent", err, got)
		}

		// Why: the provider's refusal carries STS's answer for the role.
		refused := g3ProviderLines(t, t0.Add(-time.Minute), "refused credential", mallory.pod)
		var stsSaid []string
		for _, m := range refused {
			if msg, _ := m["detail"].(string); m["code"] == "PermissionDenied" && m["sandbox_spiffe_id"] == malloryID && m["uri"] == "boxe-secret://aws.boxe.dev/role/"+g3RoleARN {
				stsSaid = append(stsSaid, msg)
			}
		}
		if len(stsSaid) == 0 || !strings.Contains(strings.Join(stsSaid, "\n"), "STS refused role "+g3RoleARN+": AccessDenied") {
			t.Fatalf("the provider's refusal does not carry STS's AccessDenied: %v", refused)
		}
		t.Logf("provider: %s", stsSaid[0])

		// And directly: boxe mints mallory a valid token (it is a claimed,
		// running Sandbox), and STS refuses that very token for the role it
		// granted alice, as a trust-policy refusal, not a token one.
		m := g3MintAndExchange(t, mallory)
		if !m.OK || m.SPIFFEID != malloryID || !m.OIDCVerified {
			t.Fatalf("mint for mallory: ok %v %s/%s, spiffe %s, oidc %v %s", m.OK, m.Code, m.Reason, m.SPIFFEID, m.OIDCVerified, m.OIDCError)
		}
		e := m.Exchanges["minted"]
		if e.HTTPStatus != 403 || e.Code != "AccessDenied" || e.HasCredentials {
			t.Fatalf("STS on mallory's valid token: %+v, want 403 AccessDenied", e)
		}
		t.Logf("STS on mallory's valid token: %d %s: %s", e.HTTPStatus, e.Code, e.Message)
	})
}

// g3Pods are the simulator setup pod and an ordinary pod with the Guest
// image outside any Sandbox (both in the simulator's namespace, trusting its
// CA), and a stand-in for the Egress Gateway (service account boxe-egress)
// that mints Sandbox Tokens.
func g3Pods() string {
	common := `  nodeSelector: {kubernetes.io/hostname: boxe-control-plane}
  tolerations: [{key: node-role.kubernetes.io/control-plane, operator: Exists, effect: NoSchedule}]
  terminationGracePeriodSeconds: 1
`
	locked := `  securityContext: {runAsNonRoot: true, seccompProfile: {type: RuntimeDefault}}
`
	return fmt.Sprintf(`apiVersion: v1
kind: Pod
metadata: {name: g3-setup, namespace: %[1]s, labels: {app: g3-setup}}
spec:
%[3]s%[4]s  containers:
  - name: client
    image: localhost:5001/boxe/e2e-awsp:dev
    imagePullPolicy: IfNotPresent
    args: [serve]
    resources: {limits: {memory: 64Mi}}
    securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
    volumeMounts: [{name: sim-ca, mountPath: /var/run/sim-ca, readOnly: true}]
  volumes: [{name: sim-ca, configMap: {name: g3-sim-ca}}]
---
apiVersion: v1
kind: Pod
metadata: {name: %[5]s, namespace: %[1]s, labels: {app: g3-outside}}
spec:
%[3]s  automountServiceAccountToken: false
  containers:
  - name: c
    image: %[6]s
    imagePullPolicy: IfNotPresent
    env:
    - {name: AWS_ACCESS_KEY_ID, value: AKIABOXEPLACEHOLDER}
    - {name: AWS_SECRET_ACCESS_KEY, value: boxe-placeholder-not-a-secret}
    - {name: AWS_REGION, value: us-east-1}
    - {name: AWS_DEFAULT_REGION, value: us-east-1}
    - {name: AWS_STS_REGIONAL_ENDPOINTS, value: regional}
    - {name: AWS_EC2_METADATA_DISABLED, value: "true"}
    - {name: AWS_CA_BUNDLE, value: /var/run/sim-ca/ca.pem}
    - {name: AWS_MAX_ATTEMPTS, value: "1"}
    - {name: AWS_PAGER, value: ""}
    resources: {limits: {memory: 512Mi}}
    volumeMounts: [{name: sim-ca, mountPath: /var/run/sim-ca, readOnly: true}]
  volumes: [{name: sim-ca, configMap: {name: g3-sim-ca}}]
---
apiVersion: v1
kind: Pod
metadata: {name: %[7]s, namespace: %[2]s, labels: {app: boxe-e2e-g3-minter}}
spec:
  serviceAccountName: boxe-egress
%[3]s%[4]s  containers:
  - name: client
    image: localhost:5001/boxe/e2e-token:dev
    imagePullPolicy: IfNotPresent
    args: [serve]
    resources: {limits: {memory: 64Mi}}
    securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
    volumeMounts:
    - {name: id, mountPath: /var/run/boxe-id, readOnly: true}
    - {name: sim-ca, mountPath: /var/run/sim-ca, readOnly: true}
  volumes:
  - name: id
    projected:
      sources:
      - podCertificate: {signerName: boxe.dev/component-identity, keyType: ECDSAP256, credentialBundlePath: credentialbundle.pem}
      - clusterTrustBundle: {signerName: boxe.dev/component-identity, labelSelector: {}, path: ca.pem}
      - clusterTrustBundle: {signerName: boxe.dev/token-issuer, labelSelector: {}, path: issuer-ca.pem}
  - {name: sim-ca, configMap: {name: g3-sim-ca}}
`, g3SimNS, dlInstallNS, common, locked, g3Outside, svImage, g3Minter)
}
