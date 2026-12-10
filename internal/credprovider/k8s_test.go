package credprovider

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"log/slog"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	credproviderv1 "github.com/boxeai/boxe/api/proto/boxe/credprovider/v1"
	"github.com/boxeai/boxe/internal/credentialuri"
	"github.com/boxeai/boxe/internal/localca"
	"github.com/boxeai/boxe/internal/spiffeid"
	"github.com/boxeai/boxe/internal/tlsconfig"
)

const (
	td       = "boxe.local"
	installN = "boxe-system"
	team     = "research"
	alice    = "spiffe://boxe.local/ns/research/sandbox/alice"
	secret1  = "sk-ant-first-value"
)

// syncBuffer is a log sink safe for concurrent writes.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func secret(ns, name string, data map[string]string) *corev1.Secret {
	s := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, ResourceVersion: "1"}, Data: map[string][]byte{}}
	for k, v := range data {
		s.Data[k] = []byte(v)
	}
	return s
}

// componentCred writes a certificate chain (leaf and intermediate) and
// private key for service account sa in namespace ns, signed by ca's
// intermediate, and returns their paths.
func componentCred(t *testing.T, dir string, ca *localca.CA, ns, sa string) (certPath, keyPath string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tmpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: sa},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		URIs:                  []*url.URL{spiffeid.MustComponent(td, ns, sa).URL()},
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
	}
	chain, err := ca.CreateCertificate(tmpl, &key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	k, _ := x509.MarshalPKCS8PrivateKey(key)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: k})
	var certPEM []byte
	for _, der := range chain {
		certPEM = append(certPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	cp := filepath.Join(dir, ns+"-"+sa+".crt")
	kp := filepath.Join(dir, ns+"-"+sa+".key")
	if err := os.WriteFile(cp, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(kp, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	return cp, kp
}

type fixture struct {
	client *fake.Clientset
	policy *NamespacePolicy
	logs   *syncBuffer
	addr   string
	dir    string
	ca     *localca.CA
	bundle string
}

// newFixture serves a K8sServer over real mTLS exactly as
// `boxe credprovider-k8s` does. Its namespace policy grants research its
// own namespace and nothing else (a test that needs another sets it).
func newFixture(t *testing.T, objs ...runtime.Object) *fixture {
	t.Helper()
	f := &fixture{client: fake.NewClientset(objs...), policy: mustPolicy(t, "policies: [{namespace: "+team+", allowedNamespaces: ["+team+"]}]"), logs: &syncBuffer{}, dir: t.TempDir()}
	var err error
	f.ca, err = localca.GenerateCA("component-test", localca.KeyTypeECDSAP256, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	f.bundle = filepath.Join(f.dir, "ca.pem")
	if err := os.WriteFile(f.bundle, localca.RootPEM(f.ca.Root), 0o600); err != nil {
		t.Fatal(err)
	}
	cf, kf := componentCred(t, f.dir, f.ca, installN, ServiceAccount)
	src, err := tlsconfig.NewSource(cf, kf, f.bundle)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewK8sServer(td, installN, f.client, f.policy, slog.New(slog.NewJSONHandler(f.logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	gs := grpc.NewServer(grpc.Creds(credentials.NewTLS(src.ServerConfig(HandshakeAuthorizer(td)))))
	credproviderv1.RegisterCredentialProviderServiceServer(gs, srv)
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f.addr = lis.Addr().String()
	go func() { _ = gs.Serve(lis) }()
	t.Cleanup(gs.Stop)
	return f
}

// clientConfig is a component's client configuration, accepting the server
// only as boxe-credprovider-k8s.
func (f *fixture) clientConfig(t *testing.T, ns, sa string) *tls.Config {
	t.Helper()
	cf, kf := componentCred(t, t.TempDir(), f.ca, ns, sa)
	src, err := tlsconfig.NewSource(cf, kf, f.bundle)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := ServerID(td, installN)
	return src.ClientConfig(tlsconfig.AuthorizeIDs(id))
}

func (f *fixture) call(t *testing.T, cfg *tls.Config, req *credproviderv1.FetchSecretRequest) (*credproviderv1.FetchSecretResponse, error) {
	t.Helper()
	conn, err := grpc.NewClient(f.addr, grpc.WithTransportCredentials(credentials.NewTLS(cfg)))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return credproviderv1.NewCredentialProviderServiceClient(conn).FetchSecret(ctx, req)
}

func (f *fixture) callAWS(t *testing.T, cfg *tls.Config, req *credproviderv1.FetchAWSCredentialsRequest) (*credproviderv1.FetchAWSCredentialsResponse, error) {
	t.Helper()
	conn, err := grpc.NewClient(f.addr, grpc.WithTransportCredentials(credentials.NewTLS(cfg)))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return credproviderv1.NewCredentialProviderServiceClient(conn).FetchAWSCredentials(ctx, req)
}

// req is a FetchSecret for k8s.boxe.dev/<ns>/<name>/<key>.
func req(sandbox, ns, name, key string) *credproviderv1.FetchSecretRequest {
	return &credproviderv1.FetchSecretRequest{SandboxSpiffeId: sandbox, Uri: credentialuri.K8s(ns, name, key)}
}

func assertRefused(t *testing.T, err error, code codes.Code) {
	t.Helper()
	if st, ok := status.FromError(err); !ok || st.Code() != code {
		t.Fatalf("got %v, want %s", err, code)
	}
}

// secretReads counts the Secret GETs the provider made.
func secretReads(c *fake.Clientset) int {
	n := 0
	for _, a := range c.Actions() {
		if a.GetResource().Resource == "secrets" {
			n++
		}
	}
	return n
}

func TestFetchSecret(t *testing.T) {
	f := newFixture(t,
		secret(team, "anthropic", map[string]string{"api-key": secret1, "empty": "", "newline": "tok\n"}),
		secret(team, "unlabelled", map[string]string{"api-key": "sk-unlabelled"}),
		secret("other-team", "anthropic", map[string]string{"api-key": "sk-other-team"}),
	)
	gw := f.clientConfig(t, installN, GatewayServiceAccount)

	t.Run("served to the gateway for a granted namespace", func(t *testing.T) {
		resp, err := f.call(t, gw, req(alice, team, "anthropic", "api-key"))
		if err != nil {
			t.Fatal(err)
		}
		if string(resp.OpaqueBytes) != secret1 {
			t.Fatalf("value %q", resp.OpaqueBytes)
		}
		// A SPIFFE ID of the old direct form names no identity: refused.
		resp, err = f.call(t, gw, req("spiffe://boxe.local/ns/research/direct/build-7", team, "anthropic", "api-key"))
		if err == nil || len(resp.GetOpaqueBytes()) != 0 {
			t.Fatalf("a direct-form SPIFFE ID was served: %v %q", err, resp.GetOpaqueBytes())
		}
	})

	t.Run("the value is served unmodified; the gateway checks it", func(t *testing.T) {
		for key, want := range map[string]string{"empty": "", "newline": "tok\n"} {
			resp, err := f.call(t, gw, req(alice, team, "anthropic", key))
			if err != nil || string(resp.GetOpaqueBytes()) != want {
				t.Fatalf("%s: %v %q", key, err, resp.GetOpaqueBytes())
			}
		}
		// Every Secret of a granted namespace is served: no opt-in label.
		resp, err := f.call(t, gw, req(alice, team, "unlabelled", "api-key"))
		if err != nil || string(resp.GetOpaqueBytes()) != "sk-unlabelled" {
			t.Fatalf("unlabelled: %v", err)
		}
	})

	t.Run("callers other than the gateway", func(t *testing.T) {
		before := secretReads(f.client)
		for _, c := range []struct{ ns, sa string }{
			{installN, "boxe-controller"},
			{installN, "boxe-identity"},
			{installN, "boxe-controller"},
			{installN, ServiceAccount},      // itself
			{team, GatewayServiceAccount},   // right name, wrong namespace
			{"boxe-systemx", "boxe-egress"}, // prefix games
			{installN, "boxe-egress-init"},  // prefix games
		} {
			_, err := f.call(t, f.clientConfig(t, c.ns, c.sa), req(alice, team, "anthropic", "api-key"))
			assertRefused(t, err, codes.Unauthenticated)
		}
		if n := secretReads(f.client) - before; n != 0 {
			t.Fatalf("%d Secret reads for refused callers", n)
		}
	})

	t.Run("no client certificate", func(t *testing.T) {
		_, err := f.call(t, &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true}, req(alice, team, "anthropic", "api-key")) //nolint:gosec // test
		if status.Code(err) != codes.Unavailable {
			t.Fatalf("got %v, want UNAVAILABLE from the handshake", err)
		}
	})

	t.Run("gateway certificate from another CA", func(t *testing.T) {
		other, _ := localca.GenerateCA("other", localca.KeyTypeECDSAP256, 24*time.Hour)
		cf, kf := componentCred(t, t.TempDir(), other, installN, GatewayServiceAccount)
		src, err := tlsconfig.NewSource(cf, kf, f.bundle)
		if err != nil {
			t.Fatal(err)
		}
		id, _ := ServerID(td, installN)
		_, err = f.call(t, src.ClientConfig(tlsconfig.AuthorizeIDs(id)), req(alice, team, "anthropic", "api-key"))
		if status.Code(err) != codes.Unavailable {
			t.Fatalf("got %v, want UNAVAILABLE from the handshake", err)
		}
	})

	t.Run("an ungranted namespace: refused before any read", func(t *testing.T) {
		before := secretReads(f.client)
		_, err := f.call(t, gw, req(alice, "other-team", "anthropic", "api-key"))
		assertRefused(t, err, codes.PermissionDenied)
		// The other way round: a Sandbox of other-team, which the table
		// grants nothing, asking for research's.
		_, err = f.call(t, gw, req("spiffe://boxe.local/ns/other-team/sandbox/bob", team, "anthropic", "api-key"))
		assertRefused(t, err, codes.PermissionDenied)
		// Nor its own namespace: a grant is never implied.
		_, err = f.call(t, gw, req("spiffe://boxe.local/ns/other-team/sandbox/bob", "other-team", "anthropic", "api-key"))
		assertRefused(t, err, codes.PermissionDenied)
		if n := secretReads(f.client) - before; n != 0 {
			t.Fatalf("%d Secret reads for ungranted namespaces", n)
		}
	})

	for name, c := range map[string]struct {
		r    *credproviderv1.FetchSecretRequest
		code codes.Code
	}{
		"missing Secret":       {req(alice, team, "nope", "api-key"), codes.PermissionDenied},
		"missing key":          {req(alice, team, "anthropic", "nope"), codes.NotFound},
		"component as Sandbox": {req("spiffe://boxe.local/ns/research/sa/default", team, "anthropic", "api-key"), codes.InvalidArgument},
		"other trust domain":   {req("spiffe://evil.example/ns/research/sandbox/alice", team, "anthropic", "api-key"), codes.InvalidArgument},
		"no Sandbox ID":        {req("", team, "anthropic", "api-key"), codes.InvalidArgument},
		"no URI":               {&credproviderv1.FetchSecretRequest{SandboxSpiffeId: alice}, codes.InvalidArgument},
		"malformed URI":        {&credproviderv1.FetchSecretRequest{SandboxSpiffeId: alice, Uri: "boxe-secret://k8s.boxe.dev/research/anthropic/api-key?x"}, codes.InvalidArgument},
		"another scheme":       {&credproviderv1.FetchSecretRequest{SandboxSpiffeId: alice, Uri: "ate-secret://k8s.boxe.dev/research/anthropic/api-key"}, codes.InvalidArgument},
		"another provider":     {&credproviderv1.FetchSecretRequest{SandboxSpiffeId: alice, Uri: "boxe-secret://vault.example.com/research/anthropic/api-key"}, codes.InvalidArgument},
		"two segments":         {&credproviderv1.FetchSecretRequest{SandboxSpiffeId: alice, Uri: "boxe-secret://k8s.boxe.dev/research/anthropic"}, codes.InvalidArgument},
		"bad key":              {req(alice, team, "anthropic", "a:b"), codes.InvalidArgument},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := f.call(t, gw, c.r)
			assertRefused(t, err, c.code)
		})
	}

	t.Run("a rotated Secret is served on the next call", func(t *testing.T) {
		s, err := f.client.CoreV1().Secrets(team).Get(context.Background(), "anthropic", metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		s.Data["api-key"] = []byte("sk-ant-rotated")
		s.ResourceVersion = "2"
		if _, err := f.client.CoreV1().Secrets(team).Update(context.Background(), s, metav1.UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
		resp, err := f.call(t, gw, req(alice, team, "anthropic", "api-key"))
		if err != nil || string(resp.OpaqueBytes) != "sk-ant-rotated" {
			t.Fatalf("after rotation: %v %q", err, resp.GetOpaqueBytes())
		}
		// Deleted: refused.
		if err := f.client.CoreV1().Secrets(team).Delete(context.Background(), "anthropic", metav1.DeleteOptions{}); err != nil {
			t.Fatal(err)
		}
		_, err = f.call(t, gw, req(alice, team, "anthropic", "api-key"))
		assertRefused(t, err, codes.PermissionDenied)
	})

	// No value ever reaches the log, in success or refusal.
	logs := f.logs.String()
	for _, v := range []string{secret1, "sk-ant-rotated", "sk-unlabelled", "sk-other-team"} {
		if strings.Contains(logs, v) {
			t.Errorf("log contains secret value %q", v)
		}
	}
	if !strings.Contains(logs, `"uri":"boxe-secret://k8s.boxe.dev/research/anthropic/api-key"`) || !strings.Contains(logs, `"code":"PermissionDenied"`) {
		t.Errorf("log lacks the references and reasons:\n%s", logs)
	}
}

func TestStoreFailures(t *testing.T) {
	f := newFixture(t, secret(team, "anthropic", map[string]string{"api-key": secret1}))
	gw := f.clientConfig(t, installN, GatewayServiceAccount)
	gr := schema.GroupResource{Resource: "secrets"}
	for name, c := range map[string]struct {
		err  error
		code codes.Code
	}{
		"API server error":        {errors.New("connection refused"), codes.Unavailable},
		"provider's RBAC removed": {apierrors.NewForbidden(gr, "anthropic", errors.New("rbac")), codes.PermissionDenied},
		"API server timeout":      {apierrors.NewTimeoutError("slow", 1), codes.DeadlineExceeded},
		"context deadline":        {context.DeadlineExceeded, codes.DeadlineExceeded},
	} {
		t.Run(name, func(t *testing.T) {
			f.client.PrependReactor("get", "secrets", func(k8stesting.Action) (bool, runtime.Object, error) {
				return true, nil, c.err
			})
			defer func() { f.client.ReactionChain = f.client.ReactionChain[1:] }()
			_, err := f.call(t, gw, req(alice, team, "anthropic", "api-key"))
			assertRefused(t, err, c.code)
			want := 503
			if c.code == codes.PermissionDenied {
				want = 403
			}
			if HTTPStatus(err) != want {
				t.Fatalf("HTTPStatus %d, want %d", HTTPStatus(err), want)
			}
		})
	}
}

// Without a TLS peer (a call that did not come through the mTLS server) the
// caller is refused.
func TestNoPeer(t *testing.T) {
	srv, err := NewK8sServer(td, installN, fake.NewClientset(), mustPolicy(t, ""), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	_, err = srv.FetchSecret(context.Background(), req(alice, team, "anthropic", "api-key"))
	assertRefused(t, err, codes.Unauthenticated)
}

// mustPolicy parses a namespace policy.
func mustPolicy(t *testing.T, y string) *NamespacePolicy {
	t.Helper()
	p, err := ParseNamespacePolicy([]byte(y))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// setPolicy replaces the policy the fixture's server holds, as a restart
// with an edited ConfigMap would.
func (f *fixture) setPolicy(t *testing.T, y string) { *f.policy = *mustPolicy(t, y) }

// TestNamespacePolicy: the namespace policy decides which namespaces a
// Sandbox's namespace may read, before any read; it grants nothing by
// default, not even the Sandbox's own namespace; and a grant's label
// selector narrows it to Secrets carrying every label, as Agent Substrate's.
func TestNamespacePolicy(t *testing.T) {
	f := newFixture(t,
		secret("shared-keys", "openai", map[string]string{"key": "sk-shared"}),
		secret("shared-keys", "unlabelled", map[string]string{"key": "sk-unlabelled"}),
		secret(team, "own", map[string]string{"key": "sk-own"}),
	)
	gw := f.clientConfig(t, installN, GatewayServiceAccount)
	shared := req(alice, "shared-keys", "openai", "key")

	t.Run("empty policy: default deny, own namespace included", func(t *testing.T) {
		f.setPolicy(t, "")
		before := secretReads(f.client)
		for _, r := range []*credproviderv1.FetchSecretRequest{shared, req(alice, team, "own", "key")} {
			_, err := f.call(t, gw, r)
			assertRefused(t, err, codes.PermissionDenied)
		}
		if secretReads(f.client) != before {
			t.Error("a Secret was read without a grant")
		}
	})

	t.Run("a grant opens a shared namespace, not the Sandbox's own", func(t *testing.T) {
		f.setPolicy(t, "policies: [{namespace: "+team+", allowedNamespaces: [shared-keys]}]")
		resp, err := f.call(t, gw, shared)
		if err != nil || string(resp.OpaqueBytes) != "sk-shared" {
			t.Fatalf("%v %q", err, resp.GetOpaqueBytes())
		}
		_, err = f.call(t, gw, req(alice, team, "own", "key"))
		assertRefused(t, err, codes.PermissionDenied)
		// Another namespace's Sandbox gets nothing from research's grant.
		_, err = f.call(t, gw, req("spiffe://boxe.local/ns/other-team/sandbox/bob", "shared-keys", "openai", "key"))
		assertRefused(t, err, codes.PermissionDenied)
		// Every Secret of the namespace: no label needed.
		if _, err := f.call(t, gw, req(alice, "shared-keys", "unlabelled", "key")); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("a secretSelector narrows the grant; grants add up", func(t *testing.T) {
		sec, _ := f.client.CoreV1().Secrets("shared-keys").Get(context.Background(), "openai", metav1.GetOptions{})
		sec.Labels = map[string]string{"boxe.dev/owner": "research"}
		if _, err := f.client.CoreV1().Secrets("shared-keys").Update(context.Background(), sec, metav1.UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
		f.setPolicy(t, `policies:
- {namespace: `+team+`, allowedNamespaces: [shared-keys], secretSelector: {matchLabels: {boxe.dev/owner: research}}}`)
		if _, err := f.call(t, gw, shared); err != nil {
			t.Fatal(err)
		}
		_, err := f.call(t, gw, req(alice, "shared-keys", "unlabelled", "key"))
		assertRefused(t, err, codes.PermissionDenied)
		// A missing Secret reads as refused, so names are not probed.
		_, err = f.call(t, gw, req(alice, "shared-keys", "nope", "key"))
		assertRefused(t, err, codes.PermissionDenied)
		// A second, broader policy for the namespace adds to the first.
		f.setPolicy(t, `policies:
- {namespace: `+team+`, allowedNamespaces: [shared-keys], secretSelector: {matchLabels: {boxe.dev/owner: research}}}
- {namespace: `+team+`, allowedNamespaces: [shared-keys]}`)
		if _, err := f.call(t, gw, req(alice, "shared-keys", "unlabelled", "key")); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("static AWS keys follow the same policy", func(t *testing.T) {
		f.setPolicy(t, "policies: [{namespace: "+team+", allowedNamespaces: [shared-keys]}]")
		if _, err := f.client.CoreV1().Secrets("shared-keys").Create(context.Background(),
			secret("shared-keys", "minio", map[string]string{StaticAccessKeyIDKey: "AKIASHARED", StaticSecretAccessKeyKey: "shared-secret"}), metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
		awsReq := &credproviderv1.FetchAWSCredentialsRequest{SandboxSpiffeId: alice, Uri: credentialuri.K8s("shared-keys", "minio")}
		resp, err := f.callAWS(t, gw, awsReq)
		if err != nil || resp.AccessKeyId != "AKIASHARED" || resp.SecretAccessKey != "shared-secret" || resp.SessionToken != "" || resp.ExpireTime != nil {
			t.Fatalf("%v %v", err, resp.GetAccessKeyId())
		}
		f.setPolicy(t, "")
		_, err = f.callAWS(t, gw, awsReq)
		assertRefused(t, err, codes.PermissionDenied)
	})
}

func TestParseNamespacePolicy(t *testing.T) {
	p := mustPolicy(t, `policies:
- {namespace: team-a, allowedNamespaces: [shared, team-a]}
- {namespace: team-a, allowedNamespaces: [more]}
- {namespace: team-b, allowedNamespaces: []}`)
	if got := p.Grants(); strings.Join(got["team-a"], ",") != "more,shared,team-a" || len(got["team-b"]) != 0 {
		t.Errorf("grants %v", got)
	}
	if p.Allowed("team-b", "team-b") || p.Allowed("team-c", "shared") {
		t.Error("granted without a grant")
	}
	for name, y := range map[string]string{
		"unknown field":         "policies: [{namespace: a, allowedNamespaces: [b], allNamespaces: true}]",
		"matchExpressions":      "policies: [{namespace: a, allowedNamespaces: [b], secretSelector: {matchExpressions: []}}]",
		"typo matchLabel":       "policies: [{namespace: a, allowedNamespaces: [b], secretSelector: {matchLabel: {x: y}}}]",
		"no namespace":          "policies: [{allowedNamespaces: [b]}]",
		"bad namespace":         "policies: [{namespace: Bad_NS, allowedNamespaces: [b]}]",
		"bad allowed namespace": "policies: [{namespace: a, allowedNamespaces: [Not_A_Namespace]}]",
		"bad label key":         "policies: [{namespace: a, allowedNamespaces: [b], secretSelector: {matchLabels: {'bad key': x}}}]",
		"bad label value":       "policies: [{namespace: a, allowedNamespaces: [b], secretSelector: {matchLabels: {k: 'bad value'}}}]",
		"not YAML":              "policies: [",
	} {
		if _, err := ParseNamespacePolicy([]byte(y)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A missing file grants nothing; a malformed one is an error.
	dir := t.TempDir()
	if p, err := LoadNamespacePolicy(filepath.Join(dir, "absent.yaml")); err != nil || len(p.Grants()) != 0 {
		t.Errorf("missing file: %v %v", p.Grants(), err)
	}
	bad := filepath.Join(dir, "bad.yaml")
	_ = os.WriteFile(bad, []byte("policies: [{namespace: a, typo: 1}]"), 0o600)
	if _, err := LoadNamespacePolicy(bad); err == nil {
		t.Error("malformed file loaded")
	}
}
