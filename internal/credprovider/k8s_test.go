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
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	credproviderv1 "github.com/samueltorres/boxe/api/proto/boxe/credprovider/v1"
	"github.com/samueltorres/boxe/internal/credentialuri"
	"github.com/samueltorres/boxe/internal/localca"
	"github.com/samueltorres/boxe/internal/spiffeid"
	"github.com/samueltorres/boxe/internal/tlsconfig"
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

// componentCred writes a credential bundle (key, then leaf) for service
// account sa in namespace ns, signed by ca, and returns its path.
func componentCred(t *testing.T, dir string, ca *localca.CA, ns, sa string) string {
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
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.RootCertificate, &key.PublicKey, ca.SigningKey)
	if err != nil {
		t.Fatal(err)
	}
	k, _ := x509.MarshalPKCS8PrivateKey(key)
	b := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: k})
	b = append(b, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	p := filepath.Join(dir, ns+"-"+sa+".pem")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

type fixture struct {
	client *fake.Clientset
	grants *Grants
	logs   *syncBuffer
	addr   string
	dir    string
	ca     *localca.CA
	bundle string
}

// newFixture serves a K8sServer over real mTLS exactly as
// cmd/boxe-credprovider-k8s does. Its grant table grants research its own
// namespace and nothing else (a test that needs another table sets it).
func newFixture(t *testing.T, objs ...runtime.Object) *fixture {
	t.Helper()
	f := &fixture{client: fake.NewClientset(objs...), grants: &Grants{}, logs: &syncBuffer{}, dir: t.TempDir()}
	f.grants.Set(map[string][]string{team: {team}})
	var err error
	f.ca, err = localca.GenerateCA("component-test", localca.KeyTypeECDSAP256, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	f.bundle = filepath.Join(f.dir, "ca.pem")
	if err := os.WriteFile(f.bundle, []byte((&localca.Pool{CAs: []*localca.CA{f.ca}}).TrustBundlePEM()), 0o600); err != nil {
		t.Fatal(err)
	}
	src, err := tlsconfig.NewSource(componentCred(t, f.dir, f.ca, installN, ServiceAccount), f.bundle)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewK8sServer(td, installN, f.client, f.grants, slog.New(slog.NewJSONHandler(f.logs, nil)))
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
	src, err := tlsconfig.NewSource(componentCred(t, t.TempDir(), f.ca, ns, sa), f.bundle)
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
		// A direct Sandbox in the same namespace too.
		resp, err = f.call(t, gw, req("spiffe://boxe.local/ns/research/direct/build-7", team, "anthropic", "api-key"))
		if err != nil || string(resp.OpaqueBytes) != secret1 {
			t.Fatalf("direct: %v %q", err, resp.GetOpaqueBytes())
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
			{installN, "boxe-node"},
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
		other, _ := localca.GenerateCA("other", localca.KeyTypeECDSAP256, time.Hour)
		src, err := tlsconfig.NewSource(componentCred(t, t.TempDir(), other, installN, GatewayServiceAccount), f.bundle)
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
	srv, err := NewK8sServer(td, installN, fake.NewClientset(), &Grants{}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	_, err = srv.FetchSecret(context.Background(), req(alice, team, "anthropic", "api-key"))
	assertRefused(t, err, codes.Unauthenticated)
}

// TestGrantTable (D91): the grant table decides which namespaces a
// Sandbox's namespace may read, before any read; it grants nothing by
// default, not even the Sandbox's own namespace; the opt-in label is still
// required in a granted namespace; and the provider follows the ConfigMap
// live, without a restart.
func TestGrantTable(t *testing.T) {
	f := newFixture(t,
		secret("shared-keys", "openai", map[string]string{"key": "sk-shared"}),
		secret("shared-keys", "unlabelled", map[string]string{"key": "sk-unlabelled"}),
		secret(team, "own", map[string]string{"key": "sk-own"}),
	)
	gw := f.clientConfig(t, installN, GatewayServiceAccount)
	shared := req(alice, "shared-keys", "openai", "key")

	t.Run("not loaded: unavailable, nothing read", func(t *testing.T) {
		f.grants.table.Store(nil)
		before := secretReads(f.client)
		_, err := f.call(t, gw, shared)
		assertRefused(t, err, codes.Unavailable)
		if secretReads(f.client) != before {
			t.Error("a Secret was read without a grant table")
		}
	})

	t.Run("empty table: default deny, own namespace included", func(t *testing.T) {
		f.grants.Set(nil)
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
		f.grants.Set(map[string][]string{team: {"shared-keys"}})
		resp, err := f.call(t, gw, shared)
		if err != nil || string(resp.OpaqueBytes) != "sk-shared" {
			t.Fatalf("%v %q", err, resp.GetOpaqueBytes())
		}
		_, err = f.call(t, gw, req(alice, team, "own", "key"))
		assertRefused(t, err, codes.PermissionDenied)
		// Another namespace's Sandbox gets nothing from research's grant.
		_, err = f.call(t, gw, req("spiffe://boxe.local/ns/other-team/sandbox/bob", "shared-keys", "openai", "key"))
		assertRefused(t, err, codes.PermissionDenied)
	})

	t.Run("every Secret of a granted namespace is served", func(t *testing.T) {
		f.grants.Set(map[string][]string{team: {"shared-keys"}})
		if _, err := f.call(t, gw, req(alice, "shared-keys", "unlabelled", "key")); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("static AWS keys follow the same grant", func(t *testing.T) {
		if _, err := f.client.CoreV1().Secrets("shared-keys").Create(context.Background(),
			secret("shared-keys", "minio", map[string]string{StaticAccessKeyIDKey: "AKIASHARED", StaticSecretAccessKeyKey: "shared-secret"}), metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
		awsReq := &credproviderv1.FetchAWSCredentialsRequest{SandboxSpiffeId: alice, Uri: credentialuri.K8s("shared-keys", "minio")}
		resp, err := f.callAWS(t, gw, awsReq)
		if err != nil || resp.AccessKeyId != "AKIASHARED" || resp.SecretAccessKey != "shared-secret" || resp.SessionToken != "" || resp.ExpireTime != nil {
			t.Fatalf("%v %v", err, resp.GetAccessKeyId())
		}
		f.grants.Set(nil)
		_, err = f.callAWS(t, gw, awsReq)
		assertRefused(t, err, codes.PermissionDenied)
	})
}

// grantObj is a CredentialGrant as the API serves it.
func grantObj(name, sandboxNS string, secretNSs ...string) *unstructured.Unstructured {
	nss := make([]any, len(secretNSs))
	for i, ns := range secretNSs {
		nss[i] = ns
	}
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "boxe.samueltorres.github.io/v1alpha1", "kind": "CredentialGrant",
		"metadata": map[string]any{"name": name},
		"spec":     map[string]any{"sandboxNamespace": sandboxNS, "secretNamespaces": nss},
	}}
}

// TestGrantTableLive: WatchGrants follows the CredentialGrants: none grants
// nothing, a created or edited one takes effect without a restart, a
// deleted one revokes at once, grants for one namespace add up, and a
// malformed one grants nothing while the others stay in force.
func TestGrantTableLive(t *testing.T) {
	scheme := runtime.NewScheme()
	client := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(scheme, map[schema.GroupVersionResource]string{GrantGVR: "CredentialGrantList"})
	g := &Grants{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	WatchGrants(ctx, client, g, slog.New(slog.DiscardHandler))
	wait := func(what string, cond func() bool) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for !cond() {
			if time.Now().After(deadline) {
				t.Fatalf("timed out: %s", what)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	allowed := func(sbx, ns string) bool { a, _ := g.Allowed(sbx, ns); return a }
	wait("ready with no CredentialGrant", g.Ready)
	if allowed(team, team) {
		t.Fatal("no CredentialGrant grants the own namespace")
	}
	grants := client.Resource(GrantGVR)
	bad := grantObj("broken", "broken", "x")
	bad.Object["spec"].(map[string]any)["allNamespaces"] = true
	for _, o := range []*unstructured.Unstructured{
		grantObj("team-shared", team, "shared-keys"), grantObj("other", "other-team", "other-team"),
		grantObj("bad-namespace", "Bad_NS", "x"), bad,
	} {
		if _, err := grants.Create(ctx, o, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	wait("the created grants apply", func() bool { return allowed(team, "shared-keys") && allowed("other-team", "other-team") })
	if allowed(team, team) || allowed("broken", "x") || allowed("Bad_NS", "x") {
		t.Errorf("table %v", g.Snapshot())
	}
	// A second grant for the same namespace adds to the first.
	if _, err := grants.Create(ctx, grantObj("team-own", team, team), metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	wait("grants add up", func() bool { return allowed(team, team) && allowed(team, "shared-keys") })
	if _, err := grants.Update(ctx, grantObj("team-shared", team, "elsewhere"), metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	wait("an edit replaces the grant", func() bool { return !allowed(team, "shared-keys") && allowed(team, "elsewhere") })
	if err := grants.Delete(ctx, "team-own", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	wait("a deleted grant is revoked", func() bool { return !allowed(team, team) })
	if !allowed("other-team", "other-team") {
		t.Error("deleting one grant revoked another")
	}
}

func TestParseGrants(t *testing.T) {
	extra := grantObj("extra-field", "team-h", "shared")
	extra.Object["spec"].(map[string]any)["namespaceSelector"] = map[string]any{}
	got, errs := ParseGrants([]*unstructured.Unstructured{
		grantObj("a1", "team-a", "shared", "team-a"),
		grantObj("a2", "team-a", "shared", "more"),
		grantObj("b", "team-b"),
		grantObj("c", "team-c", "Not_A_Namespace"),
		grantObj("d", "team_d", "shared"),
		grantObj("e", "team-e", "shared", "shared"),
		extra,
	})
	if len(got) != 1 || strings.Join(got["team-a"], ",") != "more,shared,team-a" {
		t.Errorf("grants %v", got)
	}
	var names []string
	for _, e := range errs {
		names = append(names, e.Name)
	}
	if strings.Join(names, ",") != "b,c,d,e,extra-field" {
		t.Errorf("refused %v, want b, c, d, e and extra-field", errs)
	}
	if g, e := ParseGrants(nil); len(g) != 0 || e != nil {
		t.Errorf("no grants: %v %v", g, e)
	}
}
