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

	"google.golang.org/genproto/googleapis/rpc/errdetails"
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

	credproviderv1 "github.com/samueltorres/boxe/api/proto/boxe/credprovider/v1"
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

func secret(ns, name string, enabled bool, data map[string]string) *corev1.Secret {
	s := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, ResourceVersion: "1"}, Data: map[string][]byte{}}
	if enabled {
		s.Labels = map[string]string{EnabledLabel: "true"}
	}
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
	logs   *syncBuffer
	addr   string
	dir    string
	ca     *localca.CA
	bundle string
}

// newFixture serves a K8sServer over real mTLS exactly as
// cmd/boxe-credprovider-k8s does.
func newFixture(t *testing.T, objs ...runtime.Object) *fixture {
	t.Helper()
	f := &fixture{client: fake.NewClientset(objs...), logs: &syncBuffer{}, dir: t.TempDir()}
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
	srv, err := NewK8sServer(td, installN, f.client, slog.New(slog.NewJSONHandler(f.logs, nil)))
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

func (f *fixture) call(t *testing.T, cfg *tls.Config, req *credproviderv1.FetchCredentialRequest) (*credproviderv1.FetchCredentialResponse, error) {
	t.Helper()
	conn, err := grpc.NewClient(f.addr, grpc.WithTransportCredentials(credentials.NewTLS(cfg)))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return credproviderv1.NewCredentialProviderServiceClient(conn).FetchCredential(ctx, req)
}

func req(sandbox, ns, name, key string) *credproviderv1.FetchCredentialRequest {
	return &credproviderv1.FetchCredentialRequest{
		SandboxSpiffeId: sandbox,
		Reference: &credproviderv1.CredentialReference{Kind: &credproviderv1.CredentialReference_SecretKey{
			SecretKey: &credproviderv1.SecretKeyReference{Namespace: ns, Name: name, Key: key},
		}},
	}
}

func assertRefused(t *testing.T, err error, code codes.Code, reason credproviderv1.FailureReason) {
	t.Helper()
	st, ok := status.FromError(err)
	if !ok || st.Code() != code {
		t.Fatalf("got %v, want %s/%s", err, code, reason)
	}
	var infos []*errdetails.ErrorInfo
	for _, d := range st.Details() {
		if i, ok := d.(*errdetails.ErrorInfo); ok {
			infos = append(infos, i)
		}
	}
	if len(infos) != 1 || len(st.Details()) != 1 || infos[0].Domain != ErrorDomain || infos[0].Reason != reason.String() {
		t.Fatalf("details %v, want one ErrorInfo %s/%s", st.Details(), ErrorDomain, reason)
	}
	if len(infos[0].Metadata) != 3 {
		t.Fatalf("ErrorInfo metadata %v", infos[0].Metadata)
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

func TestFetchCredential(t *testing.T) {
	f := newFixture(t,
		secret(team, "anthropic", true, map[string]string{"api-key": secret1, "empty": "", "newline": "tok\n", "nul": "a\x00b", "tab": "a\tb"}),
		secret(team, "not-offered", false, map[string]string{"api-key": "sk-not-offered"}),
		secret("other-team", "anthropic", true, map[string]string{"api-key": "sk-other-team"}),
	)
	gw := f.clientConfig(t, installN, GatewayServiceAccount)

	t.Run("served to the gateway for the Sandbox's own namespace", func(t *testing.T) {
		resp, err := f.call(t, gw, req(alice, team, "anthropic", "api-key"))
		if err != nil {
			t.Fatal(err)
		}
		if string(resp.Value) != secret1 {
			t.Fatalf("value %q", resp.Value)
		}
		// A direct Sandbox in the same namespace too.
		resp, err = f.call(t, gw, req("spiffe://boxe.local/ns/research/direct/build-7", team, "anthropic", "api-key"))
		if err != nil || string(resp.Value) != secret1 {
			t.Fatalf("direct: %v %q", err, resp.GetValue())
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
			assertRefused(t, err, codes.Unauthenticated, credproviderv1.FailureReason_CALLER_NOT_EGRESS_GATEWAY)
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

	t.Run("another Team's Secret", func(t *testing.T) {
		before := secretReads(f.client)
		_, err := f.call(t, gw, req(alice, "other-team", "anthropic", "api-key"))
		assertRefused(t, err, codes.PermissionDenied, credproviderv1.FailureReason_NAMESPACE_MISMATCH)
		// The other way round: a Sandbox of other-team asking for research's.
		_, err = f.call(t, gw, req("spiffe://boxe.local/ns/other-team/sandbox/bob", team, "anthropic", "api-key"))
		assertRefused(t, err, codes.PermissionDenied, credproviderv1.FailureReason_NAMESPACE_MISMATCH)
		if n := secretReads(f.client) - before; n != 0 {
			t.Fatalf("%d Secret reads across the Team boundary", n)
		}
	})

	for name, c := range map[string]struct {
		r      *credproviderv1.FetchCredentialRequest
		code   codes.Code
		reason credproviderv1.FailureReason
	}{
		"missing Secret":       {req(alice, team, "nope", "api-key"), codes.NotFound, credproviderv1.FailureReason_SECRET_NOT_FOUND},
		"missing key":          {req(alice, team, "anthropic", "nope"), codes.NotFound, credproviderv1.FailureReason_KEY_NOT_FOUND},
		"empty value":          {req(alice, team, "anthropic", "empty"), codes.FailedPrecondition, credproviderv1.FailureReason_VALUE_EMPTY},
		"trailing newline":     {req(alice, team, "anthropic", "newline"), codes.FailedPrecondition, credproviderv1.FailureReason_VALUE_INVALID},
		"NUL":                  {req(alice, team, "anthropic", "nul"), codes.FailedPrecondition, credproviderv1.FailureReason_VALUE_INVALID},
		"tab":                  {req(alice, team, "anthropic", "tab"), codes.FailedPrecondition, credproviderv1.FailureReason_VALUE_INVALID},
		"Secret not offered":   {req(alice, team, "not-offered", "api-key"), codes.PermissionDenied, credproviderv1.FailureReason_SECRET_NOT_ENABLED},
		"component as Sandbox": {req("spiffe://boxe.local/ns/research/sa/default", team, "anthropic", "api-key"), codes.InvalidArgument, credproviderv1.FailureReason_SANDBOX_ID_INVALID},
		"other trust domain":   {req("spiffe://evil.example/ns/research/sandbox/alice", team, "anthropic", "api-key"), codes.InvalidArgument, credproviderv1.FailureReason_SANDBOX_ID_INVALID},
		"no Sandbox ID":        {req("", team, "anthropic", "api-key"), codes.InvalidArgument, credproviderv1.FailureReason_SANDBOX_ID_INVALID},
		"no reference":         {&credproviderv1.FetchCredentialRequest{SandboxSpiffeId: alice}, codes.InvalidArgument, credproviderv1.FailureReason_REQUEST_INVALID},
		"empty reference":      {&credproviderv1.FetchCredentialRequest{SandboxSpiffeId: alice, Reference: &credproviderv1.CredentialReference{}}, codes.InvalidArgument, credproviderv1.FailureReason_REQUEST_INVALID},
		"bad key":              {req(alice, team, "anthropic", "a/b"), codes.InvalidArgument, credproviderv1.FailureReason_REQUEST_INVALID},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := f.call(t, gw, c.r)
			assertRefused(t, err, c.code, c.reason)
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
		if err != nil || string(resp.Value) != "sk-ant-rotated" {
			t.Fatalf("after rotation: %v %q", err, resp.GetValue())
		}
		// Rotated to an invalid value: refused, the old value is not served.
		s.Data["api-key"] = []byte("sk-ant-rotated\n")
		if _, err := f.client.CoreV1().Secrets(team).Update(context.Background(), s, metav1.UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
		_, err = f.call(t, gw, req(alice, team, "anthropic", "api-key"))
		assertRefused(t, err, codes.FailedPrecondition, credproviderv1.FailureReason_VALUE_INVALID)
		// Deleted: refused.
		if err := f.client.CoreV1().Secrets(team).Delete(context.Background(), "anthropic", metav1.DeleteOptions{}); err != nil {
			t.Fatal(err)
		}
		_, err = f.call(t, gw, req(alice, team, "anthropic", "api-key"))
		assertRefused(t, err, codes.NotFound, credproviderv1.FailureReason_SECRET_NOT_FOUND)
	})

	// No value ever reaches the log, in success or refusal.
	logs := f.logs.String()
	for _, v := range []string{secret1, "sk-ant-rotated", "sk-not-offered", "sk-other-team"} {
		if strings.Contains(logs, v) {
			t.Errorf("log contains secret value %q", v)
		}
	}
	if !strings.Contains(logs, `"secret_name":"anthropic"`) || !strings.Contains(logs, `"reason":"SECRET_NOT_FOUND"`) {
		t.Errorf("log lacks the references and reasons:\n%s", logs)
	}
}

func TestStoreFailures(t *testing.T) {
	f := newFixture(t, secret(team, "anthropic", true, map[string]string{"api-key": secret1}))
	gw := f.clientConfig(t, installN, GatewayServiceAccount)
	gr := schema.GroupResource{Resource: "secrets"}
	for name, c := range map[string]struct {
		err    error
		code   codes.Code
		reason credproviderv1.FailureReason
	}{
		"API server error":        {errors.New("connection refused"), codes.Unavailable, credproviderv1.FailureReason_DEPENDENCY_UNAVAILABLE},
		"provider's RBAC removed": {apierrors.NewForbidden(gr, "anthropic", errors.New("rbac")), codes.Unavailable, credproviderv1.FailureReason_DEPENDENCY_UNAVAILABLE},
		"API server timeout":      {apierrors.NewTimeoutError("slow", 1), codes.DeadlineExceeded, credproviderv1.FailureReason_DEPENDENCY_TIMEOUT},
		"context deadline":        {context.DeadlineExceeded, codes.DeadlineExceeded, credproviderv1.FailureReason_DEPENDENCY_TIMEOUT},
	} {
		t.Run(name, func(t *testing.T) {
			f.client.PrependReactor("get", "secrets", func(k8stesting.Action) (bool, runtime.Object, error) {
				return true, nil, c.err
			})
			defer func() { f.client.ReactionChain = f.client.ReactionChain[1:] }()
			_, err := f.call(t, gw, req(alice, team, "anthropic", "api-key"))
			assertRefused(t, err, c.code, c.reason)
			if HTTPStatus(err) != 503 {
				t.Fatalf("HTTPStatus %d, want 503", HTTPStatus(err))
			}
		})
	}
}

// Without a TLS peer (a call that did not come through the mTLS server) the
// caller is refused.
func TestNoPeer(t *testing.T) {
	srv, err := NewK8sServer(td, installN, fake.NewClientset(), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	_, err = srv.FetchCredential(context.Background(), req(alice, team, "anthropic", "api-key"))
	assertRefused(t, err, codes.Unauthenticated, credproviderv1.FailureReason_CALLER_NOT_EGRESS_GATEWAY)
}
