package identity

import (
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"

	identityv1 "github.com/boxeai/boxe/api/proto/boxe/identity/v1"
	"github.com/boxeai/boxe/internal/boxex509"
	"github.com/boxeai/boxe/internal/localca"
	"github.com/boxeai/boxe/internal/spiffeid"
	"github.com/boxeai/boxe/internal/tlsconfig"
)

func componentCred(t *testing.T, dir string, ca *localca.CA, sa, node string) string {
	t.Helper()
	key := p256(t)
	pid := boxex509.ComponentPodIdentity{
		Namespace: installN, ServiceAccountName: sa, ServiceAccountUID: sa + "-uid",
		PodName: sa + "-pod", PodUID: sa + "-pod-uid", NodeName: node, NodeUID: node + "-uid",
	}
	ext, err := pid.Extension()
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		NotBefore:    time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		URIs:                  []*url.URL{spiffeid.MustComponent(td, installN, sa).URL()},
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		ExtraExtensions: []pkix.Extension{ext},
	}
	chain, err := ca.CreateCertificate(tmpl, &key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return writeBundle(t, dir, sa, key, chain...)
}

func writeBundle(t *testing.T, dir, name string, key *ecdsa.PrivateKey, chain ...[]byte) string {
	t.Helper()
	k, _ := x509.MarshalPKCS8PrivateKey(key)
	b := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: k})
	for _, der := range chain {
		b = append(b, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	p := filepath.Join(dir, name+".pem")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestOverMTLS runs MintSandboxToken over real component mTLS: boxe-egress and
// boxe-credprovider-aws succeed, other components are refused with
// CALLER_NOT_TOKEN_MINTER, and untrusted/missing certs fail the handshake.
func TestOverMTLS(t *testing.T) {
	dir := t.TempDir()
	compCA, err := localca.GenerateCA("component-test", localca.KeyTypeECDSAP256, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(bundle, localca.RootPEM(compCA.Root), 0o600); err != nil {
		t.Fatal(err)
	}
	serverSrc, err := tlsconfig.NewSource(componentCred(t, dir, compCA, "boxe-identity", "boxe-control-plane"), bundle)
	if err != nil {
		t.Fatal(err)
	}

	running := secondPod()
	running.Status.Phase = corev1.PodRunning
	f := newFixture(t, []runtime.Object{running}, []runtime.Object{sandbox(second, secondUID, secondOwner)})
	if err := f.srv.EnableTokens(testIssuer, newTokenKeys(t, tokenKey(t, 0))); err != nil {
		t.Fatal(err)
	}
	authz := tlsconfig.AuthorizeMatch(func(id spiffeid.ID) bool { return id.TrustDomain == td })
	gs := grpc.NewServer(grpc.Creds(credentials.NewTLS(serverSrc.ServerConfig(authz))))
	identityv1.RegisterIdentityServiceServer(gs, f.srv)
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = gs.Serve(lis) }()
	t.Cleanup(gs.Stop)

	serverID := tlsconfig.AuthorizeIDs(spiffeid.MustComponent(td, installN, "boxe-identity"))
	client := func(t *testing.T, sa string) *tls.Config {
		src, err := tlsconfig.NewSource(componentCred(t, dir, compCA, sa, myNode), bundle)
		if err != nil {
			t.Fatal(err)
		}
		return src.ClientConfig(serverID)
	}
	call := func(t *testing.T, cfg *tls.Config) (*identityv1.MintSandboxTokenResponse, *identityv1.MintSandboxTokenRequest, error) {
		t.Helper()
		conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(credentials.NewTLS(cfg)))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close() }()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		req := tokenRequest(func(r *identityv1.MintSandboxTokenRequest) { r.SandboxName, r.SandboxUid = second, secondUID })
		resp, err := identityv1.NewIdentityServiceClient(conn).MintSandboxToken(ctx, req)
		return resp, req, err
	}

	for _, sa := range []string{"boxe-egress", "boxe-credprovider-aws"} {
		t.Run("allowed "+sa, func(t *testing.T) {
			resp, _, err := call(t, client(t, sa))
			if err != nil || resp.Identity.SpiffeId != "spiffe://boxe.local/ns/research/sandbox/build-7" {
				t.Fatalf("%s: %v %v", sa, resp, err)
			}
		})
	}
	t.Run("disallowed component", func(t *testing.T) {
		_, req, err := call(t, client(t, "boxe-controller"))
		assertTokenRefused(t, err, codes.PermissionDenied, identityv1.FailureReason_CALLER_NOT_TOKEN_MINTER, req)
	})
	t.Run("no client certificate", func(t *testing.T) {
		_, _, err := call(t, &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true}) //nolint:gosec // test
		if status.Code(err) != codes.Unavailable {
			t.Fatalf("got %v, want UNAVAILABLE", err)
		}
	})
	t.Run("certificate from another CA", func(t *testing.T) {
		otherCA, _ := localca.GenerateCA("other", localca.KeyTypeECDSAP256, 24*time.Hour)
		src, err := tlsconfig.NewSource(componentCred(t, t.TempDir(), otherCA, "boxe-egress", myNode), bundle)
		if err != nil {
			t.Fatal(err)
		}
		_, _, err = call(t, src.ClientConfig(serverID))
		if status.Code(err) != codes.Unavailable {
			t.Fatalf("got %v, want UNAVAILABLE", err)
		}
	})
}
