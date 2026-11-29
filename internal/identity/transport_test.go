package identity

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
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

	identityv1 "github.com/samueltorres/boxe/api/proto/boxe/identity/v1"
	"github.com/samueltorres/boxe/internal/boxex509"
	"github.com/samueltorres/boxe/internal/localca"
	"github.com/samueltorres/boxe/internal/spiffeid"
	"github.com/samueltorres/boxe/internal/tlsconfig"
)

// componentCred writes a component credential bundle (key, then leaf) signed
// by ca for service account sa on node, as boxe-podcert would issue it, and
// returns its path.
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
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.RootCertificate, &key.PublicKey, ca.SigningKey)
	if err != nil {
		t.Fatal(err)
	}
	return writeBundle(t, dir, sa, key, der)
}

func writeBundle(t *testing.T, dir, name string, key *ecdsa.PrivateKey, der []byte) string {
	t.Helper()
	k, _ := x509.MarshalPKCS8PrivateKey(key)
	b := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: k})
	b = append(b, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	p := filepath.Join(dir, name+".pem")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestOverMTLS runs the service as cmd/boxe-identity does, over real mTLS
// with component certificates: boxe-node gets a certificate, another
// component is refused by check 1, and a client without a trusted
// certificate fails the handshake (UNAVAILABLE from its own stack).
func TestOverMTLS(t *testing.T) {
	dir := t.TempDir()
	compCA, err := localca.GenerateCA("component-test", localca.KeyTypeECDSAP256, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(bundle, []byte((&localca.Pool{CAs: []*localca.CA{compCA}}).TrustBundlePEM()), 0o600); err != nil {
		t.Fatal(err)
	}
	serverSrc, err := tlsconfig.NewSource(componentCred(t, dir, compCA, "boxe-identity", "boxe-control-plane"), bundle)
	if err != nil {
		t.Fatal(err)
	}

	f := newFixture(t, []runtime.Object{directPod()}, []runtime.Object{sandbox(direct, "0b5e7c3a-9d2f-4a1b-8c6e-3f4a5b6c7d08")})
	authz := tlsconfig.AuthorizeMatch(func(id spiffeid.ID) bool { return id.TrustDomain == td })
	gs := grpc.NewServer(grpc.Creds(credentials.NewTLS(serverSrc.ServerConfig(authz))))
	identityv1.RegisterIdentityServiceServer(gs, f.srv)
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = gs.Serve(lis) }()
	t.Cleanup(gs.Stop)

	call := func(t *testing.T, cfg *tls.Config) (*identityv1.MintSandboxCertificateResponse, *identityv1.MintSandboxCertificateRequest, error) {
		t.Helper()
		conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(credentials.NewTLS(cfg)))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close() }()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		req := &identityv1.MintSandboxCertificateRequest{
			PodNamespace: ns, PodName: direct, PodUid: "4e1f2a3b-5c6d-4e7f-8a9b-0c1d2e3f4a05",
			CertificateSigningRequest: csrFor(t, p256(t), nil),
		}
		resp, err := identityv1.NewIdentityServiceClient(conn).MintSandboxCertificate(ctx, req)
		return resp, req, err
	}
	// Clients accept the server only as boxe-identity.
	serverID := tlsconfig.AuthorizeIDs(spiffeid.MustComponent(td, installN, "boxe-identity"))
	client := func(t *testing.T, sa string) *tls.Config {
		src, err := tlsconfig.NewSource(componentCred(t, dir, compCA, sa, myNode), bundle)
		if err != nil {
			t.Fatal(err)
		}
		return src.ClientConfig(serverID)
	}

	t.Run("boxe-node", func(t *testing.T) {
		resp, _, err := call(t, client(t, "boxe-node"))
		if err != nil {
			t.Fatal(err)
		}
		if resp.Identity.SpiffeId != "spiffe://boxe.local/ns/research/direct/build-7" {
			t.Fatalf("identity %v", resp.Identity)
		}
	})
	t.Run("another component", func(t *testing.T) {
		_, req, err := call(t, client(t, "boxe-egress"))
		assertRefused(t, err, codes.PermissionDenied, identityv1.FailureReason_CALLER_NOT_NODE_AGENT, req)
	})
	t.Run("Sandbox Tokens over mTLS", func(t *testing.T) {
		running := directPod()
		running.Status.Phase = corev1.PodRunning
		if err := f.pods.Tracker().Update(corev1.SchemeGroupVersion.WithResource("pods"), running, ns); err != nil {
			t.Fatal(err)
		}
		if err := f.srv.EnableTokens(testIssuer, newTokenKeys(t, tokenKey(t, 0))); err != nil {
			t.Fatal(err)
		}
		mintToken := func(t *testing.T, sa string) (*identityv1.MintSandboxTokenResponse, *identityv1.MintSandboxTokenRequest, error) {
			conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(credentials.NewTLS(client(t, sa))))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = conn.Close() }()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			req := tokenRequest(func(r *identityv1.MintSandboxTokenRequest) { r.SandboxName, r.SandboxUid = direct, directUID })
			resp, err := identityv1.NewIdentityServiceClient(conn).MintSandboxToken(ctx, req)
			return resp, req, err
		}
		for _, sa := range []string{"boxe-egress", "boxe-credprovider-aws"} {
			resp, _, err := mintToken(t, sa)
			if err != nil || resp.Identity.SpiffeId != "spiffe://boxe.local/ns/research/direct/build-7" {
				t.Fatalf("%s: %v %v", sa, resp, err)
			}
		}
		for _, sa := range []string{"boxe-node", "boxe-controller"} {
			_, req, err := mintToken(t, sa)
			assertTokenRefused(t, err, codes.PermissionDenied, identityv1.FailureReason_CALLER_NOT_TOKEN_MINTER, req)
		}
	})
	t.Run("no client certificate", func(t *testing.T) {
		_, _, err := call(t, &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true}) //nolint:gosec // test
		if status.Code(err) != codes.Unavailable {
			t.Fatalf("got %v, want UNAVAILABLE", err)
		}
	})
	t.Run("certificate from another CA", func(t *testing.T) {
		otherCA, _ := localca.GenerateCA("other", localca.KeyTypeECDSAP256, time.Hour)
		src, err := tlsconfig.NewSource(componentCred(t, t.TempDir(), otherCA, "boxe-node", myNode), bundle)
		if err != nil {
			t.Fatal(err)
		}
		_, _, err = call(t, src.ClientConfig(serverID))
		if status.Code(err) != codes.Unavailable {
			t.Fatalf("got %v, want UNAVAILABLE", err)
		}
	})
}
