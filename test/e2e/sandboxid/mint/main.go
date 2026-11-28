// Command mint is the client for the identity service end-to-end test
// (test/e2e/sandboxid_test.go). It stands in for boxe-node's Tunnel:
//
//	mint serve   block until terminated, so the test can exec into the pod
//	mint call    generate a P-256 key and CSR, call MintSandboxCertificate
//	             once with the pod's component certificate, and print one JSON
//	             line: the status code and ErrorInfo reason on refusal, or on
//	             success the identity, after checking the leaf as boxe-node
//	             does (its key, its identity) and verifying it with
//	             sandboxcert.Verify against the published Sandbox trust bundle.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"

	identityv1 "github.com/samueltorres/boxe/api/proto/boxe/identity/v1"
	"github.com/samueltorres/boxe/internal/sandboxcert"
	"github.com/samueltorres/boxe/internal/spiffeid"
	"github.com/samueltorres/boxe/internal/tlsconfig"
)

type result struct {
	OK          bool              `json:"ok"`
	Code        string            `json:"code"`
	Reason      string            `json:"reason,omitempty"`
	Domain      string            `json:"domain,omitempty"`
	Metadata    map[string]string `json:"metadata,omitempty"`
	Details     int               `json:"details"`
	Message     string            `json:"message,omitempty"`
	SPIFFEID    string            `json:"spiffe_id,omitempty"`
	PodUID      string            `json:"pod_uid,omitempty"`
	SandboxUID  string            `json:"sandbox_uid,omitempty"`
	ClaimName   string            `json:"claim_name,omitempty"`
	ClaimUID    string            `json:"claim_uid,omitempty"`
	NotBefore   string            `json:"not_before,omitempty"`
	NotAfter    string            `json:"not_after,omitempty"`
	ChainLength int               `json:"chain_length,omitempty"`
	Verified    bool              `json:"verified"`
	VerifyError string            `json:"verify_error,omitempty"`
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: mint serve|call [flags]")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "serve":
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		<-ctx.Done()
	case "call":
		r, err := call(os.Args[2:])
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		_ = json.NewEncoder(os.Stdout).Encode(r)
	default:
		os.Exit(2)
	}
}

func call(args []string) (*result, error) {
	fs := flag.NewFlagSet("call", flag.ExitOnError)
	addr := fs.String("addr", "boxe-identity.boxe-system.svc:9443", "identity service address")
	cred := fs.String("credential-bundle", "/var/run/boxe-id/credentialbundle.pem", "component credential bundle")
	trust := fs.String("trust-bundle", "/var/run/boxe-id/ca.pem", "component trust bundle")
	sandboxTrust := fs.String("sandbox-trust-bundle", "/var/run/boxe-id/sandbox-ca.pem", "Sandbox identity trust bundle")
	td := fs.String("trust-domain", "boxe.local", "trust domain")
	podNS := fs.String("pod-namespace", "", "")
	podName := fs.String("pod-name", "", "")
	podUID := fs.String("pod-uid", "", "")
	_ = fs.Parse(args)

	src, err := tlsconfig.NewSource(*cred, *trust)
	if err != nil {
		return nil, err
	}
	serverID := spiffeid.MustComponent(*td, "boxe-system", "boxe-identity")
	conn, err := grpc.NewClient(*addr, grpc.WithTransportCredentials(credentials.NewTLS(src.ClientConfig(tlsconfig.AuthorizeIDs(serverID)))))
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	resp, err := identityv1.NewIdentityServiceClient(conn).MintSandboxCertificate(ctx, &identityv1.MintSandboxCertificateRequest{
		PodNamespace: *podNS, PodName: *podName, PodUid: *podUID, CertificateSigningRequest: csr,
	})
	st := status.Convert(err)
	r := &result{OK: err == nil, Code: st.Code().String(), Details: len(st.Details())}
	if err != nil {
		r.Message = st.Message()
		for _, d := range st.Details() {
			if info, ok := d.(*errdetails.ErrorInfo); ok {
				r.Reason, r.Domain, r.Metadata = info.Reason, info.Domain, info.Metadata
			}
		}
		return r, nil
	}
	id := resp.Identity
	r.SPIFFEID, r.PodUID, r.SandboxUID, r.ClaimName, r.ClaimUID = id.SpiffeId, id.PodUid, id.SandboxUid, id.ClaimName, id.ClaimUid
	r.NotBefore = resp.NotBefore.AsTime().Format(time.RFC3339)
	r.NotAfter = resp.NotAfter.AsTime().Format(time.RFC3339)
	r.ChainLength = len(resp.CertificateChain)
	if verr := verify(resp, key, *sandboxTrust, *td); verr != nil {
		r.VerifyError = verr.Error()
	} else {
		r.Verified = true
	}
	return r, nil
}

// verify does what boxe-node does before using a certificate, plus the
// gateway's verifier rules against the published trust bundle.
func verify(resp *identityv1.MintSandboxCertificateResponse, key *ecdsa.PrivateKey, bundlePath, td string) error {
	pemBytes, err := os.ReadFile(bundlePath)
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pemBytes) {
		return errors.New("no roots in the Sandbox trust bundle")
	}
	var chain []*x509.Certificate
	for _, der := range resp.CertificateChain {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return err
		}
		chain = append(chain, c)
	}
	if len(chain) == 0 {
		return errors.New("empty chain")
	}
	if !key.PublicKey.Equal(chain[0].PublicKey) {
		return errors.New("leaf key is not ours")
	}
	v, err := sandboxcert.Verify(chain, roots, td, time.Now())
	if err != nil {
		return err
	}
	id := resp.Identity
	if v.SPIFFEID.String() != id.SpiffeId || v.Identity.Namespace != id.Namespace || v.Identity.SandboxName != id.SandboxName ||
		v.Identity.SandboxUID != id.SandboxUid || v.Identity.PodUID != id.PodUid || v.Identity.ClaimName != id.ClaimName || v.Identity.ClaimUID != id.ClaimUid {
		return fmt.Errorf("response identity %v differs from the certificate's %+v", id, v)
	}
	return nil
}
