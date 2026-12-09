// Command client is the caller for the Sandbox Token end-to-end test
// (test/e2e/sandboxtoken_test.go). It stands in for boxe-egress or the aws
// Credential Provider:
//
//	client serve   block until terminated, so the test can exec into the pod
//	client call    call MintSandboxToken once with the pod's component
//	               certificate, then validate the token with
//	               github.com/coreos/go-oidc given only the issuer URL (the
//	               component root from the published
//	               boxe.dev/component-identity bundle is the only root
//	               trusted: it issues the issuer's certificate), and
//	               print one JSON line. The token itself is never printed.
//	               With --sts-endpoint, it also
//	               fetches the issuer's discovery document and JWKS directly
//	               and records their statuses, and presents the token to
//	               STS AssumeRoleWithWebIdentity as minted, with its
//	               signature altered, and re-signed by a foreign key under
//	               the same kid (exchange.go). Only outcomes are printed,
//	               never the token or any credential.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"

	identityv1 "github.com/boxeai/boxe/api/proto/boxe/identity/v1"
	"github.com/boxeai/boxe/internal/spiffeid"
	"github.com/boxeai/boxe/internal/tlsconfig"
)

type result struct {
	OK       bool              `json:"ok"`
	Code     string            `json:"code"`
	Reason   string            `json:"reason,omitempty"`
	Domain   string            `json:"domain,omitempty"`
	Metadata map[string]string `json:"metadata,omitempty"`
	Details  int               `json:"details"`
	Message  string            `json:"message,omitempty"`

	SPIFFEID   string `json:"spiffe_id,omitempty"`
	SandboxUID string `json:"sandbox_uid,omitempty"`
	KeyID      string `json:"kid,omitempty"`

	// From the token, after go-oidc validated it.
	OIDCVerified bool            `json:"oidc_verified"`
	OIDCError    string          `json:"oidc_error,omitempty"`
	Header       map[string]any  `json:"header,omitempty"`
	Claims       json.RawMessage `json:"claims,omitempty"`
	Lifetime     int64           `json:"lifetime,omitempty"`

	// With --sts-endpoint only.
	Documents *documents          `json:"documents,omitempty"`
	Exchanges map[string]exchange `json:"exchanges,omitempty"`
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: client serve|call [flags]")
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
	certFile := fs.String("cert-file", "/var/run/boxe-id/tls.crt", "component certificate chain PEM")
	keyFile := fs.String("key-file", "/var/run/boxe-id/tls.key", "component private key PEM")
	trust := fs.String("trust-bundle", "/var/run/boxe-id/ca.pem", "component trust bundle")
	issuerCA := fs.String("issuer-ca", "/var/run/boxe-id/issuer-ca.pem", "the root the issuer's serving certificate chains to (the boxe.dev/component-identity bundle)")
	issuer := fs.String("issuer", "https://boxe-identity-issuer.boxe-system.svc", "issuer URL")
	td := fs.String("trust-domain", "boxe.local", "trust domain")
	namespace := fs.String("namespace", "", "")
	name := fs.String("sandbox-name", "", "")
	uid := fs.String("sandbox-uid", "", "")
	audience := fs.String("audience", "sts.amazonaws.com", "")
	expiration := fs.Int64("expiration", 900, "seconds")
	stsEndpoint := fs.String("sts-endpoint", "", "if set, check the issuer documents and present the token to STS here")
	stsCA := fs.String("sts-ca", "", "CA bundle for --sts-endpoint")
	roleARN := fs.String("role-arn", "", "role for AssumeRoleWithWebIdentity")
	session := fs.String("session-name", "", "RoleSessionName for AssumeRoleWithWebIdentity")
	_ = fs.Parse(args)

	src, err := tlsconfig.NewSource(*certFile, *keyFile, *trust)
	if err != nil {
		return nil, err
	}
	serverID := spiffeid.MustComponent(*td, "boxe-system", "boxe-identity")
	conn, err := grpc.NewClient(*addr, grpc.WithTransportCredentials(credentials.NewTLS(src.ClientConfig(tlsconfig.AuthorizeIDs(serverID)))))
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	resp, err := identityv1.NewIdentityServiceClient(conn).MintSandboxToken(ctx, &identityv1.MintSandboxTokenRequest{
		Namespace: *namespace, SandboxName: *name, SandboxUid: *uid, Audience: *audience, ExpirationSeconds: *expiration,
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
	r.SPIFFEID, r.SandboxUID, r.KeyID = resp.Identity.SpiffeId, resp.Identity.SandboxUid, resp.KeyId
	if verr := validate(ctx, r, resp.Token, *issuer, *issuerCA, *audience); verr != nil {
		r.OIDCError = verr.Error()
	} else {
		r.OIDCVerified = true
	}
	if *stsEndpoint != "" {
		if err := exchanges(ctx, r, resp.Token, *issuer, *issuerCA, *stsEndpoint, *stsCA, *roleARN, *session); err != nil {
			return nil, err
		}
	}
	return r, nil
}

// validate is a relying party that knows only the issuer URL and the
// issuer's serving CA: go-oidc fetches the discovery document and the JWKS.
func validate(ctx context.Context, r *result, token, issuer, caPath, audience string) error {
	pemBytes, err := os.ReadFile(caPath)
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pemBytes) {
		return errors.New("no roots in the issuer CA bundle")
	}
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}}
	ctx = oidc.ClientContext(ctx, client)
	provider, err := oidc.NewProvider(ctx, issuer)
	if err != nil {
		return err
	}
	idt, err := provider.Verifier(&oidc.Config{ClientID: audience, SupportedSigningAlgs: []string{oidc.RS256}}).Verify(ctx, token)
	if err != nil {
		return err
	}
	var claims json.RawMessage
	if err := idt.Claims(&claims); err != nil {
		return err
	}
	r.Claims = claims
	r.Lifetime = int64(idt.Expiry.Sub(idt.IssuedAt) / time.Second)
	hb, err := base64.RawURLEncoding.DecodeString(strings.Split(token, ".")[0])
	if err != nil {
		return err
	}
	return json.Unmarshal(hb, &r.Header)
}
