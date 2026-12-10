package main

import (
	"context"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	credproviderv1 "github.com/boxeai/boxe/api/proto/boxe/credprovider/v1"
	identityv1 "github.com/boxeai/boxe/api/proto/boxe/identity/v1"
	"github.com/boxeai/boxe/internal/credprovider"
	"github.com/boxeai/boxe/internal/spiffeid"
	"github.com/boxeai/boxe/internal/tlsconfig"
	"github.com/boxeai/boxe/internal/version"
)

// runCredproviderAWS serves the AWS Credential Provider (aws.boxe.dev):
// FetchAWSCredentials for boxe-secret://aws.boxe.dev/role/<role ARN> over
// mTLS gRPC to the Egress Gateway. Credentials and tokens are never logged.
func runCredproviderAWS(ctx context.Context, args []string, log *slog.Logger) error {
	fs := flag.NewFlagSet("credprovider-aws", flag.ExitOnError)
	ns := os.Getenv("POD_NAMESPACE")
	if ns == "" {
		ns = "boxe-system"
	}
	namespace := fs.String("namespace", ns, "install namespace: of the Egress Gateway's and boxe-identity's SPIFFE IDs")
	trustDomain := fs.String("trust-domain", "boxe.local", "SPIFFE trust domain")
	listen := fs.String("listen", ":9443", "gRPC listen address")
	healthListen := fs.String("health-listen", ":8081", "plain HTTP /readyz listen address")
	certFile := fs.String("cert-file", "/var/run/boxe-id/tls.crt", "component certificate chain PEM")
	keyFile := fs.String("key-file", "/var/run/boxe-id/tls.key", "component private key PEM")
	trust := fs.String("trust-bundle", "/var/run/boxe-id/ca.pem", "component identity ClusterTrustBundle projection")
	identityAddr := fs.String("identity-addr", "", "boxe-identity gRPC address; default boxe-identity.<namespace>.svc:9443")
	stsEndpoint := fs.String("sts-endpoint", "https://sts.amazonaws.com", "STS endpoint (https), for example a regional endpoint or a simulator")
	stsCA := fs.String("sts-ca-file", "", "PEM roots for the STS endpoint, replacing the system roots; empty means the system roots")
	stsDuration := fs.Duration("sts-duration", time.Hour, "DurationSeconds asked of AssumeRoleWithWebIdentity (15m to 12h; STS refuses more than the role's maximum session duration)")
	tokenLifetime := fs.Duration("token-lifetime", 10*time.Minute, "Sandbox Token lifetime (5m to 60m); it only has to outlive the STS call")
	refreshBefore := fs.Duration("refresh-before", 5*time.Minute, "fetch new role credentials once cached ones have less than this left")
	_ = fs.Parse(args)
	if err := spiffeid.ValidateTrustDomain(*trustDomain); err != nil {
		return err
	}
	if *identityAddr == "" {
		*identityAddr = "boxe-identity." + *namespace + ".svc:9443"
	}

	src, err := tlsconfig.NewSource(*certFile, *keyFile, *trust, tlsconfig.WithOnRotate(func(leaf *x509.Certificate) {
		id, _ := spiffeid.FromCertificate(leaf)
		log.Info("component certificate loaded", "id", id.String(), "serial", leaf.SerialNumber.Text(16),
			"not_after", leaf.NotAfter.UTC().Format(time.RFC3339))
	}))
	if err != nil {
		return fmt.Errorf("loading component certificate: %w", err)
	}
	go src.Watch(ctx)
	identityID, err := spiffeid.Component(*trustDomain, *namespace, "boxe-identity")
	if err != nil {
		return err
	}
	idConn, err := grpc.NewClient(*identityAddr,
		grpc.WithTransportCredentials(credentials.NewTLS(src.ClientConfig(tlsconfig.AuthorizeIDs(identityID)))))
	if err != nil {
		return err
	}
	defer func() { _ = idConn.Close() }()
	sts, err := credprovider.NewSTSClient(*stsEndpoint, *stsCA, *stsDuration)
	if err != nil {
		return err
	}
	srv, err := credprovider.NewAWSServer(*trustDomain, *namespace, identityv1.NewIdentityServiceClient(idConn), sts,
		credprovider.AWSConfig{TokenLifetime: *tokenLifetime, RefreshBefore: *refreshBefore}, log)
	if err != nil {
		return err
	}
	gw, _ := credprovider.GatewayID(*trustDomain, *namespace)

	gs := grpc.NewServer(
		grpc.Creds(credentials.NewTLS(src.ServerConfig(credprovider.HandshakeAuthorizer(*trustDomain)))),
		grpc.MaxRecvMsgSize(16<<10),
		grpc.ConnectionTimeout(10*time.Second),
	)
	credproviderv1.RegisterCredentialProviderServiceServer(gs, srv)

	lis, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	health := &http.Server{Addr: *healthListen, ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/readyz" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte("ok\n"))
	})}
	go func() {
		if err := health.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("health server", "err", err)
		}
	}()
	go func() {
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				srv.Sweep()
			}
		}
	}()
	go func() {
		<-ctx.Done()
		_ = health.Close()
		gs.GracefulStop()
	}()

	log.Info("boxe-credprovider-aws serving", "version", version.Version, "listen", *listen,
		"trust_domain", *trustDomain, "caller", gw.String(), "identity", *identityAddr,
		"sts_endpoint", *stsEndpoint, "sts_ca_file", *stsCA, "sts_duration", stsDuration.String())
	return gs.Serve(lis)
}
