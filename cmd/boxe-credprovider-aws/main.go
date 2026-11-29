// Command boxe-credprovider-aws is the AWS Credential Provider:
// FetchAWSCredentials, to docs/contracts/credential-provider.md. It serves
// the Egress Gateway, and nobody else, AWS credentials for one Sandbox:
//
//   - for an aws_role reference, it mints a Sandbox Token (audience
//     sts.amazonaws.com) from boxe-identity and exchanges it with STS
//     AssumeRoleWithWebIdentity, the Sandbox name as the session name. The
//     role's trust policy decides which Sandboxes may assume it. Credentials
//     are cached in memory per (Sandbox UID, role ARN) and refreshed before
//     they expire;
//
//   - for an aws_static_key reference, it reads AWS_ACCESS_KEY_ID and
//     AWS_SECRET_ACCESS_KEY from a Secret labelled boxe.dev/credential=true
//     in the Sandbox's own namespace, afresh on every call.
//
//     boxe-credprovider-aws run      serve gRPC with mTLS on the component certificate
//     boxe-credprovider-aws version
//
// Credentials and tokens are never logged: only references, identities and
// outcomes.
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
	"os/signal"
	"syscall"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"

	credproviderv1 "github.com/samueltorres/boxe/api/proto/boxe/credprovider/v1"
	identityv1 "github.com/samueltorres/boxe/api/proto/boxe/identity/v1"
	"github.com/samueltorres/boxe/internal/credprovider"
	"github.com/samueltorres/boxe/internal/spiffeid"
	"github.com/samueltorres/boxe/internal/tlsconfig"
	"github.com/samueltorres/boxe/internal/version"
)

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, nil)))
	if len(os.Args) < 2 {
		usage()
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var err error
	switch os.Args[1] {
	case "run":
		err = run(ctx, os.Args[2:])
	case "version":
		fmt.Println(version.Version)
	default:
		usage()
	}
	if err != nil {
		slog.Error("boxe-credprovider-aws failed", "command", os.Args[1], "err", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: boxe-credprovider-aws run|version [flags]")
	os.Exit(2)
}

func run(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	ns := os.Getenv("POD_NAMESPACE")
	if ns == "" {
		ns = "boxe-system"
	}
	kubeconfig := fs.String("kubeconfig", "", "kubeconfig file; empty means in-cluster")
	namespace := fs.String("namespace", ns, "install namespace: of the Egress Gateway's and boxe-identity's SPIFFE IDs")
	trustDomain := fs.String("trust-domain", "boxe.local", "SPIFFE trust domain")
	listen := fs.String("listen", ":9443", "gRPC listen address")
	healthListen := fs.String("health-listen", ":8081", "plain HTTP /readyz listen address")
	cred := fs.String("credential-bundle", "/var/run/boxe-id/credentialbundle.pem", "podCertificate credential bundle")
	trust := fs.String("trust-bundle", "/var/run/boxe-id/ca.pem", "component identity ClusterTrustBundle projection")
	identityAddr := fs.String("identity-addr", "", "boxe-identity gRPC address; default boxe-identity.<namespace>.svc:9443")
	stsEndpoint := fs.String("sts-endpoint", "https://sts.amazonaws.com", "STS endpoint (https), for example a regional endpoint or a simulator")
	stsCA := fs.String("sts-ca-file", "", "PEM roots for the STS endpoint, replacing the system roots; empty means the system roots")
	stsDuration := fs.Duration("sts-duration", time.Hour, "DurationSeconds asked of AssumeRoleWithWebIdentity (15m to 12h; the role's maximum session duration caps it)")
	tokenLifetime := fs.Duration("token-lifetime", 10*time.Minute, "Sandbox Token lifetime (5m to 60m); it only has to outlive the STS call")
	refreshBefore := fs.Duration("refresh-before", 5*time.Minute, "fetch new role credentials once cached ones have less than this left")
	_ = fs.Parse(args)
	if err := spiffeid.ValidateTrustDomain(*trustDomain); err != nil {
		return err
	}
	if *identityAddr == "" {
		*identityAddr = "boxe-identity." + *namespace + ".svc:9443"
	}

	var cfg *rest.Config
	var err error
	if *kubeconfig == "" {
		cfg, err = rest.InClusterConfig()
	} else {
		cfg, err = clientcmd.BuildConfigFromFlags("", *kubeconfig)
	}
	if err != nil {
		return err
	}
	cs, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return err
	}
	src, err := tlsconfig.NewSource(*cred, *trust, tlsconfig.WithOnRotate(func(leaf *x509.Certificate) {
		id, _ := spiffeid.FromCertificate(leaf)
		slog.Info("component certificate loaded", "id", id.String(), "serial", leaf.SerialNumber.Text(16),
			"not_after", leaf.NotAfter.UTC().Format(time.RFC3339))
	}))
	if err != nil {
		return fmt.Errorf("loading component certificate: %w", err)
	}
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
	srv, err := credprovider.NewAWSServer(*trustDomain, *namespace, cs, identityv1.NewIdentityServiceClient(idConn), sts,
		credprovider.AWSConfig{TokenLifetime: *tokenLifetime, RefreshBefore: *refreshBefore}, slog.Default())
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
			slog.Error("health server", "err", err)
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

	slog.Info("boxe-credprovider-aws serving", "version", version.Version, "listen", *listen,
		"trust_domain", *trustDomain, "caller", gw.String(), "identity", *identityAddr,
		"sts_endpoint", *stsEndpoint, "sts_ca_file", *stsCA, "sts_duration", stsDuration.String())
	return gs.Serve(lis)
}
