// Command boxe-credprovider-k8s is the Kubernetes Secrets Credential
// Provider, registered as k8s.boxe.dev, to
// docs/dev/contracts/credential-provider.md: FetchSecret serves a key of a
// Secret (boxe-secret://k8s.boxe.dev/<namespace>/<secret>/<key>), and
// FetchAWSCredentials static AWS keys (.../<namespace>/<secret>), to the
// Egress Gateway, only for a Sandbox whose namespace the namespace policy
// grants the Secret's namespace. It is the only component with Secret read
// access on this path.
//
//	boxe-credprovider-k8s run      serve gRPC with mTLS on the component
//	                               certificate. Each call is one direct GET of
//	                               the Secret, so a rotated Secret is served
//	                               on the next call without a restart. The
//	                               namespace policy is read once at start
//	                               (--namespace-policy-file): restart after
//	                               editing it.
//	boxe-credprovider-k8s version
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

	credproviderv1 "github.com/boxeai/boxe/api/proto/boxe/credprovider/v1"
	"github.com/boxeai/boxe/internal/credprovider"
	"github.com/boxeai/boxe/internal/spiffeid"
	"github.com/boxeai/boxe/internal/tlsconfig"
	"github.com/boxeai/boxe/internal/version"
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
		slog.Error("boxe-credprovider-k8s failed", "command", os.Args[1], "err", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: boxe-credprovider-k8s run|version [flags]")
	os.Exit(2)
}

func run(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	ns := os.Getenv("POD_NAMESPACE")
	if ns == "" {
		ns = "boxe-system"
	}
	kubeconfig := fs.String("kubeconfig", "", "kubeconfig file; empty means in-cluster")
	namespace := fs.String("namespace", ns, "install namespace: of the Egress Gateway's SPIFFE ID")
	trustDomain := fs.String("trust-domain", "boxe.local", "SPIFFE trust domain")
	listen := fs.String("listen", ":9443", "gRPC listen address")
	healthListen := fs.String("health-listen", ":8081", "plain HTTP /readyz listen address")
	certFile := fs.String("cert-file", "/var/run/boxe-id/tls.crt", "component certificate chain PEM")
	keyFile := fs.String("key-file", "/var/run/boxe-id/tls.key", "component private key PEM")
	trust := fs.String("trust-bundle", "/var/run/boxe-id/ca.pem", "component identity ClusterTrustBundle projection")
	policyFile := fs.String("namespace-policy-file", "/etc/boxe-credprovider-k8s/namespace-policy.yaml",
		"the namespace policy (ConfigMap "+credprovider.NamespacePolicyConfigMap+", key "+credprovider.NamespacePolicyKey+"), read once at start; missing grants nothing")
	_ = fs.Parse(args)
	if err := spiffeid.ValidateTrustDomain(*trustDomain); err != nil {
		return err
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
	src, err := tlsconfig.NewSource(*certFile, *keyFile, *trust, tlsconfig.WithOnRotate(func(leaf *x509.Certificate) {
		id, _ := spiffeid.FromCertificate(leaf)
		slog.Info("component certificate loaded", "id", id.String(), "serial", leaf.SerialNumber.Text(16),
			"not_after", leaf.NotAfter.UTC().Format(time.RFC3339))
	}))
	if err != nil {
		return fmt.Errorf("loading component certificate: %w", err)
	}
	// Read once, as Agent Substrate's provider does: an edit applies after
	// a restart. A policy that does not parse stops the provider (fail
	// closed); a missing one grants nothing (default deny).
	policy, err := credprovider.LoadNamespacePolicy(*policyFile)
	if err != nil {
		return err
	}
	slog.Info("namespace policy loaded", "file", *policyFile, "grants", policy.Grants())
	srv, err := credprovider.NewK8sServer(*trustDomain, *namespace, cs, policy, slog.Default())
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
		<-ctx.Done()
		_ = health.Close()
		gs.GracefulStop()
	}()

	slog.Info("boxe-credprovider-k8s serving", "version", version.Version, "listen", *listen,
		"trust_domain", *trustDomain, "caller", gw.String())
	return gs.Serve(lis)
}
