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
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"

	credproviderv1 "github.com/boxeai/boxe/api/proto/boxe/credprovider/v1"
	"github.com/boxeai/boxe/internal/credprovider"
	"github.com/boxeai/boxe/internal/spiffeid"
	"github.com/boxeai/boxe/internal/tlsconfig"
	"github.com/boxeai/boxe/internal/version"
)

// runCredproviderK8s serves the Kubernetes Secrets Credential Provider
// (k8s.boxe.dev): FetchSecret and FetchAWSCredentials for static keys over
// mTLS gRPC to the Egress Gateway under the namespace policy.
func runCredproviderK8s(ctx context.Context, args []string, log *slog.Logger) error {
	fs := flag.NewFlagSet("credprovider-k8s", flag.ExitOnError)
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
		log.Info("component certificate loaded", "id", id.String(), "serial", leaf.SerialNumber.Text(16),
			"not_after", leaf.NotAfter.UTC().Format(time.RFC3339))
	}))
	if err != nil {
		return fmt.Errorf("loading component certificate: %w", err)
	}
	go src.Watch(ctx)
	// Read once, as Agent Substrate's provider does: an edit applies after
	// a restart. A policy that does not parse stops the provider (fail
	// closed); a missing one grants nothing (default deny).
	policy, err := credprovider.LoadNamespacePolicy(*policyFile)
	if err != nil {
		return err
	}
	log.Info("namespace policy loaded", "file", *policyFile, "grants", policy.Grants())
	srv, err := credprovider.NewK8sServer(*trustDomain, *namespace, cs, policy, log)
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
		<-ctx.Done()
		_ = health.Close()
		gs.GracefulStop()
	}()

	log.Info("boxe-credprovider-k8s serving", "version", version.Version, "listen", *listen,
		"trust_domain", *trustDomain, "caller", gw.String())
	return gs.Serve(lis)
}
