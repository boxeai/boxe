package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"net"
	"net/http"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"k8s.io/client-go/kubernetes"

	credproviderv1 "github.com/boxeai/boxe/api/proto/boxe/credprovider/v1"
	"github.com/boxeai/boxe/internal/credprovider"
	"github.com/boxeai/boxe/internal/installsettings"
	"github.com/boxeai/boxe/internal/spiffeid"
	"github.com/boxeai/boxe/internal/version"
)

// runCredproviderK8s serves the Kubernetes Secrets Credential Provider
// (k8s.boxe.ai): FetchSecret and FetchAWSCredentials for static keys over
// mTLS gRPC to the Egress Gateway under the namespace policy.
func runCredproviderK8s(ctx context.Context, args []string, log *slog.Logger) error {
	fs := flag.NewFlagSet("credprovider-k8s", flag.ExitOnError)
	kubeconfig := fs.String("kubeconfig", "", "kubeconfig file; empty means in-cluster")
	trustDomain := fs.String("trust-domain", "boxe.local", "SPIFFE trust domain")
	listen := fs.String("listen", ":9443", "gRPC listen address")
	healthListen := fs.String("health-listen", ":8081", "plain HTTP /readyz listen address")
	certFile := fs.String("cert-file", "/var/run/boxe-id/tls.crt", "component certificate chain PEM")
	keyFile := fs.String("key-file", "/var/run/boxe-id/tls.key", "component private key PEM")
	trust := fs.String("trust-bundle", "/var/run/boxe-id/ca.pem", "component identity ClusterTrustBundle projection")
	policyConfigMap := fs.String("namespace-policy-configmap", credprovider.NamespacePolicyConfigMap,
		"the namespace policy ConfigMap in "+installsettings.Namespace+" (key "+credprovider.NamespacePolicyKey+"), watched live; missing or invalid grants nothing")
	_ = fs.Parse(args)
	if err := spiffeid.ValidateTrustDomain(*trustDomain); err != nil {
		return err
	}

	cfg, err := kubeConfig(*kubeconfig)
	if err != nil {
		return err
	}
	cs, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return err
	}
	src, err := componentCertificate(ctx, log, *certFile, *keyFile, *trust)
	if err != nil {
		return err
	}
	// Start default-deny; the ConfigMap informer publishes grants as soon as
	// it syncs and on every edit or deletion without restarting the provider.
	srv, err := credprovider.NewK8sServer(*trustDomain, installsettings.Namespace, cs, credprovider.EmptyNamespacePolicy(), log)
	if err != nil {
		return err
	}
	policyWatcher := credprovider.NewNamespacePolicyWatcher(cs, installsettings.Namespace, *policyConfigMap, log, srv.SetPolicy)
	go policyWatcher.Run(ctx)
	gw, _ := credprovider.GatewayID(*trustDomain, installsettings.Namespace)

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
		if !policyWatcher.HasSynced() {
			http.Error(w, "namespace policy watch not synced", http.StatusServiceUnavailable)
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
