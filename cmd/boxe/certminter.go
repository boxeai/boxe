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

	secretv3 "github.com/envoyproxy/go-control-plane/envoy/service/secret/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	"github.com/boxeai/boxe/internal/certminter"
	"github.com/boxeai/boxe/internal/localca"
	"github.com/boxeai/boxe/internal/spiffeid"
	"github.com/boxeai/boxe/internal/tlsconfig"
	"github.com/boxeai/boxe/internal/version"
)

// runCertminter serves delta SDS MITM leaf certificates to the Envoy in the
// same pod over mTLS with the component certificate, the peer required to be
// boxe-egress. The MITM CA intermediate is read from its Secret mounted as
// files, so the running pod needs no Secret or ClusterTrustBundle API access.
func runCertminter(ctx context.Context, args []string, log *slog.Logger) error {
	fs := flag.NewFlagSet("certminter", flag.ExitOnError)
	ns := os.Getenv("POD_NAMESPACE")
	if ns == "" {
		ns = "boxe-system"
	}
	trustDomain := fs.String("trust-domain", "boxe.local", "SPIFFE trust domain")
	installNS := fs.String("namespace", ns, "install namespace, part of boxe-egress's SPIFFE ID")
	listen := fs.String("listen", "127.0.0.1:9002", "delta SDS listen address")
	healthListen := fs.String("health-listen", ":8082", "plain HTTP /readyz listen address")
	caDir := fs.String("ca-dir", "/var/run/boxe-egress/mitm-ca", "the MITM CA intermediate's kubernetes.io/tls Secret, mounted (tls.crt, tls.key, ca.crt)")
	reload := fs.Duration("ca-reload", 30*time.Second, "how often the intermediate's files are re-read")
	certFile := fs.String("cert-file", "/var/run/boxe-id/tls.crt", "component certificate chain PEM")
	keyFile := fs.String("key-file", "/var/run/boxe-id/tls.key", "component private key PEM")
	trust := fs.String("trust-bundle", "/var/run/boxe-id/ca.pem", "component identity trust bundle")
	_ = fs.Parse(args)
	self, err := spiffeid.Component(*trustDomain, *installNS, "boxe-egress")
	if err != nil {
		return err
	}
	ca := &localca.DirSource{Dir: *caDir}
	if err := ca.Reload(); err != nil {
		return fmt.Errorf("loading the MITM CA intermediate: %w", err)
	}
	go ca.Every(ctx, *reload, log)
	src, err := tlsconfig.NewSource(*certFile, *keyFile, *trust, tlsconfig.WithOnRotate(func(leaf *x509.Certificate) {
		id, _ := spiffeid.FromCertificate(leaf)
		log.Info("component certificate loaded", "id", id.String(), "serial", leaf.SerialNumber.Text(16))
	}))
	if err != nil {
		return fmt.Errorf("loading component certificate: %w", err)
	}
	go src.Watch(ctx)
	gs := grpc.NewServer(grpc.Creds(credentials.NewTLS(src.ServerConfig(tlsconfig.AuthorizeIDs(self)))))
	secretv3.RegisterSecretDiscoveryServiceServer(gs, &certminter.SDS{Minter: &certminter.Minter{CA: ca}, Log: log})
	lis, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	health := &http.Server{Addr: *healthListen, ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/readyz" {
			http.NotFound(w, r)
			return
		}
		if c := ca.Current(); c == nil || !time.Now().Before(c.NotAfter()) {
			http.Error(w, "MITM CA not loaded or expired", http.StatusServiceUnavailable)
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
		gs.Stop()
	}()
	log.Info("boxe-certminter serving", "version", version.Version, "listen", *listen, "peer", self.String())
	return gs.Serve(lis)
}
