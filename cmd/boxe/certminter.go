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
	"time"

	secretv3 "github.com/envoyproxy/go-control-plane/envoy/service/secret/v3"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	"github.com/boxeai/boxe/internal/certminter"
	"github.com/boxeai/boxe/internal/installsettings"
	"github.com/boxeai/boxe/internal/localca"
	"github.com/boxeai/boxe/internal/spiffeid"
	"github.com/boxeai/boxe/internal/tlsconfig"
	"github.com/boxeai/boxe/internal/version"
)

const (
	// mitmCADir is where the chart mounts the MITM CA intermediate's
	// kubernetes.io/tls Secret (tls.crt, tls.key, ca.crt).
	mitmCADir = "/var/run/boxe-egress/mitm-ca"
	// mitmCAReload is how often the intermediate's files are re-read.
	mitmCAReload = 30 * time.Second

	// A Sandbox whose policy has a wildcard https rule chooses the names
	// leaves are minted for, so new names are bounded: without a bound one
	// Guest grows the minter's cache and Envoy's secrets without limit.
	// Leaves live 15 minutes, so the rate alone allows 90,000 names and the
	// cap is the binding bound under a flood; renewals are never limited.
	maxLeaves    = 50000
	newNameRate  = 100 // a second
	newNameBurst = 1000
)

// runCertminter serves delta SDS MITM leaf certificates to the Envoy in the
// same pod over mTLS with the component certificate, the peer required to be
// boxe-egress. The MITM CA intermediate is read from its Secret mounted as
// files, so the running pod needs no Secret or ClusterTrustBundle API access.
func runCertminter(ctx context.Context, args []string, log *slog.Logger) error {
	fs := flag.NewFlagSet("certminter", flag.ExitOnError)
	trustDomain := fs.String("trust-domain", "boxe.local", "SPIFFE trust domain")
	listen := fs.String("listen", "127.0.0.1:9002", "delta SDS listen address")
	healthListen := fs.String("health-listen", ":8082", "plain HTTP /readyz and /metrics listen address")
	certFile := fs.String("cert-file", "/var/run/boxe-id/tls.crt", "component certificate chain PEM")
	keyFile := fs.String("key-file", "/var/run/boxe-id/tls.key", "component private key PEM")
	trust := fs.String("trust-bundle", "/var/run/boxe-id/ca.pem", "component identity trust bundle")
	_ = fs.Parse(args)
	self, err := spiffeid.Component(*trustDomain, installsettings.Namespace, "boxe-egress")
	if err != nil {
		return err
	}
	ca := &localca.DirSource{Dir: mitmCADir}
	if err := ca.Reload(); err != nil {
		return fmt.Errorf("loading the MITM CA intermediate: %w", err)
	}
	go ca.Every(ctx, mitmCAReload, log)
	src, err := tlsconfig.NewSource(*certFile, *keyFile, *trust, tlsconfig.WithOnRotate(func(leaf *x509.Certificate) {
		id, _ := spiffeid.FromCertificate(leaf)
		log.Info("component certificate loaded", "id", id.String(), "serial", leaf.SerialNumber.Text(16))
	}))
	if err != nil {
		return fmt.Errorf("loading component certificate: %w", err)
	}
	go src.Watch(ctx)
	gs := grpc.NewServer(grpc.Creds(credentials.NewTLS(src.ServerConfig(tlsconfig.AuthorizeIDs(self)))))
	reg := prometheus.NewRegistry()
	metrics := certminter.NewMetrics(reg, "boxe_egress_certs")
	metrics.SetLimits(maxLeaves, newNameRate)
	minter := &certminter.Minter{CA: ca, MaxLeaves: maxLeaves, NewNameRate: newNameRate, NewNameBurst: newNameBurst, Metrics: metrics}
	secretv3.RegisterSecretDiscoveryServiceServer(gs, &certminter.SDS{Minter: minter, Log: log})
	lis, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{}))
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		if c := ca.Current(); c == nil || !time.Now().Before(c.NotAfter()) {
			http.Error(w, "MITM CA not loaded or expired", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ok\n"))
	})
	health := &http.Server{Addr: *healthListen, ReadHeaderTimeout: 5 * time.Second, Handler: mux}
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
