// Command boxe-certminter holds the Egress Gateway's MITM CA and mints the
// leaf certificates Envoy presents to the Guest on inspected connections: one
// per server name, 15 minutes, served over delta SDS (internal/certminter).
// It signs with the MITM CA's intermediate, which cert-manager issues from
// the MITM root and renews, and serves the chain leaf + intermediate.
// boxe-ca publish publishes the root as ClusterTrustBundle
// boxe.dev:egress-mitm:primary (signer boxe.dev/egress-mitm), which the
// Guests' trust bundle is made from.
//
// Subcommands:
//
//	boxe-certminter run    serve delta SDS to the Envoy in the same pod, mTLS
//	                       with the component certificate, the peer required
//	                       to be boxe-egress. The intermediate is read from its
//	                       Secret mounted as files, so the running pod needs no
//	                       Secret or ClusterTrustBundle API access.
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

	secretv3 "github.com/envoyproxy/go-control-plane/envoy/service/secret/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	"github.com/boxeai/boxe/internal/certminter"
	"github.com/boxeai/boxe/internal/localca"
	"github.com/boxeai/boxe/internal/spiffeid"
	"github.com/boxeai/boxe/internal/tlsconfig"
	"github.com/boxeai/boxe/internal/version"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	slog.SetDefault(log)
	if len(os.Args) < 2 {
		usage()
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var err error
	switch os.Args[1] {
	case "run":
		err = runServer(ctx, os.Args[2:], log)
	case "version":
		fmt.Println(version.Version)
	default:
		usage()
	}
	if err != nil {
		log.Error("boxe-certminter failed", "command", os.Args[1], "err", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: boxe-certminter run|version [flags]")
	os.Exit(2)
}

func runServer(ctx context.Context, args []string, log *slog.Logger) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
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
