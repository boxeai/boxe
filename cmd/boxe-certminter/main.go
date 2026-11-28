// Command boxe-certminter holds the Egress Gateway's MITM CA and mints the
// leaf certificates Envoy presents to the Guest on inspected connections: one
// per server name, 15 minutes, served over delta SDS (internal/certminter).
//
// Subcommands:
//
//	boxe-certminter init   create the MITM CA pool Secret if it does not
//	                       exist (never touching an existing one), and
//	                       publish its roots as ClusterTrustBundle
//	                       boxe.dev:egress-mitm:primary, signer
//	                       boxe.dev/egress-mitm, for the Guests' trust
//	                       bundle (P1.10). Run as a Job at install and after a
//	                       hand rotation of the pool.
//	boxe-certminter run    serve delta SDS to the Envoy in the same pod, mTLS
//	                       with the component certificate, the peer required
//	                       to be boxe-egress. The pool is read from the Secret
//	                       mounted as a file, so the running pod needs no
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
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/samueltorres/boxe/internal/certminter"
	"github.com/samueltorres/boxe/internal/localca"
	"github.com/samueltorres/boxe/internal/spiffeid"
	"github.com/samueltorres/boxe/internal/tlsconfig"
	"github.com/samueltorres/boxe/internal/version"
)

// The MITM CA's trust bundle: signer name and ClusterTrustBundle name.
const (
	SignerName      = "boxe.dev/egress-mitm"
	TrustBundleName = "boxe.dev:egress-mitm:primary"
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
	case "init":
		err = runInit(ctx, os.Args[2:], log)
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
	fmt.Fprintln(os.Stderr, "usage: boxe-certminter init|run|version [flags]")
	os.Exit(2)
}

func runInit(ctx context.Context, args []string, log *slog.Logger) error {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	kubeconfig := fs.String("kubeconfig", "", "kubeconfig file; empty means in-cluster")
	ns := fs.String("namespace", "boxe-system", "namespace of the MITM CA pool Secret")
	secret := fs.String("ca-secret", "boxe-egress-mitm-ca", "name of the MITM CA pool Secret")
	validity := fs.Duration("ca-validity", 5*365*24*time.Hour, "validity of a newly generated root")
	_ = fs.Parse(args)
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
	caID := "egress-mitm-" + time.Now().UTC().Format("20060102")
	pool, created, err := localca.EnsureSecret(ctx, cs, *ns, *secret, caID, *validity)
	if err != nil {
		return err
	}
	active, _ := pool.Active()
	log.Info("MITM CA pool Secret ready", "secret", *ns+"/"+*secret, "created", created, "active", active.ID,
		"rootNotAfter", active.RootCertificate.NotAfter.UTC().Format(time.RFC3339), "cas", len(pool.CAs))
	if err := localca.EnsureClusterTrustBundle(ctx, cs, TrustBundleName, SignerName,
		map[string]string{"app.kubernetes.io/part-of": "boxe", "boxe.dev/trust-bundle": "egress-mitm"}, pool); err != nil {
		return err
	}
	log.Info("MITM trust bundle published", "clusterTrustBundle", TrustBundleName, "signer", SignerName)
	return nil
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
	poolFile := fs.String("ca-pool", "/var/run/boxe-egress/mitm-ca/pool.json", "MITM CA pool (the Secret's pool.json, mounted)")
	reload := fs.Duration("ca-reload", 30*time.Second, "how often the pool file is re-read")
	cred := fs.String("credential-bundle", "/var/run/boxe-id/credentialbundle.pem", "podCertificate credential bundle")
	trust := fs.String("trust-bundle", "/var/run/boxe-id/ca.pem", "component identity trust bundle")
	_ = fs.Parse(args)
	self, err := spiffeid.Component(*trustDomain, *installNS, "boxe-egress")
	if err != nil {
		return err
	}
	pool := &certminter.FilePool{Path: *poolFile}
	if err := pool.Reload(); err != nil {
		return fmt.Errorf("loading the MITM CA pool: %w", err)
	}
	go func() {
		t := time.NewTicker(*reload)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if err := pool.Reload(); err != nil {
					log.Error("reloading the MITM CA pool; keeping the previous one", "err", err)
				}
			}
		}
	}()
	src, err := tlsconfig.NewSource(*cred, *trust, tlsconfig.WithOnRotate(func(leaf *x509.Certificate) {
		id, _ := spiffeid.FromCertificate(leaf)
		log.Info("component certificate loaded", "id", id.String(), "serial", leaf.SerialNumber.Text(16))
	}))
	if err != nil {
		return fmt.Errorf("loading component certificate: %w", err)
	}
	gs := grpc.NewServer(grpc.Creds(credentials.NewTLS(src.ServerConfig(tlsconfig.AuthorizeIDs(self)))))
	secretv3.RegisterSecretDiscoveryServiceServer(gs, &certminter.SDS{Minter: &certminter.Minter{Pool: pool}, Log: log})
	lis, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	health := &http.Server{Addr: *healthListen, ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/readyz" {
			http.NotFound(w, r)
			return
		}
		if pool.Current() == nil {
			http.Error(w, "MITM CA not loaded", http.StatusServiceUnavailable)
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
