// Command boxe-identity is the identity service: MintSandboxCertificate, to
// docs/contracts/identity-service.md. It issues Sandbox Certificates
// (docs/contracts/sandbox-certificate.md) from its own Sandbox CA to boxe-node,
// for the Sandboxes on boxe-node's own node, and publishes the Sandbox CA as
// ClusterTrustBundle boxe.dev:sandbox-identity:primary.
//
// Subcommands:
//
//	boxe-identity init   create the Sandbox CA pool Secret if it does not
//	                     exist; never touches an existing one. Run once at
//	                     install (the manifest runs it as a Job).
//	boxe-identity run    serve gRPC with mTLS on the component certificate.
//	                     The CA pool is read from the Secret through an
//	                     informer, so a rotated pool is used without a restart;
//	                     until a valid pool is loaded every request is refused
//	                     with UNAVAILABLE / DEPENDENCY_UNAVAILABLE.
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
	"k8s.io/client-go/metadata"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"

	identityv1 "github.com/samueltorres/boxe/api/proto/boxe/identity/v1"
	"github.com/samueltorres/boxe/internal/identity"
	"github.com/samueltorres/boxe/internal/localca"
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
	case "init":
		err = runInit(ctx, os.Args[2:])
	case "run":
		err = runServer(ctx, os.Args[2:])
	case "version":
		fmt.Println(version.Version)
	default:
		usage()
	}
	if err != nil {
		slog.Error("boxe-identity failed", "command", os.Args[1], "err", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: boxe-identity init|run|version [flags]")
	os.Exit(2)
}

type common struct {
	kubeconfig string
	namespace  string
	secret     string
}

func (c *common) register(fs *flag.FlagSet) {
	ns := os.Getenv("POD_NAMESPACE")
	if ns == "" {
		ns = "boxe-system"
	}
	fs.StringVar(&c.kubeconfig, "kubeconfig", "", "kubeconfig file; empty means in-cluster")
	fs.StringVar(&c.namespace, "namespace", ns, "install namespace: of the CA pool Secret and of boxe-node's SPIFFE ID")
	fs.StringVar(&c.secret, "ca-secret", "boxe-identity-ca", "name of the Sandbox CA pool Secret")
}

func (c *common) config() (*rest.Config, error) {
	if c.kubeconfig == "" {
		return rest.InClusterConfig()
	}
	return clientcmd.BuildConfigFromFlags("", c.kubeconfig)
}

func runInit(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	var c common
	c.register(fs)
	validity := fs.Duration("ca-validity", 5*365*24*time.Hour, "validity of a newly generated root")
	_ = fs.Parse(args)

	cfg, err := c.config()
	if err != nil {
		return err
	}
	cs, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return err
	}
	caID := "sandbox-identity-" + time.Now().UTC().Format("20060102")
	pool, created, err := localca.EnsureSecret(ctx, cs, c.namespace, c.secret, caID, *validity)
	if err != nil {
		return err
	}
	active, _ := pool.Active()
	slog.Info("Sandbox CA pool Secret ready", "secret", c.namespace+"/"+c.secret, "created", created,
		"active", active.ID, "rootNotAfter", active.RootCertificate.NotAfter.UTC().Format(time.RFC3339), "cas", len(pool.CAs))
	return nil
}

func runServer(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	var c common
	c.register(fs)
	trustDomain := fs.String("trust-domain", "boxe.local", "SPIFFE trust domain")
	listen := fs.String("listen", ":9443", "gRPC listen address")
	healthListen := fs.String("health-listen", ":8081", "plain HTTP /readyz listen address")
	cred := fs.String("credential-bundle", "/var/run/boxe-id/credentialbundle.pem", "podCertificate credential bundle")
	trust := fs.String("trust-bundle", "/var/run/boxe-id/ca.pem", "component identity ClusterTrustBundle projection")
	bundleResync := fs.Duration("bundle-resync", 5*time.Minute, "how often the ClusterTrustBundle is reconciled without a pool change")
	_ = fs.Parse(args)
	if err := spiffeid.ValidateTrustDomain(*trustDomain); err != nil {
		return err
	}

	cfg, err := c.config()
	if err != nil {
		return err
	}
	cs, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return err
	}
	mc, err := metadata.NewForConfig(cfg)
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

	pools := localca.NewSecretWatcher(cs, c.namespace, c.secret)
	go pools.Run(ctx)
	go identity.RunTrustBundle(ctx, cs, pools, *bundleResync)

	srv, err := identity.NewServer(*trustDomain, c.namespace, cs, mc, pools)
	if err != nil {
		return err
	}
	// The handshake admits any component of the trust domain whose
	// certificate chains to the component bundle; MintSandboxCertificate
	// itself refuses every caller but boxe-node with PERMISSION_DENIED /
	// CALLER_NOT_NODE_AGENT (check 1), as the contract asks.
	authz := tlsconfig.AuthorizeMatch(func(id spiffeid.ID) bool { return id.TrustDomain == *trustDomain })
	gs := grpc.NewServer(
		grpc.Creds(credentials.NewTLS(src.ServerConfig(authz))),
		grpc.MaxRecvMsgSize(64<<10),
		grpc.ConnectionTimeout(10*time.Second),
	)
	identityv1.RegisterIdentityServiceServer(gs, srv)

	lis, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	health := &http.Server{Addr: *healthListen, ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/readyz" {
			http.NotFound(w, r)
			return
		}
		if pools.Current() == nil {
			http.Error(w, "Sandbox CA not loaded", http.StatusServiceUnavailable)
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

	slog.Info("boxe-identity serving", "version", version.Version, "listen", *listen, "secret", c.namespace+"/"+c.secret, "trust_domain", *trustDomain)
	return gs.Serve(lis)
}
