// Command boxe-identity is the Sandbox Token identity service and OIDC issuer.
// It signs Sandbox Tokens (RS256) for boxe-egress and boxe-credprovider-aws,
// and serves the OIDC discovery document and JWKS over HTTPS on a separate
// port with a serving certificate cert-manager issues from the component CA's
// intermediate.
//
// Subcommands:
//
//	boxe-identity init   create the token key pool Secret if it does not
//	                     exist; never touches an existing one. Run once at
//	                     install (the chart runs it as a Job).
//	boxe-identity run    serve gRPC with mTLS on the component certificate,
//	                     and the issuer over HTTPS. /readyz gates on the
//	                     token signing key pool being loaded with an active
//	                     key.
//	boxe-identity keys list|add|activate|retire
//	                     rotate the token signing keys in their Secret, from
//	                     an operator's kubeconfig.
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
	"net/url"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/metadata"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"

	identityv1 "github.com/boxeai/boxe/api/proto/boxe/identity/v1"
	"github.com/boxeai/boxe/internal/decisionlog"
	"github.com/boxeai/boxe/internal/identity"
	"github.com/boxeai/boxe/internal/installsettings"
	"github.com/boxeai/boxe/internal/sandboxtoken"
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
	case "init":
		err = runInit(ctx, os.Args[2:])
	case "run":
		err = runServer(ctx, os.Args[2:])
	case "keys":
		err = runKeys(ctx, os.Args[2:])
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
	fmt.Fprintln(os.Stderr, "usage: boxe-identity init|run|keys|version [flags]")
	os.Exit(2)
}

type common struct {
	kubeconfig  string
	kubecontext string
	namespace   string
	tokenSecret string
}

func (c *common) register(fs *flag.FlagSet) {
	ns := os.Getenv("POD_NAMESPACE")
	if ns == "" {
		ns = "boxe-system"
	}
	fs.StringVar(&c.kubeconfig, "kubeconfig", "", "kubeconfig file; empty means in-cluster")
	fs.StringVar(&c.namespace, "namespace", ns, "install namespace")
	fs.StringVar(&c.kubecontext, "context", "", "kubeconfig context; empty means the current one")
	fs.StringVar(&c.tokenSecret, "token-key-secret", "boxe-identity-token-keys", "name of the token signing key pool Secret")
}

func (c *common) config() (*rest.Config, error) {
	if c.kubeconfig == "" && c.kubecontext == "" {
		return rest.InClusterConfig()
	}
	rules := clientcmd.NewDefaultClientConfigLoadingRules()
	rules.ExplicitPath = c.kubeconfig
	return clientcmd.NewNonInteractiveDeferredLoadingClientConfig(rules,
		&clientcmd.ConfigOverrides{CurrentContext: c.kubecontext}).ClientConfig()
}

func runInit(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	var c common
	c.register(fs)
	_ = fs.Parse(args)

	cfg, err := c.config()
	if err != nil {
		return err
	}
	cs, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return err
	}
	keys, created, err := sandboxtoken.EnsureSecret(ctx, cs, c.namespace, c.tokenSecret, sandboxtoken.KeyBits)
	if err != nil {
		return err
	}
	slog.Info("token key pool Secret ready", "secret", c.namespace+"/"+c.tokenSecret, "created", created, "active", keys.Active, "keys", len(keys.Keys))
	return nil
}

func runServer(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	var c common
	c.register(fs)
	trustDomain := fs.String("trust-domain", "boxe.local", "SPIFFE trust domain")
	runtimeClasses := fs.String("sandbox-runtime-classes", "", "the install's sandboxRuntimeClasses (comma-separated, required): a Sandbox pod under any other RuntimeClass is refused a token")
	listen := fs.String("listen", ":9443", "gRPC listen address")
	healthListen := fs.String("health-listen", ":8081", "plain HTTP /readyz listen address")
	metricsListen := fs.String("metrics-listen", ":9091", "plain HTTP /metrics listen address (empty: none)")
	healthInterval := fs.Duration("token-health-interval", 10*time.Second, "how often the token key pool and the issuer serving certificate are checked for boxe_identity_token_ready and the degraded-state log")
	certFile := fs.String("cert-file", "/var/run/boxe-id/tls.crt", "component certificate chain PEM")
	keyFile := fs.String("key-file", "/var/run/boxe-id/tls.key", "component private key PEM")
	trust := fs.String("trust-bundle", "/var/run/boxe-id/ca.pem", "component identity ClusterTrustBundle projection")
	issuer := fs.String("issuer", "https://boxe-identity-issuer."+c.namespace+".svc", "Sandbox Token issuer URL, https://<host>[:port]: the iss claim, and where the discovery document is served")
	issuerListen := fs.String("issuer-listen", ":8443", "HTTPS listen address of the issuer (discovery document and JWKS)")
	issuerTLS := fs.String("issuer-tls-dir", "/var/run/boxe-identity/issuer-tls", "the issuer serving certificate's kubernetes.io/tls Secret, mounted (tls.crt: leaf and intermediate; tls.key); it must name the issuer's host")
	issuerReload := fs.Duration("issuer-tls-reload", 30*time.Second, "how often the issuer serving certificate's files are re-read")
	_ = fs.Parse(args)
	if err := spiffeid.ValidateTrustDomain(*trustDomain); err != nil {
		return err
	}
	if err := sandboxtoken.ValidateIssuer(*issuer); err != nil {
		return err
	}
	allowedRC, err := installsettings.ParseRuntimeClasses(*runtimeClasses)
	if err != nil {
		return fmt.Errorf("--sandbox-runtime-classes: %w", err)
	}
	issuerURL, err := url.Parse(*issuer)
	if err != nil {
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
	src, err := tlsconfig.NewSource(*certFile, *keyFile, *trust, tlsconfig.WithOnRotate(func(leaf *x509.Certificate) {
		id, _ := spiffeid.FromCertificate(leaf)
		slog.Info("component certificate loaded", "id", id.String(), "serial", leaf.SerialNumber.Text(16),
			"not_after", leaf.NotAfter.UTC().Format(time.RFC3339))
	}))
	if err != nil {
		return fmt.Errorf("loading component certificate: %w", err)
	}

	servingCert := &identity.ServingCertificate{Dir: *issuerTLS, Host: issuerURL.Hostname()}
	if err := servingCert.Reload(); err != nil {
		slog.Error("issuer serving certificate not loaded; the issuer fails every handshake until it is", "err", err)
	}
	go servingCert.Every(ctx, *issuerReload)
	tokenKeys := sandboxtoken.NewSecretWatcher(cs, c.namespace, c.tokenSecret)
	go tokenKeys.Run(ctx)

	reg := prometheus.NewRegistry()
	reg.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	tokenHealth, err := identity.NewTokenHealth(tokenKeys, servingCert, reg, slog.Default())
	if err != nil {
		return err
	}
	go tokenHealth.Run(ctx, *healthInterval)
	decisionlog.Serve(ctx, *metricsListen, reg, slog.Default())

	srv, err := identity.NewServer(*trustDomain, c.namespace, cs, mc, allowedRC)
	if err != nil {
		return err
	}
	if err := srv.EnableTokens(*issuer, tokenKeys); err != nil {
		return err
	}
	issuerHandler, err := identity.IssuerHandler(*issuer, tokenKeys)
	if err != nil {
		return err
	}
	issuerSrv := &http.Server{
		Addr: *issuerListen, Handler: issuerHandler, TLSConfig: identity.IssuerTLSConfig(servingCert),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second,
		IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10,
	}
	go func() {
		if err := issuerSrv.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Error("issuer server", "err", err)
		}
	}()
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
		pool := tokenKeys.Current()
		if pool == nil {
			http.Error(w, "token signing key pool not loaded", http.StatusServiceUnavailable)
			return
		}
		if _, err := pool.ActiveKey(); err != nil {
			http.Error(w, "no active token signing key", http.StatusServiceUnavailable)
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
		_ = issuerSrv.Close()
		gs.GracefulStop()
	}()

	slog.Info("boxe-identity serving", "version", version.Version, "listen", *listen, "token_secret", c.namespace+"/"+c.tokenSecret,
		"trust_domain", *trustDomain, "issuer", *issuer, "issuer_listen", *issuerListen, "issuer_tls_dir", *issuerTLS,
		"metrics_listen", *metricsListen, "sandbox_runtime_classes", allowedRC)
	return gs.Serve(lis)
}
