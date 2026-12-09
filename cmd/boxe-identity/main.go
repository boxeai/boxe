// Command boxe-identity is the identity service: MintSandboxCertificate, to
// docs/dev/contracts/identity-service.md, and MintSandboxToken with its OIDC
// issuer, to docs/dev/contracts/sandbox-token.md. It issues Sandbox Certificates
// (docs/dev/contracts/sandbox-certificate.md) to boxe-node, for the
// Sandboxes on boxe-node's own node, signed by the Sandbox CA's intermediate
// (cert-manager issues it from the Sandbox root and renews it; boxe-ca
// publish publishes the root as boxe.dev:sandbox-identity:primary). It signs
// Sandbox Tokens (RS256) for boxe-egress and boxe-credprovider-aws, and
// serves the discovery document and JWKS over HTTPS on a separate port with
// a serving certificate cert-manager issues from the component CA's
// intermediate; it holds no CA for it.
//
// Subcommands:
//
//	boxe-identity init   create the token key pool Secret if it does not
//	                     exist; never touches an existing one. Run once at
//	                     install (the chart runs it as a Job).
//	boxe-identity run    serve gRPC with mTLS on the component certificate,
//	                     and the issuer over HTTPS. The Sandbox CA
//	                     intermediate and the token key pool are read from
//	                     their Secrets through informers, and the issuer
//	                     serving certificate from its mounted Secret, so a
//	                     renewal is used without a restart; until each is
//	                     loaded the requests that need it are refused with
//	                     UNAVAILABLE / DEPENDENCY_UNAVAILABLE (the issuer
//	                     answers 503, or fails the handshake without a
//	                     serving certificate). /readyz gates on the Sandbox
//	                     CA only; while the token key pool or the issuer
//	                     serving certificate is unusable an error is logged
//	                     once a minute and boxe_identity_token_ready{component}
//	                     on -metrics-listen is 0.
//	boxe-identity keys list|add|activate|retire
//	                     rotate the token signing keys in their Secret, from
//	                     an operator's kubeconfig (see docs/dev/contracts/sandbox-token.md).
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
	"github.com/boxeai/boxe/internal/localca"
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
	secret      string
	tokenSecret string
}

func (c *common) register(fs *flag.FlagSet) {
	ns := os.Getenv("POD_NAMESPACE")
	if ns == "" {
		ns = "boxe-system"
	}
	fs.StringVar(&c.kubeconfig, "kubeconfig", "", "kubeconfig file; empty means in-cluster")
	fs.StringVar(&c.namespace, "namespace", ns, "install namespace: of the Secrets and of boxe-node's SPIFFE ID")
	fs.StringVar(&c.kubecontext, "context", "", "kubeconfig context; empty means the current one")
	fs.StringVar(&c.secret, "ca-secret", "boxe-sandbox-ca-intermediate", "name of the Sandbox CA intermediate's kubernetes.io/tls Secret")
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
	runtimeClasses := fs.String("sandbox-runtime-classes", "", "the install's sandboxRuntimeClasses (comma-separated, required): a Sandbox pod under any other RuntimeClass is refused a certificate")
	listen := fs.String("listen", ":9443", "gRPC listen address")
	healthListen := fs.String("health-listen", ":8081", "plain HTTP /readyz listen address")
	metricsListen := fs.String("metrics-listen", ":9091", "plain HTTP /metrics listen address (empty: none)")
	healthInterval := fs.Duration("token-health-interval", 10*time.Second, "how often the token key pool and the issuer serving certificate are checked for boxe_identity_token_ready and the degraded-state log")
	cred := fs.String("credential-bundle", "/var/run/boxe-id/credentialbundle.pem", "podCertificate credential bundle")
	trust := fs.String("trust-bundle", "/var/run/boxe-id/ca.pem", "component identity ClusterTrustBundle projection")
	issuer := fs.String("issuer", "https://boxe-identity-issuer."+c.namespace+".svc", "Sandbox Token issuer URL, https://<host>[:port]: the iss claim, and where the discovery document is served")
	issuerListen := fs.String("issuer-listen", ":8443", "HTTPS listen address of the issuer (discovery document and JWKS)")
	issuerTLS := fs.String("issuer-tls-dir", "/var/run/boxe-identity/issuer-tls", "the issuer serving certificate's kubernetes.io/tls Secret, mounted (tls.crt: leaf and intermediate; tls.key); it must name the issuer's host")
	issuerReload := fs.Duration("issuer-tls-reload", 30*time.Second, "how often the issuer serving certificate's files are re-read")
	// Test only: the failure-mode suite needs a Sandbox Certificate
	// to expire while boxe-identity is down. It can only shorten the
	// profile's hour, never lengthen it.
	certLifetime := fs.Duration("sandbox-certificate-lifetime", identity.Lifetime, "lifetime of issued Sandbox Certificates; for tests only, 1m to 60m (the contract's lifetime is 60m)")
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
	src, err := tlsconfig.NewSource(*cred, *trust, tlsconfig.WithOnRotate(func(leaf *x509.Certificate) {
		id, _ := spiffeid.FromCertificate(leaf)
		slog.Info("component certificate loaded", "id", id.String(), "serial", leaf.SerialNumber.Text(16),
			"not_after", leaf.NotAfter.UTC().Format(time.RFC3339))
	}))
	if err != nil {
		return fmt.Errorf("loading component certificate: %w", err)
	}

	cas := localca.NewSecretWatcher(cs, c.namespace, c.secret)
	go cas.Run(ctx)

	servingCert := &identity.ServingCertificate{Dir: *issuerTLS, Host: issuerURL.Hostname()}
	if err := servingCert.Reload(); err != nil {
		slog.Error("issuer serving certificate not loaded; the issuer fails every handshake until it is", "err", err)
	}
	go servingCert.Every(ctx, *issuerReload)
	tokenKeys := sandboxtoken.NewSecretWatcher(cs, c.namespace, c.tokenSecret)
	go tokenKeys.Run(ctx)

	// The token side does not gate /readyz; its degraded state is an
	// error log line, at most once a minute per component, and gauge
	// boxe_identity_token_ready{component="key_pool|issuer_certificate"}.
	reg := prometheus.NewRegistry()
	reg.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	tokenHealth, err := identity.NewTokenHealth(tokenKeys, servingCert, reg, slog.Default())
	if err != nil {
		return err
	}
	go tokenHealth.Run(ctx, *healthInterval)
	decisionlog.Serve(ctx, *metricsListen, reg, slog.Default())

	srv, err := identity.NewServer(*trustDomain, c.namespace, cs, mc, cas, allowedRC)
	if err != nil {
		return err
	}
	if err := srv.SetLifetime(*certLifetime); err != nil {
		return err
	}
	if *certLifetime != identity.Lifetime {
		slog.Warn("Sandbox Certificates are issued with a shortened test lifetime", "lifetime", certLifetime.String())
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
		if ca := cas.Current(); ca == nil || !time.Now().Before(ca.NotAfter()) {
			http.Error(w, "Sandbox CA not loaded or expired", http.StatusServiceUnavailable)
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

	slog.Info("boxe-identity serving", "version", version.Version, "listen", *listen, "secret", c.namespace+"/"+c.secret, "trust_domain", *trustDomain,
		"issuer", *issuer, "issuer_listen", *issuerListen, "issuer_tls_dir", *issuerTLS, "metrics_listen", *metricsListen, "sandbox_runtime_classes", allowedRC)
	return gs.Serve(lis)
}
