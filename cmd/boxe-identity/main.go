// Command boxe-identity is the identity service: MintSandboxCertificate, to
// docs/dev/contracts/identity-service.md, and MintSandboxToken with its OIDC
// issuer, to docs/dev/contracts/sandbox-token.md. It issues Sandbox Certificates
// (docs/dev/contracts/sandbox-certificate.md) from its own Sandbox CA to boxe-node,
// for the Sandboxes on boxe-node's own node, and publishes the Sandbox CA as
// ClusterTrustBundle boxe.dev:sandbox-identity:primary. It signs Sandbox
// Tokens (RS256) for boxe-egress and boxe-credprovider-aws, and serves the
// discovery document and JWKS over HTTPS on a separate port, with a serving
// certificate from its own issuer serving CA, published as ClusterTrustBundle
// boxe.dev:token-issuer:primary.
//
// Subcommands:
//
//	boxe-identity init   create the Sandbox CA pool, token key pool and
//	                     issuer serving CA pool Secrets if they do not exist;
//	                     never touches an existing one. Run once at install
//	                     (the manifest runs it as a Job).
//	boxe-identity run    serve gRPC with mTLS on the component certificate,
//	                     and the issuer over HTTPS. Every pool is read from
//	                     its Secret through an informer, so a rotated pool is
//	                     used without a restart; until a valid pool is loaded
//	                     the requests that need it are refused with
//	                     UNAVAILABLE / DEPENDENCY_UNAVAILABLE (the issuer
//	                     answers 503, or fails the handshake without a
//	                     serving CA). /readyz gates on the Sandbox CA
//	                     only; while the token key pool or issuer serving
//	                     CA is unusable an error is logged once a minute and
//	                     boxe_identity_token_ready{component} on
//	                     -metrics-listen is 0.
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
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/metadata"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"

	identityv1 "github.com/samueltorres/boxe/api/proto/boxe/identity/v1"
	"github.com/samueltorres/boxe/internal/decisionlog"
	"github.com/samueltorres/boxe/internal/identity"
	"github.com/samueltorres/boxe/internal/installsettings"
	"github.com/samueltorres/boxe/internal/localca"
	"github.com/samueltorres/boxe/internal/sandboxtoken"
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
	issuerCA    string
}

func (c *common) register(fs *flag.FlagSet) {
	ns := os.Getenv("POD_NAMESPACE")
	if ns == "" {
		ns = "boxe-system"
	}
	fs.StringVar(&c.kubeconfig, "kubeconfig", "", "kubeconfig file; empty means in-cluster")
	fs.StringVar(&c.namespace, "namespace", ns, "install namespace: of the CA pool Secret and of boxe-node's SPIFFE ID")
	fs.StringVar(&c.kubecontext, "context", "", "kubeconfig context; empty means the current one")
	fs.StringVar(&c.secret, "ca-secret", "boxe-identity-ca", "name of the Sandbox CA pool Secret")
	fs.StringVar(&c.tokenSecret, "token-key-secret", "boxe-identity-token-keys", "name of the token signing key pool Secret")
	fs.StringVar(&c.issuerCA, "issuer-ca-secret", "boxe-identity-issuer-ca", "name of the issuer serving CA pool Secret")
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

	issuerPool, created, err := localca.EnsureSecret(ctx, cs, c.namespace, c.issuerCA, "token-issuer-"+time.Now().UTC().Format("20060102"), *validity)
	if err != nil {
		return err
	}
	active, _ = issuerPool.Active()
	slog.Info("issuer serving CA pool Secret ready", "secret", c.namespace+"/"+c.issuerCA, "created", created,
		"active", active.ID, "rootNotAfter", active.RootCertificate.NotAfter.UTC().Format(time.RFC3339), "cas", len(issuerPool.CAs))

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
	healthInterval := fs.Duration("token-health-interval", 10*time.Second, "how often the token key pool and issuer serving CA are checked for boxe_identity_token_ready and the degraded-state log")
	cred := fs.String("credential-bundle", "/var/run/boxe-id/credentialbundle.pem", "podCertificate credential bundle")
	trust := fs.String("trust-bundle", "/var/run/boxe-id/ca.pem", "component identity ClusterTrustBundle projection")
	bundleResync := fs.Duration("bundle-resync", 5*time.Minute, "how often the ClusterTrustBundles are reconciled without a pool change")
	issuer := fs.String("issuer", "https://boxe-identity-issuer."+c.namespace+".svc", "Sandbox Token issuer URL, https://<host>[:port]: the iss claim, and where the discovery document is served")
	issuerListen := fs.String("issuer-listen", ":8443", "HTTPS listen address of the issuer (discovery document and JWKS)")
	issuerNames := fs.String("issuer-dns-names", "", "comma-separated DNS names of the issuer serving certificate; empty means the issuer's host and boxe-identity-issuer.<namespace>.svc[.cluster.local]")
	// Test only (P5.2): the failure-mode suite needs a Sandbox Certificate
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
	dnsNames, err := servingNames(*issuer, *issuerNames, c.namespace)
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

	pools := localca.NewSecretWatcher(cs, c.namespace, c.secret)
	go pools.Run(ctx)
	go identity.RunTrustBundle(ctx, cs, pools, *bundleResync)

	issuerPools := localca.NewSecretWatcher(cs, c.namespace, c.issuerCA)
	go issuerPools.Run(ctx)
	go identity.RunIssuerTrustBundle(ctx, cs, issuerPools, *bundleResync)
	tokenKeys := sandboxtoken.NewSecretWatcher(cs, c.namespace, c.tokenSecret)
	go tokenKeys.Run(ctx)

	// The token side does not gate /readyz (D33); its degraded state is an
	// error log line, at most once a minute per component, and gauge
	// boxe_identity_token_ready{component="key_pool|issuer_ca"}.
	reg := prometheus.NewRegistry()
	reg.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	tokenHealth, err := identity.NewTokenHealth(tokenKeys, issuerPools, reg, slog.Default())
	if err != nil {
		return err
	}
	go tokenHealth.Run(ctx, *healthInterval)
	decisionlog.Serve(ctx, *metricsListen, reg, slog.Default())

	srv, err := identity.NewServer(*trustDomain, c.namespace, cs, mc, pools, allowedRC)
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
	servingCerts, err := identity.NewServingCertificates(issuerPools, dnsNames)
	if err != nil {
		return err
	}
	issuerHandler, err := identity.IssuerHandler(*issuer, tokenKeys)
	if err != nil {
		return err
	}
	issuerSrv := &http.Server{
		Addr: *issuerListen, Handler: issuerHandler, TLSConfig: identity.IssuerTLSConfig(servingCerts),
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
		_ = issuerSrv.Close()
		gs.GracefulStop()
	}()

	slog.Info("boxe-identity serving", "version", version.Version, "listen", *listen, "secret", c.namespace+"/"+c.secret, "trust_domain", *trustDomain,
		"issuer", *issuer, "issuer_listen", *issuerListen, "issuer_dns_names", dnsNames, "metrics_listen", *metricsListen, "sandbox_runtime_classes", allowedRC)
	return gs.Serve(lis)
}

// servingNames returns the issuer serving certificate's DNS names: the flag's
// list, or by default the issuer's host and the in-cluster names of the
// boxe-identity-issuer Service.
func servingNames(issuer, flagValue, namespace string) ([]string, error) {
	var names []string
	if flagValue != "" {
		names = strings.Split(flagValue, ",")
	} else {
		u, err := url.Parse(issuer)
		if err != nil {
			return nil, err
		}
		names = []string{u.Hostname(), "boxe-identity-issuer." + namespace + ".svc", "boxe-identity-issuer." + namespace + ".svc.cluster.local"}
	}
	var out []string
	for _, n := range names {
		n = strings.TrimSpace(n)
		if len(validation.IsDNS1123Subdomain(n)) != 0 {
			return nil, fmt.Errorf("issuer DNS name %q is not a DNS name", n)
		}
		if !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	return out, nil
}
