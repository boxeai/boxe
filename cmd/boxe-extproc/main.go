// Command boxe-extproc is the Egress Gateway's decision service, a sidecar of
// Envoy in each boxe-egress pod (docs/dev/contracts/tunnel-to-gateway.md). On one
// gRPC server, mTLS with the component certificate and the peer required to
// be boxe-egress itself, it serves:
//
//   - ext_proc (egress mode): authenticates each CONNECT (tunnel steps 2 to
//     13 against watch caches of Pods, Sandboxes and EgressPolicies) and
//     decides each inner HTTP request on the inspected and cleartext legs,
//     and applies the allowing rule's effects: replaceHeaders writes each
//     header the request carries with a credential fetched, for each
//     request, from the Credential Provider its credentialUri names among
//     those --credential-providers selects (never cached), or a
//     sandboxJwt Sandbox Token minted by boxe-identity (D94; reused until a
//     third of its lifetime is left); resignAwsSigV4 re-signs the request
//     with credentials from the provider its URI names (P3.4, D93; expiring
//     credentials cached until 5 minutes before they expire), buffering the
//     body only for a request without a payload hash header, up to
//     --sigv4-body-limit; sandboxToken attaches a Sandbox Token (P4.6;
//     cached until 2 minutes before it expires) and sends the request to
//     boxe-ingress, within the per-Sandbox limit on new ingress hostnames
//     (D67); any boxe-sandbox-token the Guest sent is removed from every
//     request;
//   - LDS: the internal listener mitm_listener, whose filter_chain_matcher
//     holds every live policy's server-name table (P0.6: stock Envoy picks
//     the chain itself, so the table must be pushed);
//
// Beside the gRPC server it follows Envoy's connection log (a file on the
// pod's emptyDir) and emits the connection-stage decision events Envoy
// decides alone, and serves Prometheus metrics derived from every decision.
//
// Decision events go to stdout as JSON lines (docs/dev/contracts/decision-event.md);
// other logs go to stderr.
//
// The xDS server is in this binary, not its own, because the CONNECT leg
// returns a policy key only once Envoy has acknowledged a listener holding
// that key's table: the decision path and the push path share state.
package main

import (
	"context"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	lds "github.com/envoyproxy/go-control-plane/envoy/service/listener/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
	"k8s.io/client-go/metadata"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"

	credproviderv1 "github.com/samueltorres/boxe/api/proto/boxe/credprovider/v1"
	identityv1 "github.com/samueltorres/boxe/api/proto/boxe/identity/v1"
	"github.com/samueltorres/boxe/api/v1alpha1"
	"github.com/samueltorres/boxe/internal/credprovider"
	"github.com/samueltorres/boxe/internal/decisionlog"
	"github.com/samueltorres/boxe/internal/egress"
	"github.com/samueltorres/boxe/internal/gatewayfresh"
	"github.com/samueltorres/boxe/internal/policy"
	"github.com/samueltorres/boxe/internal/spiffeid"
	"github.com/samueltorres/boxe/internal/tlsconfig"
	"github.com/samueltorres/boxe/internal/version"
)

func main() {
	level := slog.LevelInfo
	if os.Getenv("BOXE_LOG_DEBUG") != "" {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
	slog.SetDefault(log)
	if len(os.Args) < 2 || os.Args[1] != "run" {
		if len(os.Args) == 2 && os.Args[1] == "version" {
			fmt.Println(version.Version)
			return
		}
		fmt.Fprintln(os.Stderr, "usage: boxe-extproc run|version [flags]")
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[2:], log); err != nil {
		log.Error("boxe-extproc failed", "err", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, log *slog.Logger) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	ns := os.Getenv("POD_NAMESPACE")
	if ns == "" {
		ns = "boxe-system"
	}
	kubeconfig := fs.String("kubeconfig", "", "kubeconfig file; empty means in-cluster")
	trustDomain := fs.String("trust-domain", "boxe.local", "SPIFFE trust domain")
	installNS := fs.String("namespace", ns, "install namespace, part of boxe-egress's SPIFFE ID")
	listen := fs.String("listen", "127.0.0.1:9001", "gRPC listen address (ext_proc, LDS)")
	healthListen := fs.String("health-listen", ":8081", "plain HTTP /readyz listen address")
	metricsListen := fs.String("metrics-listen", ":9091", "plain HTTP /metrics listen address (empty: none)")
	connLog := fs.String("connection-log", "/var/run/boxe-egress/connlog/connections.log", "Envoy's connection log to follow (empty: none)")
	eventRate := fs.Float64("event-rate", 100, "decision events per second each Sandbox may write before they are suppressed into summaries (0: no limit)")
	eventBurst := fs.Int("event-burst", 1000, "decision events a Sandbox may write at once")
	summaryEvery := fs.Duration("event-summary-interval", 10*time.Second, "how often suppressed events are summarised")
	cred := fs.String("credential-bundle", "/var/run/boxe-id/credentialbundle.pem", "podCertificate credential bundle")
	trust := fs.String("trust-bundle", "/var/run/boxe-id/ca.pem", "component identity trust bundle")
	instance := fs.String("instance", os.Getenv("POD_NAME"), "this pod's name, for decision events")
	recent := fs.Duration("recent-tables", 15*time.Minute, "how long a handed-out policy table stays in Envoy without a live Sandbox using it")
	credTimeout := fs.Duration("credential-timeout", egress.CredentialTimeout, "deadline of one FetchSecret call; at most the inner ext_proc's message_timeout ("+egress.InnerExtprocTimeout.String()+") less "+egress.CredentialMargin.String())
	credProviders := fs.String("credential-providers", "", `the Credential Providers to call, as the install setting credentialProviders: a JSON object or array of {"enabled", "name", "address", "serviceAccount"}; {"enabled":false} selects none`)
	awsTimeout := fs.Duration("aws-credential-timeout", egress.AWSCredentialTimeout, "deadline of one FetchAWSCredentials call; above the aws provider's own "+credprovider.AWSFetchBound.String()+" bound and at most the inner ext_proc's message_timeout less "+egress.CredentialMargin.String())
	bodyLimit := fs.Int("sigv4-body-limit", egress.DefaultSigV4BodyLimit, "largest request body buffered to sign a SigV4 request without a payload hash header (bytes); larger ones get 413")
	// P4.6: Sandbox to Sandbox. One install setting shared with boxe-ingress
	// (D65): its --ingress-domain and --token-audience.
	ingressDomain := fs.String("ingress-domain", policy.DefaultIngressDomain, "the install's ingress domain (boxe-ingress's --ingress-domain): reserved for sandboxToken rules, and requests to it go to boxe-ingress only")
	ingressAudience := fs.String("ingress-audience", policy.DefaultIngressAudience, "the only audience a sandboxToken rule may name (boxe-ingress's --token-audience)")
	identityAddr := fs.String("identity-addr", "boxe-identity."+ns+".svc:9443", "address of boxe-identity, which mints the Sandbox Tokens of sandboxToken rules (empty: none, and every such request is refused with 503)")
	tokenTimeout := fs.Duration("token-timeout", egress.CredentialTimeout, "deadline of one MintSandboxToken call; at most the inner ext_proc's message_timeout less "+egress.CredentialMargin.String())
	newHostRate := fs.Float64("ingress-new-host-rate", egress.DefaultIngressNewHostRate, "new ingress hostnames per second each Sandbox may open on this replica")
	newHostBurst := fs.Int("ingress-new-host-burst", egress.DefaultIngressNewHostBurst, "new ingress hostnames a Sandbox may open at once on this replica")
	freshFlags := gatewayfresh.Register(fs)
	_ = fs.Parse(args)
	install := policy.Install{IngressDomain: *ingressDomain, IngressAudience: *ingressAudience}
	if err := install.Validate(); err != nil {
		return err
	}
	if err := egress.CheckCredentialTimeout(*tokenTimeout); err != nil {
		return fmt.Errorf("--token-timeout: %w", err)
	}
	if *newHostRate <= 0 || *newHostBurst < 1 {
		return fmt.Errorf("--ingress-new-host-rate %v and --ingress-new-host-burst %d must be positive", *newHostRate, *newHostBurst)
	}
	// The gateway's deadline must fire before Envoy's, so the Guest gets the
	// gateway's 503 with an event (D53); the aws one must also outlast the
	// provider's own bound, so the Guest gets the provider's reason.
	if err := egress.CheckCredentialTimeout(*credTimeout); err != nil {
		return err
	}
	if err := egress.CheckAWSCredentialTimeout(*awsTimeout); err != nil {
		return err
	}
	if *bodyLimit < 1024 || *bodyLimit > 64<<20 {
		return fmt.Errorf("--sigv4-body-limit %d must be 1 KiB to 64 MiB", *bodyLimit)
	}
	if err := spiffeid.ValidateTrustDomain(*trustDomain); err != nil {
		return err
	}
	if *installNS != credprovider.InstallNamespace {
		return fmt.Errorf("--namespace %q: CredentialProviders are pinned to service accounts of %s", *installNS, credprovider.InstallNamespace)
	}
	self, err := spiffeid.Component(*trustDomain, *installNS, "boxe-egress")
	if err != nil {
		return err
	}
	// Fail at startup, not at the first push, if the listener template is bad.
	if _, err := egress.BuildListener(nil); err != nil {
		return err
	}

	var cfg *rest.Config
	if *kubeconfig == "" {
		cfg, err = rest.InClusterConfig()
	} else {
		cfg, err = clientcmd.BuildConfigFromFlags("", *kubeconfig)
	}
	if err != nil {
		return err
	}
	src, err := tlsconfig.NewSource(*cred, *trust, tlsconfig.WithOnRotate(func(leaf *x509.Certificate) {
		id, _ := spiffeid.FromCertificate(leaf)
		log.Info("component certificate loaded", "id", id.String(), "serial", leaf.SerialNumber.Text(16),
			"not_after", leaf.NotAfter.UTC().Format(time.RFC3339))
	}))
	if err != nil {
		return fmt.Errorf("loading component certificate: %w", err)
	}

	// Retain: a compiled policy stays known for a day after its last use,
	// so an inspected connection's event at its close (possibly long after
	// a policy change) still names its rule.
	tables := &egress.Tables{Log: log, Recent: *recent, Retain: 24 * time.Hour, BodyLimit: uint32(*bodyLimit)}
	reg := decisionlog.NewRegistry()
	// The view of the API must be proven fresh (every watch established,
	// a GET of the EgressPolicy CRD answered, within -stale-after), or
	// every CONNECT and inner request is refused (identity_state_unknown,
	// policy_unknown) and the pod is not ready.
	fresh, err := freshFlags.New(nil, "boxe-egress", reg, log.With("component", "freshness"))
	if err != nil {
		return err
	}
	poke := make(chan struct{}, 1)
	watcher, err := egress.NewWatcher(cfg, *trustDomain, log, func() {
		select {
		case poke <- struct{}{}:
		default:
		}
	}, egress.WithFreshness(fresh))
	if err != nil {
		return err
	}
	mc, err := metadata.NewForConfig(cfg)
	if err != nil {
		return err
	}
	go fresh.Run(ctx, gatewayfresh.CRDHeartbeat(mc, v1alpha1.EgressPolicyCRDName))
	watcher.Install = install
	watcher.Run(ctx)
	go egress.RunLive(ctx, watcher, tables, poke, 200*time.Millisecond)
	go tables.Run(ctx, time.Minute)

	events := &egress.Events{W: os.Stdout, Instance: *instance, Metrics: decisionlog.NewMetrics(reg, "egress-gateway")}
	if *eventRate > 0 {
		events.Limiter = &decisionlog.Limiter{Rate: *eventRate, Burst: *eventBurst, MaxKeys: 65536}
	}
	go events.Run(ctx, *summaryEvery)
	decisionlog.Serve(ctx, *metricsListen, reg, log)
	if *connLog != "" {
		cl := &egress.ConnLog{Path: *connLog, Tables: tables, Events: events, Log: log, Metrics: egress.NewConnLogMetrics(reg)}
		go func() {
			// Records are re-decided against the compiled policy their key
			// names: wait until the live Sandboxes' policies are known, so
			// records written while this process was down get their rule.
			for {
				if t, p, ok := watcher.LiveTables(); ok {
					tables.SetLive(t, p)
					break
				}
				select {
				case <-ctx.Done():
					return
				case <-time.After(200 * time.Millisecond):
				}
			}
			if err := cl.Run(ctx); err != nil {
				// Without it connection-stage events stop: fail, and let the
				// kubelet restart this container.
				log.Error("connection log", "err", err)
				os.Exit(1)
			}
		}()
	}
	gs := grpc.NewServer(
		grpc.Creds(credentials.NewTLS(src.ServerConfig(tlsconfig.AuthorizeIDs(self)))),
		grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{MinTime: 5 * time.Second, PermitWithoutStream: true}),
		// A buffered SigV4 body arrives in one ext_proc message.
		grpc.MaxRecvMsgSize(*bodyLimit+1<<20),
	)
	// The Credential Providers --credential-providers selects (the install
	// setting credentialProviders, as Agent Substrate's
	// --credential-provider), fixed until a restart. Each is dialled over
	// mTLS with the component certificate, the server required to be
	// exactly the component SPIFFE ID of its service account in
	// boxe-system. No secret is cached: each injected request is one call.
	// The Sandbox SPIFFE ID, name and UID the gateway sends come only from
	// the tunnel's verified Sandbox Certificate.
	regs, err := credprovider.ParseProviders(*credProviders, *trustDomain)
	if err != nil {
		return err
	}
	providers, closers, err := egress.DialProviders(regs, func(r credprovider.Registration) (credproviderv1.CredentialProviderServiceClient, io.Closer, error) {
		cc, err := grpc.NewClient(r.Address, grpc.WithTransportCredentials(credentials.NewTLS(src.ClientConfig(tlsconfig.AuthorizeIDs(r.SPIFFEID)))))
		if err != nil {
			return nil, nil, err
		}
		return credproviderv1.NewCredentialProviderServiceClient(cc), cc, nil
	}, log)
	if err != nil {
		return err
	}
	defer func() {
		for _, c := range closers {
			_ = c.Close()
		}
	}()
	log.Info("credential timeouts", "timeout", credTimeout.String(), "aws_timeout", awsTimeout.String())
	pc := &egress.ProviderCredentials{Timeout: *credTimeout, AWSTimeout: *awsTimeout, Registry: providers}
	log.Info("sigv4", "body_limit", *bodyLimit)
	creds := egress.Credentials(pc)
	// boxe-identity, pinned to its own SPIFFE ID, for the Sandbox Tokens
	// of sandboxToken rules (boxe-egress is an allowed minter). The Sandbox
	// named in every mint comes only from the tunnel's verified Sandbox
	// Certificate.
	tokens := &egress.Tokens{Timeout: *tokenTimeout}
	if *identityAddr != "" {
		identityID, err := spiffeid.Component(*trustDomain, *installNS, "boxe-identity")
		if err != nil {
			return err
		}
		cc, err := grpc.NewClient(*identityAddr, grpc.WithTransportCredentials(credentials.NewTLS(src.ClientConfig(tlsconfig.AuthorizeIDs(identityID)))))
		if err != nil {
			return fmt.Errorf("identity client: %w", err)
		}
		defer cc.Close()
		tokens.Minter = identityv1.NewIdentityServiceClient(cc)
		log.Info("token minter", "address", *identityAddr, "peer", identityID.String(), "timeout", tokenTimeout.String(),
			"ingress_domain", install.IngressDomain, "audience", install.IngressAudience,
			"new_host_rate", *newHostRate, "new_host_burst", *newHostBurst)
	} else {
		log.Warn("no token minter: requests that need a Sandbox Token are refused")
	}
	extprocv3.RegisterExternalProcessorServer(gs, &egress.Server{
		Auth:   &egress.Authenticator{TrustDomain: *trustDomain, Cluster: watcher, Policies: watcher},
		Tables: tables, Events: events, Log: log,
		Credentials: creds, CredentialMetrics: egress.NewCredentialMetrics(reg),
		AWSCache: &egress.AWSCache{}, SigV4BodyLimit: *bodyLimit,
		Tokens: tokens,
		IngressLimiter: &egress.IngressLimiter{Rate: *newHostRate, Burst: *newHostBurst,
			Metrics: egress.NewIngressLimitMetrics(reg)},
	})
	lds.RegisterListenerDiscoveryServiceServer(gs, &egress.LDS{Tables: tables, Log: log})

	lis, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	health := &http.Server{Addr: *healthListen, ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/readyz" {
			http.NotFound(w, r)
			return
		}
		if err := errors.Join(watcher.Ready(), watcher.PoliciesReady()); err != nil {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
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
		// LDS streams never end on their own; Envoy fails
		// closed while this process is gone.
		gs.Stop()
	}()
	log.Info("boxe-extproc serving", "version", version.Version, "listen", *listen, "trust_domain", *trustDomain, "peer", self.String())
	return gs.Serve(lis)
}
