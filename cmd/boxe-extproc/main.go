// Command boxe-extproc is the Egress Gateway's front-end and decision service
// in each boxe-egress pod. It serves:
//
//   - Front-end (:8443, TLS 1.3 + HTTP/2 with component certificate): accepts
//     HTTP/2 CONNECT and POST /dns-query from Sandbox boxe-forwarder sidecars,
//     authenticating each Sandbox's projected serviceAccountToken (audience
//     boxe-egress) via TokenReview against live Kubernetes state (pod UID,
//     source IP, RuntimeClass, non-system namespace, Claimed binding, API
//     freshness). Serves DNS in-process via internal/dnsrelay, tracks active
//     CONNECT streams per podUID for immediate policy-narrowing cancellation,
//     and forwards authenticated CONNECT streams over loopback mTLS to Envoy
//     (127.0.0.1:8444).
//   - gRPC (127.0.0.1:9001, mTLS with component certificate):
//   - ext_proc: decides each inner HTTP request on Envoy's inspected and
//     cleartext legs and applies credential effects (replaceHeaders,
//     sandboxJwt, resignAwsSigV4);
//   - LDS: pushes Envoy's internal listener mitm_listener with every live
//     policy's server-name matcher table.
//
// Beside both servers it follows Envoy's connection log (emptyDir) to emit
// connection-stage decision events and serves Prometheus metrics on :9091.
// Decision events go to stdout as JSON lines; other logs go to stderr.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
	"time"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	lds "github.com/envoyproxy/go-control-plane/envoy/service/listener/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/metadata"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"

	credproviderv1 "github.com/boxeai/boxe/api/proto/boxe/credprovider/v1"
	identityv1 "github.com/boxeai/boxe/api/proto/boxe/identity/v1"
	"github.com/boxeai/boxe/api/v1alpha1"
	"github.com/boxeai/boxe/internal/credprovider"
	"github.com/boxeai/boxe/internal/decisionlog"
	"github.com/boxeai/boxe/internal/dnsrelay"
	"github.com/boxeai/boxe/internal/egress"
	"github.com/boxeai/boxe/internal/gatewayfresh"
	"github.com/boxeai/boxe/internal/h2conn"
	"github.com/boxeai/boxe/internal/installsettings"
	"github.com/boxeai/boxe/internal/spiffeid"
	"github.com/boxeai/boxe/internal/tlsconfig"
	"github.com/boxeai/boxe/internal/version"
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
	runtimeClasses := fs.String("sandbox-runtime-classes", "", "the install's sandboxRuntimeClasses (comma-separated, required)")
	listen := fs.String("listen", "127.0.0.1:9001", "gRPC listen address (ext_proc, LDS)")
	frontendListen := fs.String("frontend-listen", ":8443", "TLS 1.3 + HTTP/2 front-end listen address for Sandbox forwarders")
	envoyAddr := fs.String("envoy-addr", "127.0.0.1:8444", "loopback Envoy egress listener address")
	dnsUpstreams := fs.String("dns-upstreams", "", "comma-separated IPv4[:port] DNS upstreams (empty: read /etc/resolv.conf)")
	healthListen := fs.String("health-listen", ":8081", "plain HTTP /readyz listen address")
	metricsListen := fs.String("metrics-listen", ":9091", "plain HTTP /metrics listen address (empty: none)")
	connLog := fs.String("connection-log", "/var/run/boxe-egress/connlog/connections.log", "Envoy's connection log to follow (empty: none)")
	eventRate := fs.Float64("event-rate", 100, "decision events per second each Sandbox may write before they are suppressed into summaries (0: no limit)")
	eventBurst := fs.Int("event-burst", 1000, "decision events a Sandbox may write at once")
	summaryEvery := fs.Duration("event-summary-interval", 10*time.Second, "how often suppressed events are summarised")
	certFile := fs.String("cert-file", "/var/run/boxe-id/tls.crt", "component certificate chain PEM")
	keyFile := fs.String("key-file", "/var/run/boxe-id/tls.key", "component private key PEM")
	trust := fs.String("trust-bundle", "/var/run/boxe-id/ca.pem", "component identity trust bundle")
	instance := fs.String("instance", os.Getenv("POD_NAME"), "this pod's name, for decision events")
	recent := fs.Duration("recent-tables", 15*time.Minute, "how long a handed-out policy table stays in Envoy without a live Sandbox using it")
	credTimeout := fs.Duration("credential-timeout", egress.CredentialTimeout, "deadline of one FetchSecret call; at most the inner ext_proc's message_timeout ("+egress.InnerExtprocTimeout.String()+") less "+egress.CredentialMargin.String())
	credProviders := fs.String("credential-providers", "", `the Credential Providers to call, as the install setting credentialProviders: a JSON object or array of {"enabled", "name", "address", "serviceAccount"}; {"enabled":false} selects none`)
	awsTimeout := fs.Duration("aws-credential-timeout", egress.AWSCredentialTimeout, "deadline of one FetchAWSCredentials call; above the aws provider's own "+credprovider.AWSFetchBound.String()+" bound and at most the inner ext_proc's message_timeout less "+egress.CredentialMargin.String())
	bodyLimit := fs.Int("sigv4-body-limit", egress.DefaultSigV4BodyLimit, "largest request body buffered to sign a SigV4 request without a payload hash header (bytes); larger ones get 413")
	identityAddr := fs.String("identity-addr", "boxe-identity."+ns+".svc:9443", "address of boxe-identity, which mints the Sandbox Tokens of sandboxJwt rules (empty: none, and every such request is refused with 503)")
	tokenTimeout := fs.Duration("token-timeout", egress.CredentialTimeout, "deadline of one MintSandboxToken call; at most the inner ext_proc's message_timeout less "+egress.CredentialMargin.String())
	freshFlags := gatewayfresh.Register(fs)
	_ = fs.Parse(args)
	if err := egress.CheckCredentialTimeout(*tokenTimeout); err != nil {
		return fmt.Errorf("--token-timeout: %w", err)
	}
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
	allowedRC, err := installsettings.ParseRuntimeClasses(*runtimeClasses)
	if err != nil {
		return fmt.Errorf("--sandbox-runtime-classes: %w", err)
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

	upstreams, err := loadDNSUpstreams(*dnsUpstreams)
	if err != nil {
		return err
	}
	log.Info("dns relay upstreams", "upstreams", upstreams)

	var cfg *rest.Config
	if *kubeconfig == "" {
		cfg, err = rest.InClusterConfig()
	} else {
		cfg, err = clientcmd.BuildConfigFromFlags("", *kubeconfig)
	}
	if err != nil {
		return err
	}
	kc, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return err
	}
	src, err := tlsconfig.NewSource(*certFile, *keyFile, *trust, tlsconfig.WithOnRotate(func(leaf *x509.Certificate) {
		id, _ := spiffeid.FromCertificate(leaf)
		log.Info("component certificate loaded", "id", id.String(), "serial", leaf.SerialNumber.Text(16),
			"not_after", leaf.NotAfter.UTC().Format(time.RFC3339))
	}))
	if err != nil {
		return fmt.Errorf("loading component certificate: %w", err)
	}

	tables := &egress.Tables{Log: log, Recent: *recent, Retain: 24 * time.Hour, BodyLimit: uint32(*bodyLimit)}
	reg := decisionlog.NewRegistry()
	fresh, err := freshFlags.New(nil, "boxe-egress", reg, log.With("component", "freshness"))
	if err != nil {
		return err
	}
	tracker := &egress.StreamTracker{
		TrustDomain: *trustDomain,
		Metrics:     egress.NewNarrowingMetrics(reg),
		Log:         log.With("component", "narrowing"),
	}
	poke := make(chan struct{}, 1)
	watcher, err := egress.NewWatcher(cfg, *trustDomain, log, func() {
		select {
		case poke <- struct{}{}:
		default:
		}
		tracker.Changed()
	}, egress.WithFreshness(fresh))
	if err != nil {
		return err
	}
	tracker.Cluster = watcher
	tracker.Policies = watcher
	defer tracker.Close()

	mc, err := metadata.NewForConfig(cfg)
	if err != nil {
		return err
	}
	go fresh.Run(ctx, gatewayfresh.CRDHeartbeat(mc, v1alpha1.EgressPolicyCRDName))
	watcher.Run(ctx)
	go egress.RunLive(ctx, watcher, tables, poke, 200*time.Millisecond)
	go tables.Run(ctx, time.Minute)

	egressMetrics := decisionlog.NewMetrics(reg, "egress-gateway")
	events := &egress.Events{W: os.Stdout, Instance: *instance, Metrics: egressMetrics}
	dnsEvents := &dnsrelay.Events{W: os.Stdout, Instance: *instance, Metrics: egressMetrics.ForComponent(reg, "dns-relay")}
	if *eventRate > 0 {
		events.Limiter = &decisionlog.Limiter{Rate: *eventRate, Burst: *eventBurst, MaxKeys: 65536}
		dnsEvents.Limiter = &decisionlog.Limiter{Rate: *eventRate, Burst: *eventBurst, MaxKeys: 65536}
	}
	go events.Run(ctx, *summaryEvery)
	go dnsEvents.Run(ctx, *summaryEvery)
	decisionlog.Serve(ctx, *metricsListen, reg, log)

	if *connLog != "" {
		cl := &egress.ConnLog{Path: *connLog, Tables: tables, Events: events, Log: log, Metrics: egress.NewConnLogMetrics(reg)}
		go func() {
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
				log.Error("connection log", "err", err)
				os.Exit(1)
			}
		}()
	}

	gs := grpc.NewServer(
		grpc.Creds(credentials.NewTLS(src.ServerConfig(tlsconfig.AuthorizeIDs(self)))),
		grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{MinTime: 5 * time.Second, PermitWithoutStream: true}),
		grpc.MaxRecvMsgSize(*bodyLimit+1<<20),
	)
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
		log.Info("token minter", "address", *identityAddr, "peer", identityID.String(), "timeout", tokenTimeout.String())
	} else {
		log.Warn("no token minter: requests that need a Sandbox Token are refused")
	}

	auth := &egress.Authenticator{
		TrustDomain:           *trustDomain,
		AllowedRuntimeClasses: allowedRC,
		Reviewer:              &egress.KubeTokenReviewer{Client: kc},
		Cluster:               watcher,
		Policies:              watcher,
	}
	dns := dnsrelay.New(dnsrelay.Config{
		Upstreams: upstreams,
		Policies:  watcher,
		Events:    dnsEvents,
		Log:       log.With("component", "dns-relay"),
	})

	extprocv3.RegisterExternalProcessorServer(gs, &egress.Server{
		Auth:   auth,
		Tables: tables, Events: events, Log: log,
		Credentials: creds, CredentialMetrics: egress.NewCredentialMetrics(reg),
		AWSCache: &egress.AWSCache{}, SigV4BodyLimit: *bodyLimit,
		Tokens: tokens,
	})
	lds.RegisterListenerDiscoveryServiceServer(gs, &egress.LDS{Tables: tables, Log: log})

	lis, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}

	var feLn net.Listener
	var fe *egress.Frontend
	if *frontendListen != "" {
		feLn, err = net.Listen("tcp", *frontendListen)
		if err != nil {
			return fmt.Errorf("frontend listen %s: %w", *frontendListen, err)
		}
		feTLS := &tls.Config{
			MinVersion: tls.VersionTLS13,
			MaxVersion: tls.VersionTLS13,
			NextProtos: []string{h2conn.ALPN},
			GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
				return src.Certificate(), nil
			},
		}
		fe, err = egress.NewFrontend(egress.FrontendConfig{
			ListenAddr: *frontendListen,
			ServerTLS:  feTLS,
			EnvoyAddr:  *envoyAddr,
			EnvoyTLS:   src.ClientConfig(tlsconfig.AuthorizeIDs(self)),
			Auth:       auth,
			Tables:     tables,
			DNS:        dns,
			Events:     events,
			Tracker:    tracker,
			Log:        log.With("component", "frontend"),
		})
		if err != nil {
			return err
		}
		go func() {
			if err := fe.Serve(ctx, feLn); err != nil {
				log.Error("frontend server", "err", err)
			}
		}()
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
		gs.Stop()
	}()
	log.Info("boxe-extproc serving", "version", version.Version, "listen", *listen, "frontend_listen", *frontendListen,
		"envoy_addr", *envoyAddr, "trust_domain", *trustDomain, "peer", self.String(), "sandbox_runtime_classes", allowedRC)
	return gs.Serve(lis)
}

func loadDNSUpstreams(flagVal string) ([]netip.AddrPort, error) {
	if flagVal != "" {
		return dnsrelay.ParseUpstreams(flagVal)
	}
	f, err := os.Open("/etc/resolv.conf")
	if err != nil {
		return nil, fmt.Errorf("reading /etc/resolv.conf: %w", err)
	}
	defer f.Close()
	ups := dnsrelay.ResolvConfUpstreams(f)
	if len(ups) == 0 {
		return nil, errors.New("no IPv4 nameservers found in /etc/resolv.conf")
	}
	return ups, nil
}
