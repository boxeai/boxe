// Command boxe-ingress-extproc is the Ingress Gateway's decision service and
// serving-certificate minter, sidecars of Envoy in each boxe-ingress pod
// (docs/contracts/ingress-gateway.md).
//
// Subcommands:
//
//	init    create the ingress serving CA pool Secret if it does not exist
//	        (never touching an existing one), its root name-constrained to
//	        the ingress domain, refuse an existing pool whose active CA is
//	        not (unless --allow-unconstrained-ca), and publish its roots as
//	        ClusterTrustBundle boxe.dev:ingress-serving:primary, signer
//	        boxe.dev/ingress-serving, for Callers to trust. Run as a Job.
//	run     the ext_proc: authenticates each Caller request (Service by
//	        component certificate, Sandbox by Sandbox Token), resolves the
//	        target Sandbox from the hostname, decides with
//	        ingresspolicy.Decide, rewrites the identity headers and hands
//	        Envoy the delivery target. Follows Envoy's delivery log and writes
//	        the allow events with the node's delivery_id; serves metrics.
//	certs   delta SDS for Envoy's on-demand serving certificate: one leaf per
//	        ingress hostname, from the serving CA mounted as a file, within
//	        the D60 bounds (a cap on live leaves, a rate on new names);
//	        refuses to run with a CA not name-constrained to the ingress
//	        domain; serves metrics.
//
// Both servers speak gRPC with mTLS over the pod's component certificate and
// accept only the Envoy in the same pod (spiffe://<td>/ns/<ns>/sa/boxe-ingress).
//
// DEVIATION(P4.4): the architecture names "boxe-extproc in ingress mode".
// The ingress decision code is its own package (internal/ingress) and
// binary, because boxe-extproc and internal/egress were being changed by
// phase 2 at the same time; they share internal/decisionlog,
// internal/sandboxbinding, internal/sandboxport and internal/ingresspolicy.
package main

import (
	"context"
	"crypto/rsa"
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

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	secretv3 "github.com/envoyproxy/go-control-plane/envoy/service/secret/v3"
	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/samueltorres/boxe/internal/certminter"
	"github.com/samueltorres/boxe/internal/decisionlog"
	"github.com/samueltorres/boxe/internal/ingress"
	"github.com/samueltorres/boxe/internal/localca"
	"github.com/samueltorres/boxe/internal/logfollow"
	"github.com/samueltorres/boxe/internal/spiffeid"
	"github.com/samueltorres/boxe/internal/tlsconfig"
	"github.com/samueltorres/boxe/internal/version"
)

// The serving CA's trust bundle: signer name and ClusterTrustBundle name.
const (
	SignerName      = "boxe.dev/ingress-serving"
	TrustBundleName = "boxe.dev:ingress-serving:primary"
)

func main() {
	level := slog.LevelInfo
	if os.Getenv("BOXE_LOG_DEBUG") != "" {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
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
		err = runExtProc(ctx, os.Args[2:], log)
	case "certs":
		err = runCerts(ctx, os.Args[2:], log)
	case "version":
		fmt.Println(version.Version)
	default:
		usage()
	}
	if err != nil {
		log.Error("boxe-ingress-extproc failed", "command", os.Args[1], "err", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: boxe-ingress-extproc init|run|certs|version [flags]")
	os.Exit(2)
}

func restConfig(kubeconfig string) (*rest.Config, error) {
	if kubeconfig == "" {
		return rest.InClusterConfig()
	}
	return clientcmd.BuildConfigFromFlags("", kubeconfig)
}

func podNamespace() string {
	if ns := os.Getenv("POD_NAMESPACE"); ns != "" {
		return ns
	}
	return "boxe-system"
}

func runInit(ctx context.Context, args []string, log *slog.Logger) error {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	kubeconfig := fs.String("kubeconfig", "", "kubeconfig file; empty means in-cluster")
	ns := fs.String("namespace", "boxe-system", "namespace of the serving CA pool Secret")
	secret := fs.String("ca-secret", "boxe-ingress-serving-ca", "name of the serving CA pool Secret")
	validity := fs.Duration("ca-validity", 5*365*24*time.Hour, "validity of a newly generated root")
	domain := fs.String("ingress-domain", ingress.DefaultDomain, "the ingress domain: a new root is name-constrained to it")
	allowUnconstrained := fs.Bool("allow-unconstrained-ca", false, "accept an existing pool whose active CA is not name-constrained to the ingress domain (D60; rotate it instead)")
	sessionKey := fs.String("session-key-secret", "", "also create this Secret with a random People session key if it does not exist (never touching an existing one; empty: none)")
	_ = fs.Parse(args)
	if err := ingress.ValidateDomain(*domain); err != nil {
		return err
	}
	cfg, err := restConfig(*kubeconfig)
	if err != nil {
		return err
	}
	cs, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return err
	}
	caID := "ingress-serving-" + time.Now().UTC().Format("20060102")
	pool, created, err := localca.EnsureSecretWith(ctx, cs, *ns, *secret, func() (*localca.CA, error) {
		return localca.GenerateConstrainedCA(caID, localca.KeyTypeECDSAP256, *validity, *domain)
	})
	if err != nil {
		return err
	}
	active, _ := pool.Active()
	// DECISION(P4.4b): an existing Secret is never overwritten, so a pool
	// made before the serving CA was name-constrained (D60) is refused
	// here, and by the certs container, until it is rotated (delete the
	// Secret and run this Job again, then restart boxe-ingress;
	// docs/contracts/ingress-gateway.md) or --allow-unconstrained-ca says
	// otherwise.
	if !active.NameConstrainedTo(*domain) {
		if !*allowUnconstrained {
			return fmt.Errorf("existing serving CA %q in Secret %s/%s is not name-constrained to %q: rotate it (delete the Secret, run init again, restart boxe-ingress) or pass --allow-unconstrained-ca",
				active.ID, *ns, *secret, *domain)
		}
		log.Warn("the serving CA is not name-constrained to the ingress domain; allowed by --allow-unconstrained-ca",
			"secret", *ns+"/"+*secret, "active", active.ID, "ingress_domain", *domain)
	}
	log.Info("ingress serving CA pool Secret ready", "secret", *ns+"/"+*secret, "created", created, "active", active.ID,
		"name_constrained_to", *domain, "constrained", active.NameConstrainedTo(*domain),
		"rootNotAfter", active.RootCertificate.NotAfter.UTC().Format(time.RFC3339), "cas", len(pool.CAs))
	if err := localca.EnsureClusterTrustBundle(ctx, cs, TrustBundleName, SignerName,
		map[string]string{"app.kubernetes.io/part-of": "boxe", "boxe.dev/trust-bundle": "ingress-serving"}, pool); err != nil {
		return err
	}
	log.Info("ingress serving trust bundle published", "clusterTrustBundle", TrustBundleName, "signer", SignerName)
	if *sessionKey != "" {
		created, err := ensureSessionKey(ctx, cs, *ns, *sessionKey)
		if err != nil {
			return err
		}
		log.Info("People session key Secret ready", "secret", *ns+"/"+*sessionKey, "created", created)
	}
	return nil
}

// componentTLS loads the pod's component certificate and returns a gRPC
// server option accepting only boxe-ingress itself.
func componentTLS(cred, trust, trustDomain, installNS string, log *slog.Logger) (grpc.ServerOption, error) {
	self, err := spiffeid.Component(trustDomain, installNS, "boxe-ingress")
	if err != nil {
		return nil, err
	}
	src, err := tlsconfig.NewSource(cred, trust, tlsconfig.WithOnRotate(func(leaf *x509.Certificate) {
		id, _ := spiffeid.FromCertificate(leaf)
		log.Info("component certificate loaded", "id", id.String(), "serial", leaf.SerialNumber.Text(16),
			"not_after", leaf.NotAfter.UTC().Format(time.RFC3339))
	}))
	if err != nil {
		return nil, fmt.Errorf("loading component certificate: %w", err)
	}
	return grpc.Creds(credentials.NewTLS(src.ServerConfig(tlsconfig.AuthorizeIDs(self)))), nil
}

func serveHealth(ctx context.Context, addr string, ready func() error, log *slog.Logger) {
	srv := &http.Server{Addr: addr, ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/readyz" {
			http.NotFound(w, r)
			return
		}
		if err := ready(); err != nil {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ok\n"))
	})}
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
	go func() {
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("health server", "err", err)
		}
	}()
}

func runExtProc(ctx context.Context, args []string, log *slog.Logger) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	kubeconfig := fs.String("kubeconfig", "", "kubeconfig file; empty means in-cluster")
	trustDomain := fs.String("trust-domain", "boxe.local", "SPIFFE trust domain")
	installNS := fs.String("namespace", podNamespace(), "install namespace, part of boxe-ingress's SPIFFE ID")
	domain := fs.String("ingress-domain", ingress.DefaultDomain, "the ingress domain: hostnames are <port>-<sandbox>.<namespace>.<domain>")
	issuer := fs.String("token-issuer", "https://boxe-identity-issuer.boxe-system.svc", "Sandbox Token issuer URL")
	issuerCA := fs.String("token-issuer-ca", "/var/run/boxe-ingress/issuer-ca/issuer-ca.pem", "CA bundle the issuer's HTTPS certificate is verified against")
	audience := fs.String("token-audience", ingress.DefaultAudience, "audience a Sandbox Token must carry")
	listen := fs.String("listen", "127.0.0.1:9001", "ext_proc gRPC listen address")
	healthListen := fs.String("health-listen", ":8081", "plain HTTP /readyz listen address")
	metricsListen := fs.String("metrics-listen", ":9091", "plain HTTP /metrics listen address (empty: none)")
	deliveryLog := fs.String("delivery-log", "/var/run/boxe-ingress/log/delivery.log", "Envoy's delivery log to follow (empty: none)")
	eventRate := fs.Float64("event-rate", 100, "decision events per second each target Sandbox may write before they are suppressed into summaries (0: no limit)")
	eventBurst := fs.Int("event-burst", 1000, "decision events a Sandbox may write at once")
	summaryEvery := fs.Duration("event-summary-interval", 10*time.Second, "how often suppressed events are summarised")
	cred := fs.String("credential-bundle", "/var/run/boxe-id/credentialbundle.pem", "podCertificate credential bundle")
	trust := fs.String("trust-bundle", "/var/run/boxe-id/ca.pem", "component identity trust bundle (also the Service Callers' CA)")
	instance := fs.String("instance", os.Getenv("POD_NAME"), "this pod's name, for decision events")
	pf := peopleFlags(fs)
	_ = fs.Parse(args)
	if err := spiffeid.ValidateTrustDomain(*trustDomain); err != nil {
		return err
	}
	if err := ingress.ValidateDomain(*domain); err != nil {
		return err
	}
	people, err := pf.authenticator(fs, *domain, log)
	if err != nil {
		return err
	}
	if people != nil {
		go people.Run(ctx)
	}
	cfg, err := restConfig(*kubeconfig)
	if err != nil {
		return err
	}
	creds, err := componentTLS(*cred, *trust, *trustDomain, *installNS, log)
	if err != nil {
		return err
	}
	roots, err := tlsconfig.NewBundle(*trust, 30*time.Second)
	if err != nil {
		return fmt.Errorf("component trust bundle: %w", err)
	}

	reg := decisionlog.NewRegistry()
	events := &ingress.Events{W: os.Stdout, Instance: *instance, Metrics: decisionlog.NewMetrics(reg, ingress.Component)}
	if *eventRate > 0 {
		events.Limiter = &decisionlog.Limiter{Rate: *eventRate, Burst: *eventBurst, MaxKeys: 65536}
	}
	go events.Run(ctx, *summaryEvery)

	keyCount := prometheus.NewGauge(prometheus.GaugeOpts{Name: "boxe_ingress_token_keys",
		Help: "Signing keys of the Sandbox Token issuer currently loaded (0: Sandbox Callers are refused)."})
	fetchErrors := prometheus.NewCounter(prometheus.CounterOpts{Name: "boxe_ingress_token_key_fetch_errors_total",
		Help: "Failed fetches of the Sandbox Token issuer's discovery document or JWKS."})
	reg.MustRegister(keyCount, fetchErrors)
	keys := &ingress.KeySet{Issuer: *issuer, CAFile: *issuerCA, Log: log, OnFetch: func(n int, err error) {
		keyCount.Set(float64(n))
		if err != nil {
			fetchErrors.Inc()
		}
	}}
	go keys.Run(ctx)
	decisionlog.Serve(ctx, *metricsListen, reg, log)

	watcher, err := ingress.NewWatcher(cfg, *trustDomain, log)
	if err != nil {
		return err
	}
	watcher.Run(ctx)

	if *deliveryLog != "" {
		dl := &ingress.DeliveryLog{Events: events, Log: log, Records: ingress.NewDeliveryLogRecords(reg)}
		lag := prometheus.NewGauge(prometheus.GaugeOpts{Name: "boxe_ingress_delivery_log_lag_bytes",
			Help: "Bytes of Envoy's delivery log not yet turned into decision events."})
		reg.MustRegister(lag)
		f := &logfollow.Follower{Path: *deliveryLog, Line: dl.Line, Lag: func(n int64) { lag.Set(float64(n)) },
			Skipped: func(int64) { dl.Records.WithLabelValues("malformed").Inc() },
			Warn:    func(msg string, err error) { log.Warn(msg, "err", err) }}
		go func() {
			if err := f.Run(ctx); err != nil {
				// Without it allow events stop: fail, and let the kubelet
				// restart this container.
				log.Error("delivery log", "err", err)
				os.Exit(1)
			}
		}()
	}

	gs := grpc.NewServer(creds,
		grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{MinTime: 5 * time.Second, PermitWithoutStream: true}))
	extprocv3.RegisterExternalProcessorServer(gs, &ingress.Server{
		TrustDomain: *trustDomain, Domain: *domain, Issuer: *issuer, Audience: *audience,
		Cluster: watcher, Policies: watcher,
		Roots:      roots.Roots,
		Keys:       func() map[string]*rsa.PublicKey { return keys.Keys() },
		UnknownKey: keys.Unknown,
		People:     people,
		Events:     events, Log: log,
	})
	lis, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	// Ready once the caches can decide; a missing key set only refuses
	// Sandbox Callers (token_keys_unavailable), so it does not gate
	// readiness.
	serveHealth(ctx, *healthListen, func() error { return errors.Join(watcher.Ready(), watcher.PoliciesReady()) }, log)
	go func() {
		<-ctx.Done()
		gs.Stop()
	}()
	log.Info("boxe-ingress-extproc serving", "version", version.Version, "listen", *listen, "trust_domain", *trustDomain,
		"ingress_domain", *domain, "token_issuer", *issuer, "token_audience", *audience, "oidc_issuer", *pf.issuer,
		"login_host", pf.loginHostFor(*domain))
	return gs.Serve(lis)
}

func runCerts(ctx context.Context, args []string, log *slog.Logger) error {
	fs := flag.NewFlagSet("certs", flag.ExitOnError)
	trustDomain := fs.String("trust-domain", "boxe.local", "SPIFFE trust domain")
	installNS := fs.String("namespace", podNamespace(), "install namespace, part of boxe-ingress's SPIFFE ID")
	domain := fs.String("ingress-domain", ingress.DefaultDomain, "the ingress domain; only its hostnames are certified")
	listen := fs.String("listen", "127.0.0.1:9002", "delta SDS listen address")
	healthListen := fs.String("health-listen", ":8082", "plain HTTP /readyz listen address")
	poolFile := fs.String("ca-pool", "/var/run/boxe-ingress/serving-ca/pool.json", "serving CA pool (the Secret's pool.json, mounted)")
	reload := fs.Duration("ca-reload", 30*time.Second, "how often the pool file is re-read")
	cred := fs.String("credential-bundle", "/var/run/boxe-id/credentialbundle.pem", "podCertificate credential bundle")
	trust := fs.String("trust-bundle", "/var/run/boxe-id/ca.pem", "component identity trust bundle")
	metricsListen := fs.String("metrics-listen", ":9092", "plain HTTP /metrics listen address (empty: none)")
	var lim mintLimits
	fs.IntVar(&lim.MaxLeaves, "max-leaves", defaultLimits.MaxLeaves, "names that may hold a live leaf at once; past it new names are refused (0: no cap)")
	fs.Float64Var(&lim.NewNameRate, "new-name-rate", defaultLimits.NewNameRate, "new names minted per second, sustained (0: no limit)")
	fs.IntVar(&lim.NewNameBurst, "new-name-burst", defaultLimits.NewNameBurst, "new names that may be minted at once")
	fs.BoolVar(&lim.AllowUnconstrainedCA, "allow-unconstrained-ca", false, "mint from a serving CA that is not name-constrained to the ingress domain (D60; rotate it instead)")
	fs.StringVar(&lim.LoginHost, "login-host", "", "also certify this hostname: the People login host, when People are configured (empty: none)")
	_ = fs.Parse(args)
	if lim.LoginHost != "" && !inDomain(lim.LoginHost, *domain) {
		return fmt.Errorf("--login-host %q is not under the ingress domain %q (the serving CA is name-constrained to it)", lim.LoginHost, *domain)
	}
	if err := ingress.ValidateDomain(*domain); err != nil {
		return err
	}
	pool := &certminter.FilePool{Path: *poolFile}
	if err := pool.Reload(); err != nil {
		return fmt.Errorf("loading the serving CA pool: %w", err)
	}
	if err := checkConstrained(pool.Current(), *domain); err != nil {
		if !lim.AllowUnconstrainedCA {
			return fmt.Errorf("refusing to mint: %w (pass --allow-unconstrained-ca to run anyway)", err)
		}
		log.Warn("minting from a serving CA that is not name-constrained; allowed by --allow-unconstrained-ca", "err", err)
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
					log.Error("reloading the serving CA pool; keeping the previous one", "err", err)
				}
			}
		}
	}()
	creds, err := componentTLS(*cred, *trust, *trustDomain, *installNS, log)
	if err != nil {
		return err
	}
	reg := decisionlog.NewRegistry()
	minter := newServingMinter(pool, *domain, lim, certminter.NewMetrics(reg, certminter.IngressMetricsPrefix))
	decisionlog.Serve(ctx, *metricsListen, reg, log)
	gs := grpc.NewServer(creds)
	secretv3.RegisterSecretDiscoveryServiceServer(gs, &certminter.SDS{Minter: minter, Log: log})
	lis, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	serveHealth(ctx, *healthListen, func() error {
		p := pool.Current()
		if p == nil {
			return errors.New("serving CA not loaded")
		}
		if lim.AllowUnconstrainedCA {
			return nil
		}
		return checkConstrained(p, *domain)
	}, log)
	go func() {
		<-ctx.Done()
		gs.Stop()
	}()
	log.Info("boxe-ingress-extproc certs serving", "version", version.Version, "listen", *listen, "ingress_domain", *domain,
		"max_leaves", lim.MaxLeaves, "new_name_rate", lim.NewNameRate, "new_name_burst", lim.NewNameBurst)
	return gs.Serve(lis)
}

// mintLimits are the serving minter's bounds (D60).
type mintLimits struct {
	MaxLeaves            int
	NewNameRate          float64
	NewNameBurst         int
	AllowUnconstrainedCA bool
	// LoginHost is certified besides the scheme's hostnames (P4.5).
	LoginHost string
}

// DECISION(P4.4b): the defaults admit at most 64 + 1/s x 15 min = 964 new
// names per leaf lifetime per replica, under the 1024 cap, so with the
// defaults a flood is held by the rate and the cap is the backstop for a
// raised rate. Each live leaf holds an SDS stream here: the unbounded
// minter was OOM-killed at its 128Mi limit after about 2600 junk names on
// kind (docs/findings/P4.4b.md); 1024 is under that, and the limit is
// now 256Mi.
var defaultLimits = mintLimits{MaxLeaves: 1024, NewNameRate: 1, NewNameBurst: 64}

func checkConstrained(p *localca.Pool, domain string) error {
	if p == nil {
		return errors.New("serving CA not loaded")
	}
	ca, err := p.Active()
	if err != nil {
		return err
	}
	if !ca.NameConstrainedTo(domain) {
		return fmt.Errorf("%w: CA %q, domain %q", certminter.ErrCAUnconstrained, ca.ID, domain)
	}
	return nil
}

// newServingMinter is the certs container's minter.
//
// DECISION(P4.4): one leaf per hostname, minted on demand, instead of a
// wildcard: a certificate wildcard covers one label and the scheme puts
// two or three below the domain, so no single wildcard covers it, and
// per-namespace wildcards would need issuing per namespace anyway. With a
// public CA (phase 6) per-namespace wildcards from files are the option.
//
// Only names of the hostname scheme, by syntax alone: whether the
// Sandbox exists is decided per request after the Caller is
// authenticated, so the handshake reveals nothing. For the same reason
// the bounds cannot prefer names of live Sandboxes.
func newServingMinter(pool certminter.PoolSource, domain string, lim mintLimits, metrics *certminter.Metrics) *certminter.Minter {
	m := &certminter.Minter{
		Pool: pool,
		Allow: func(name string) bool {
			if lim.LoginHost != "" && name == lim.LoginHost {
				return true
			}
			_, err := ingress.ParseHost(name, domain)
			return err == nil
		},
		MaxLeaves: lim.MaxLeaves, NewNameRate: lim.NewNameRate, NewNameBurst: lim.NewNameBurst,
		Metrics: metrics,
	}
	metrics.SetLimits(lim.MaxLeaves, lim.NewNameRate)
	if !lim.AllowUnconstrainedCA {
		m.RequireNameConstraint = domain
	}
	return m
}
