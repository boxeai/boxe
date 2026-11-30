// Command boxe-podcert is the PodCertificate signer for component identity
// (signer boxe.dev/component-identity), to the profile in
// docs/dev/contracts/component-certificate.md. It issues pods a certificate
// carrying spiffe://<trust-domain>/ns/<ns>/sa/<service-account> and the
// component pod identity extension, refuses pods owned by a Sandbox, and
// publishes its CA roots as a ClusterTrustBundle.
//
// Subcommands:
//
//	boxe-podcert init   create the CA pool Secret if it does not exist; never
//	                    touches an existing one. Run once at install (the
//	                    manifest runs it as a Job).
//	boxe-podcert run    run the signer. It reads the CA pool from the Secret
//	                    through an informer, so a rotated pool is picked up
//	                    without a restart, and signs nothing until a valid pool
//	                    is present.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/samueltorres/boxe/internal/localca"
	"github.com/samueltorres/boxe/internal/podcert"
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
		err = runSigner(ctx, os.Args[2:])
	case "version":
		fmt.Println(version.Version)
	default:
		usage()
	}
	if err != nil {
		slog.Error("boxe-podcert failed", "command", os.Args[1], "err", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: boxe-podcert init|run|version [flags]")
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
	fs.StringVar(&c.namespace, "namespace", ns, "namespace of the CA pool Secret")
	fs.StringVar(&c.secret, "ca-secret", "boxe-podcert-ca", "name of the CA pool Secret")
}

func (c *common) client() (kubernetes.Interface, error) {
	var cfg *rest.Config
	var err error
	if c.kubeconfig == "" {
		cfg, err = rest.InClusterConfig()
	} else {
		cfg, err = clientcmd.BuildConfigFromFlags("", c.kubeconfig)
	}
	if err != nil {
		return nil, err
	}
	return kubernetes.NewForConfig(cfg)
}

func runInit(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	var c common
	c.register(fs)
	validity := fs.Duration("ca-validity", 5*365*24*time.Hour, "validity of a newly generated root")
	_ = fs.Parse(args)

	cs, err := c.client()
	if err != nil {
		return err
	}
	caID := "component-identity-" + time.Now().UTC().Format("20060102")
	pool, created, err := localca.EnsureSecret(ctx, cs, c.namespace, c.secret, caID, *validity)
	if err != nil {
		return err
	}
	active, _ := pool.Active()
	slog.Info("CA pool Secret ready", "secret", c.namespace+"/"+c.secret, "created", created,
		"active", active.ID, "rootNotAfter", active.RootCertificate.NotAfter.UTC().Format(time.RFC3339), "cas", len(pool.CAs))
	return nil
}

func runSigner(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	var c common
	c.register(fs)
	is := &podcert.Issuer{}
	fs.StringVar(&is.TrustDomain, "trust-domain", "boxe.local", "SPIFFE trust domain of issued IDs")
	fs.DurationVar(&is.MaxLifetime, "max-lifetime", 24*time.Hour, "cap on certificate lifetime (pods may ask for less; between 1h and 24h)")
	fs.Float64Var(&is.RefreshFraction, "refresh-fraction", 0.5,
		"beginRefreshAt as a fraction of the lifetime after notBefore, clamped to at least 10m after notBefore; 0 means as early as the API allows")
	workers := fs.Int("workers", 2, "concurrent signing workers")
	_ = fs.Parse(args)
	if err := is.Validate(); err != nil {
		return err
	}

	cs, err := c.client()
	if err != nil {
		return err
	}
	slog.Info("boxe-podcert starting", "version", version.Version, "secret", c.namespace+"/"+c.secret)
	pools := localca.NewSecretWatcher(cs, c.namespace, c.secret)
	go pools.Run(ctx)
	podcert.NewController(cs, is, pools).Run(ctx, *workers)
	slog.Info("boxe-podcert stopping")
	return nil
}
