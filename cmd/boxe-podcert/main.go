// Command boxe-podcert is the PodCertificate signer for component identity
// (signer boxe.dev/component-identity), to the profile in
// docs/dev/contracts/component-certificate.md. It issues pods a certificate
// carrying spiffe://<trust-domain>/ns/<ns>/sa/<service-account> and the
// component pod identity extension, and refuses pods owned by a Sandbox.
// cert-manager issues its CA root and boxe-ca rotate keeps the pool Secret
// and the ClusterTrustBundle.
//
// Subcommands:
//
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
	fmt.Fprintln(os.Stderr, "usage: boxe-podcert run|version [flags]")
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
