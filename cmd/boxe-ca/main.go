// Command boxe-ca publishes boxe's CA roots as ClusterTrustBundles
// (internal/capublish). cert-manager issues and renews every root and
// intermediate; this is the only holder of attest on boxe's signer names, so
// the only writer of their bundles.
//
// Subcommands:
//
//	boxe-ca publish   for every CA in --config, read the intermediate's
//	                  Secret, check its root (ca.crt) and publish it as the
//	                  CA's ClusterTrustBundle; publish the Guest trust
//	                  bundle from the public roots and the interception
//	                  root. The chart runs it as a CronJob every minute. A
//	                  CA that fails is left as it was and the others still
//	                  run; the exit status is non-zero if any failed.
//	boxe-ca version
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

	"github.com/boxeai/boxe/internal/capublish"
	"github.com/boxeai/boxe/internal/version"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	slog.SetDefault(log)
	if len(os.Args) < 2 {
		usage()
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var err error
	switch os.Args[1] {
	case "publish":
		err = runPublish(ctx, os.Args[2:], log)
	case "version":
		fmt.Println(version.Version)
	default:
		usage()
	}
	if err != nil {
		log.Error("boxe-ca failed", "command", os.Args[1], "err", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: boxe-ca publish|version [flags]")
	os.Exit(2)
}

func runPublish(ctx context.Context, args []string, log *slog.Logger) error {
	fs := flag.NewFlagSet("publish", flag.ExitOnError)
	kubeconfig := fs.String("kubeconfig", "", "kubeconfig file; empty means in-cluster")
	config := fs.String("config", "/etc/boxe-ca/config.json", "publisher configuration (JSON): namespace and the CAs with their intermediate Secrets")
	only := fs.String("ca", "", "publish only this CA (default: every CA in the configuration)")
	_ = fs.Parse(args)

	cfg, err := capublish.LoadConfig(*config)
	if err != nil {
		return err
	}
	var rc *rest.Config
	if *kubeconfig == "" {
		rc, err = rest.InClusterConfig()
	} else {
		rc, err = clientcmd.BuildConfigFromFlags("", *kubeconfig)
	}
	if err != nil {
		return err
	}
	cs, err := kubernetes.NewForConfig(rc)
	if err != nil {
		return err
	}
	return capublish.Publish(ctx, cs, cfg, *only, time.Now(), log)
}
