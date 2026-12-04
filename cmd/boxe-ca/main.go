// Command boxe-ca rotates boxe's CA pools from the roots cert-manager issues
// (internal/carotation).
//
// Subcommands:
//
//	boxe-ca rotate    run one rotation step for every CA in --config: read
//	                  the cert-manager source Secret and the pool Secret,
//	                  add a new root inactive, activate it after its age-in,
//	                  remove a retired root after its age-out, and keep the
//	                  CA's ClusterTrustBundle equal to the pool's roots. The
//	                  chart runs it as a CronJob every minute. A CA that
//	                  fails is left as it was and the others still run; the
//	                  exit status is non-zero if any failed.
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

	"github.com/samueltorres/boxe/internal/carotation"
	"github.com/samueltorres/boxe/internal/version"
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
	case "rotate":
		err = runRotate(ctx, os.Args[2:], log)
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
	fmt.Fprintln(os.Stderr, "usage: boxe-ca rotate|version [flags]")
	os.Exit(2)
}

func runRotate(ctx context.Context, args []string, log *slog.Logger) error {
	fs := flag.NewFlagSet("rotate", flag.ExitOnError)
	kubeconfig := fs.String("kubeconfig", "", "kubeconfig file; empty means in-cluster")
	config := fs.String("config", "/etc/boxe-ca/config.json", "rotation configuration (JSON): namespace and the CAs with their Secrets and age-in/age-out")
	only := fs.String("ca", "", "rotate only this CA (default: every CA in the configuration)")
	_ = fs.Parse(args)

	cfg, err := carotation.LoadConfig(*config)
	if err != nil {
		return err
	}
	specs, _ := cfg.Specs()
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
	failed, ran := 0, 0
	for _, s := range specs {
		if *only != "" && s.Name != *only {
			continue
		}
		ran++
		if err := carotation.Step(ctx, cs, cfg.Namespace, s, time.Now(), log); err != nil {
			log.Error("CA rotation step failed; the pool is left as it was", "ca", s.Name, "err", err)
			failed++
		}
	}
	if *only != "" && ran == 0 {
		return fmt.Errorf("CA %q is not in %s", *only, *config)
	}
	if failed > 0 {
		return fmt.Errorf("%d of %d CAs failed", failed, ran)
	}
	return nil
}
