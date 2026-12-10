package main

import (
	"context"
	"flag"
	"log/slog"
	"time"

	"k8s.io/client-go/kubernetes"

	"github.com/boxeai/boxe/internal/capublish"
)

// runCAPublish publishes boxe's CA roots as ClusterTrustBundles
// (internal/capublish). cert-manager issues and renews every root and
// intermediate; this is the only holder of attest on boxe's signer names, so
// the only writer of their bundles.
func runCAPublish(ctx context.Context, args []string, log *slog.Logger) error {
	fs := flag.NewFlagSet("ca-publish", flag.ExitOnError)
	kubeconfig := fs.String("kubeconfig", "", "kubeconfig file; empty means in-cluster")
	config := fs.String("config", "/etc/boxe-ca/config.json", "publisher configuration (JSON): namespace and the CAs with their intermediate Secrets")
	_ = fs.Parse(args)

	cfg, err := capublish.LoadConfig(*config)
	if err != nil {
		return err
	}
	rc, err := kubeConfig(*kubeconfig)
	if err != nil {
		return err
	}
	cs, err := kubernetes.NewForConfig(rc)
	if err != nil {
		return err
	}
	return capublish.Publish(ctx, cs, cfg, time.Now(), log)
}
