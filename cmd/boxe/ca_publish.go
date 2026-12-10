package main

import (
	"context"
	"flag"
	"log/slog"
	"net/http"
	"time"

	"k8s.io/client-go/kubernetes"

	"github.com/boxeai/boxe/internal/capublish"
	"github.com/boxeai/boxe/internal/version"
)

// runCAPublish publishes boxe's CA roots as ClusterTrustBundles
// (internal/capublish). cert-manager issues and renews every root and
// intermediate; this is the only holder of attest on boxe's signer names, so
// the only writer of their bundles.
func runCAPublish(ctx context.Context, args []string, log *slog.Logger) error {
	fs := flag.NewFlagSet("ca-publish", flag.ExitOnError)
	kubeconfig := fs.String("kubeconfig", "", "kubeconfig file; empty means in-cluster")
	config := fs.String("config", "/etc/boxe-ca/config.json", "publisher configuration (JSON): namespace and the CAs with their intermediate Secrets")
	watchMode := fs.Bool("watch", false, "watch intermediate Secrets and ClusterTrustBundles continuously instead of running once")
	resync := fs.Duration("resync", 5*time.Minute, "how often to republish without a watch event (with --watch)")
	healthListen := fs.String("health-listen", ":8081", "plain HTTP /readyz listen address (with --watch; empty: none)")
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
	if !*watchMode {
		return capublish.Publish(ctx, cs, cfg, time.Now(), log)
	}
	w := &capublish.Watcher{
		CS:     cs,
		Config: cfg,
		Resync: *resync,
		Log:    log,
	}
	if *healthListen != "" {
		mux := http.NewServeMux()
		mux.HandleFunc("GET /readyz", func(rw http.ResponseWriter, _ *http.Request) {
			if err := w.Ready(); err != nil {
				http.Error(rw, err.Error(), http.StatusServiceUnavailable)
				return
			}
			_, _ = rw.Write([]byte("ok\n"))
		})
		health := &http.Server{Addr: *healthListen, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
		go func() {
			<-ctx.Done()
			_ = health.Close()
		}()
		go func() {
			if err := health.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				log.Error("health server", "err", err)
			}
		}()
	}
	log.Info("boxe-ca-publish started", "version", version.Version, "resync", *resync)
	return w.Run(ctx)
}
