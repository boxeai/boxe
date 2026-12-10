package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/boxeai/boxe/api/v1alpha1"
	"github.com/boxeai/boxe/internal/decisionlog"
	"github.com/boxeai/boxe/internal/egress"
	"github.com/boxeai/boxe/internal/fence"
	"github.com/boxeai/boxe/internal/installsettings"
	"github.com/boxeai/boxe/internal/policy"
	"github.com/boxeai/boxe/internal/policystatus"
	"github.com/boxeai/boxe/internal/sandboxreconcile"
	"github.com/boxeai/boxe/internal/sandboxrender"
	"github.com/boxeai/boxe/internal/spiffeid"
	"github.com/boxeai/boxe/internal/version"
)

// runController writes each EgressPolicy's Accepted condition, reconciles
// Sandboxes and SandboxClasses (internal/sandboxreconcile), and maintains
// per-namespace NetworkPolicy fences (internal/fence).
func runController(ctx context.Context, args []string, log *slog.Logger) error {
	fs := flag.NewFlagSet("controller", flag.ExitOnError)
	kubeconfig := fs.String("kubeconfig", "", "kubeconfig file; empty means in-cluster")
	// A Sandbox's reconcile makes a dozen API calls, and every change to its
	// pod, agent Sandbox or certificate record starts one: client-go's
	// default of 5 requests a second made each start wait on the limiter.
	kubeQPS := fs.Float64("kube-api-qps", 50, "requests per second to the API server, sustained")
	kubeBurst := fs.Int("kube-api-burst", 100, "requests to the API server in a burst")
	trustDomain := fs.String("trust-domain", "boxe.local", "SPIFFE trust domain")
	healthListen := fs.String("health-listen", ":8081", "plain HTTP /readyz listen address")
	metricsListen := fs.String("metrics-listen", ":9091", "plain HTTP /metrics listen address (empty: none)")
	resync := fs.Duration("resync", 30*time.Second, "how often every policy's status is recomputed without a change")
	runtimeClasses := fs.String("sandbox-runtime-classes", "", "the install's sandboxRuntimeClasses (comma-separated): a SandboxClass on any other RuntimeClass is not accepted")
	forwarderImage := fs.String("forwarder-image", "", "container image for the boxe-forwarder native sidecar in Sandbox pods")
	forwarderPullPolicy := fs.String("forwarder-pull-policy", string(corev1.PullIfNotPresent), "imagePullPolicy for boxe-forwarder")
	egressAddr := fs.String("egress-addr", os.Getenv("BOXE_EGRESS_ADDR"), "override BOXE_EGRESS_ADDR for boxe-forwarder (empty: read Service boxe-system/boxe-egress clusterIP:8443)")
	_ = fs.Parse(args)
	if *forwarderImage == "" {
		return errors.New("--forwarder-image is required")
	}
	rcs, err := installsettings.ParseRuntimeClasses(*runtimeClasses)
	if err != nil {
		return err
	}
	if err := spiffeid.ValidateTrustDomain(*trustDomain); err != nil {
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
	cfg.QPS, cfg.Burst = float32(*kubeQPS), *kubeBurst
	dc, err := dynamic.NewForConfig(cfg)
	if err != nil {
		return err
	}
	poke := make(chan struct{}, 1)
	watcher, err := egress.NewWatcher(cfg, *trustDomain, log, func() {
		select {
		case poke <- struct{}{}:
		default:
		}
	})
	if err != nil {
		return err
	}
	watcher.Run(ctx)

	reg := decisionlog.NewRegistry()
	gvr := v1alpha1.GroupVersion.WithResource("egresspolicies")
	c := &policystatus.Controller{
		Metrics: policystatus.NewMetrics(reg),
		Log:     log,
		Source: func() (policystatus.Input, error) {
			st, err := watcher.PolicyState()
			if err != nil {
				return policystatus.Input{}, err
			}
			in := policystatus.Input{Policies: st.Policies, Invalid: st.Invalid}
			for _, s := range st.Selections {
				in.Selections = append(in.Selections, policystatus.Selection{Namespace: s.Namespace, Labels: s.Labels})
			}
			return in, nil
		},
		Patch: func(ctx context.Context, r policy.PolicyRef, patch []byte) error {
			ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			_, err := dc.Resource(gvr).Namespace(r.Namespace).Patch(ctx, r.Name, types.JSONPatchType, patch, metav1.PatchOptions{FieldManager: "boxe-controller"}, "status")
			return err
		},
	}

	// boxe Sandboxes.
	kube, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return err
	}
	sc := &sandboxreconcile.Controller{Workers: 2, R: &sandboxreconcile.Reconciler{
		Dynamic: dc, Kube: kube, TrustDomain: *trustDomain, Resync: *resync,
		Render: sandboxrender.Settings{
			RuntimeClasses:      rcs,
			TrustDomain:         *trustDomain,
			ForwarderImage:      *forwarderImage,
			ForwarderPullPolicy: corev1.PullPolicy(*forwarderPullPolicy),
			EgressAddr:          *egressAddr,
		},
		Log: log, Metrics: sandboxreconcile.NewMetrics(reg),
	}}
	go sc.Run(ctx)

	// Per-namespace NetworkPolicy fence.
	fc := &fence.Controller{Workers: 2, R: &fence.Reconciler{
		Kube: kube, Log: log, Metrics: fence.NewMetrics(reg),
	}}
	go fc.Run(ctx)

	decisionlog.Serve(ctx, *metricsListen, reg, log)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		if err := errors.Join(c.Ready(), sc.Ready(), fc.Ready()); err != nil {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ok\n"))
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
	log.Info("boxe-controller started", "version", version.Version)
	c.Run(ctx, poke, 500*time.Millisecond, *resync)
	return nil
}
