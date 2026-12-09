// Command boxe-controller writes the status of every EgressPolicy: an
// Accepted condition, True when the policy is in force for every Sandbox it
// selects, False with the reason (Conflict, Invalid) and a message saying
// what is wrong when it is not. It also writes every IngressPolicy's
// Accepted condition: True, or False with reason Invalid and the
// Ingress Gateway's own validation error (internal/ingressstatus).
//
// It reads the same watch caches boxe-extproc decides from (Pods and
// Sandboxes, metadata only; EgressPolicies; the EgressPolicy CRD, by name)
// and compiles each live Sandbox's policies with internal/policy, so the
// condition says what the gateway does. It is reporting only: the gateway
// never reads the status, and denies by itself. It reads no Secret
// and needs no component certificate: it talks only to the API server.
//
// It is also the boxe Sandbox reconciler (internal/sandboxreconcile):
// each boxe Sandbox becomes a same-named SandboxClaim, created as
// boxe-controller with the Sandbox's creator stamp copied onto it and a
// controller ownerReference to the Sandbox (no impersonation), and the
// Sandbox's status reports what its claim, pod, policies and certificate
// record say. It never adopts a claim it did not create.
//
// Metrics on -metrics-listen: boxe_egress_policies{state,reason,mode},
// boxe_egress_policy_crd_schema_outdated, and the status write and sync
// counters (internal/policystatus); boxe_ingress_policies{state,reason},
// boxe_ingress_policy_schema_sentinel_invalid and the IngressPolicy status
// write and sync counters (internal/ingressstatus);
// boxe_sandbox_reconciles_total{result} (internal/sandboxreconcile).
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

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
	"github.com/boxeai/boxe/internal/ingresspolicy"
	"github.com/boxeai/boxe/internal/ingressstatus"
	"github.com/boxeai/boxe/internal/installsettings"
	"github.com/boxeai/boxe/internal/policy"
	"github.com/boxeai/boxe/internal/policystatus"
	"github.com/boxeai/boxe/internal/sandboxreconcile"
	"github.com/boxeai/boxe/internal/sandboxrender"
	"github.com/boxeai/boxe/internal/spiffeid"
	"github.com/boxeai/boxe/internal/version"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	slog.SetDefault(log)
	if len(os.Args) < 2 || os.Args[1] != "run" {
		if len(os.Args) == 2 && os.Args[1] == "version" {
			fmt.Println(version.Version)
			return
		}
		fmt.Fprintln(os.Stderr, "usage: boxe-controller run|version [flags]")
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[2:], log); err != nil {
		log.Error("boxe-controller failed", "err", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, log *slog.Logger) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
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
	ingressDomain := fs.String("ingress-domain", policy.DefaultIngressDomain, "the install's ingress domain, reserved for sandboxToken rules (equal to boxe-ingress's and boxe-egress's)")
	ingressAudience := fs.String("ingress-audience", policy.DefaultIngressAudience, "the only audience a sandboxToken rule may name (boxe-ingress's --token-audience)")
	runtimeClasses := fs.String("sandbox-runtime-classes", "", "the install's sandboxRuntimeClasses (comma-separated): a SandboxClass on any other RuntimeClass is not accepted")
	_ = fs.Parse(args)
	rcs, err := installsettings.ParseRuntimeClasses(*runtimeClasses)
	if err != nil {
		return err
	}
	install := policy.Install{IngressDomain: *ingressDomain, IngressAudience: *ingressAudience}
	if err := install.Validate(); err != nil {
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
	watcher.Install = install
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
			in := policystatus.Input{SchemaErr: st.SchemaErr, SentinelErr: st.SentinelErr, Policies: st.Policies, Specs: st.Specs, Invalid: st.Invalid, Install: install}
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
	// IngressPolicy status, from its own gated watch.
	ipoke := make(chan struct{}, 1)
	iwatcher, err := ingressstatus.NewWatcher(cfg, log, func() {
		select {
		case ipoke <- struct{}{}:
		default:
		}
	})
	if err != nil {
		return err
	}
	iwatcher.Run(ctx)
	ic := &ingressstatus.Controller{
		Metrics: ingressstatus.NewMetrics(reg),
		Log:     log,
		Source:  iwatcher.State,
		Patch: func(ctx context.Context, r ingresspolicy.PolicyRef, patch []byte) error {
			ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			_, err := dc.Resource(ingressstatus.PolicyGVR).Namespace(r.Namespace).Patch(ctx, r.Name, types.JSONPatchType, patch, metav1.PatchOptions{FieldManager: "boxe-controller"}, "status")
			return err
		},
	}
	go ic.Run(ctx, ipoke, 500*time.Millisecond, *resync)

	// boxe Sandboxes.
	kube, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return err
	}
	sc := &sandboxreconcile.Controller{Workers: 2, R: &sandboxreconcile.Reconciler{
		Dynamic: dc, Kube: kube, TrustDomain: *trustDomain, IngressDomain: *ingressDomain, Resync: *resync,
		Render: sandboxrender.Settings{RuntimeClasses: rcs},
		Log:    log, Metrics: sandboxreconcile.NewMetrics(reg),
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
		if err := errors.Join(c.Ready(), ic.Ready(), sc.Ready(), fc.Ready()); err != nil {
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
