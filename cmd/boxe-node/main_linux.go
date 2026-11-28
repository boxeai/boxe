//go:build linux

package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"sync"
	"syscall"
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/metadata"
	"k8s.io/client-go/metadata/metadatainformer"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/samueltorres/boxe/internal/enforce"
	"github.com/samueltorres/boxe/internal/nodeagent"
	"github.com/samueltorres/boxe/internal/podnet"
	"github.com/samueltorres/boxe/internal/version"
)

var sandboxGVR = schema.GroupVersionResource{Group: "agents.x-k8s.io", Version: "v1beta1", Resource: "sandboxes"}

func main() {
	o := parseFlags(os.Getenv)
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	slog.SetDefault(log)
	if err := run(o, log); err != nil {
		log.Error("boxe-node failed", "err", err)
		os.Exit(1)
	}
}

func run(o options, log *slog.Logger) error {
	if o.nodeName == "" {
		return fmt.Errorf("-node-name (or $NODE_NAME) is required")
	}
	pr, err := nodeagent.ParsePortRange(o.portRange)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	log.Info("boxe-node starting", "version", version.Version, "node", o.nodeName, "standinListeners", o.standin)

	cfg, err := clientcmd.BuildConfigFromFlags("", o.kubeconfig)
	if err != nil {
		return err
	}
	cs, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return err
	}
	mc, err := metadata.NewForConfig(cfg)
	if err != nil {
		return err
	}
	cri, closeCRI, err := podnet.DialCRI(o.criEndpoint)
	if err != nil {
		return err
	}
	defer func() { _ = closeCRI() }()

	trigger := make(chan struct{}, 1)
	poke := func() {
		select {
		case trigger <- struct{}{}:
		default:
		}
	}
	handler := cache.ResourceEventHandlerFuncs{
		AddFunc:    func(any) { poke() },
		UpdateFunc: func(any, any) { poke() },
		DeleteFunc: func(any) { poke() },
	}

	pods := informers.NewSharedInformerFactoryWithOptions(cs, 0, informers.WithTweakListOptions(func(lo *metav1.ListOptions) {
		lo.FieldSelector = "spec.nodeName=" + o.nodeName
	}))
	podInf := pods.Core().V1().Pods()
	if _, err := podInf.Informer().AddEventHandler(handler); err != nil {
		return err
	}
	sbxFactory := metadatainformer.NewSharedInformerFactory(mc, 0)
	sbxInf := sbxFactory.ForResource(sandboxGVR)
	if _, err := sbxInf.Informer().AddEventHandler(handler); err != nil {
		return err
	}
	pods.Start(ctx.Done())
	sbxFactory.Start(ctx.Done())
	log.Info("waiting for caches; the rule set is not touched until they sync")
	if !cache.WaitForCacheSync(ctx.Done(), podInf.Informer().HasSynced, sbxInf.Informer().HasSynced) {
		return ctx.Err()
	}

	var listeners nodeagent.Listeners = logListeners{log}
	if o.standin {
		listeners = newStandinListeners(log)
	}
	health := &nodeagent.APIHealth{
		Endpoints: (&apiEndpoints{cs: cs, cfg: cfg, timeout: o.healthTimeout, log: log}).get,
		Ready: func(ctx context.Context) error {
			return cs.Discovery().RESTClient().Get().AbsPath("/readyz").Do(ctx).Error()
		},
		Timeout: o.healthTimeout, Attempts: 3, Pause: time.Second,
	}
	rec := &nodeagent.Reconciler{
		Config: nodeagent.Config{
			NodeName: o.nodeName, TrustDomain: o.trustDomain,
			ExemptNamespaces: splitList(o.exemptNamespaces), NodeInterfaces: splitList(o.nodeInterfaces),
		},
		Table:     &enforce.Table{},
		Resolver:  &podnet.Resolver{CRI: cri, Timeout: 5 * time.Second},
		Health:    health,
		Listeners: listeners,
		Source:    &informerSource{pods: podInf.Lister(), sandboxes: sbxInf.Lister()},
		Uplinks:   podnet.Uplinks,
		Ports:     nodeagent.NewAllocator(pr, nil),
		Log:       log,
	}

	for {
		res, err := rec.Reconcile(ctx)
		next := o.resync
		switch {
		case err != nil:
			log.Error("reconcile failed; existing rules stay in place", "err", err)
			next = 2 * time.Second
		case res.Pending > 0:
			next = time.Second
		}
		select {
		case <-ctx.Done():
			// The rule set stays in the kernel and keeps enforcing; the
			// next boxe-node picks it up.
			log.Info("boxe-node stopping; rules left in place")
			return nil
		case <-trigger:
		case <-time.After(next):
		}
	}
}

type informerSource struct {
	pods interface {
		List(labels.Selector) ([]*corev1.Pod, error)
	}
	sandboxes cache.GenericLister
}

func (s *informerSource) Pods() []*corev1.Pod {
	ps, _ := s.pods.List(labels.Everything())
	return ps
}

func (s *informerSource) Sandbox(ns, name string) *metav1.ObjectMeta {
	obj, err := s.sandboxes.ByNamespace(ns).Get(name)
	if err != nil {
		return nil
	}
	m, ok := obj.(*metav1.PartialObjectMetadata)
	if !ok {
		return nil
	}
	return &m.ObjectMeta
}

// logListeners stands in for the Tunnel and DNS relay until P1.7 and P1.8:
// it logs each registration.
type logListeners struct{ log *slog.Logger }

func (l logListeners) Add(r nodeagent.Registration) {
	l.log.Info("registration", "pod", r.Binding.Namespace+"/"+r.Binding.PodName, "podUID", r.PodUID(),
		"spiffeID", r.Binding.SPIFFEID, "interface", r.Interface, "podIP", r.PodIP,
		"tunnelPort", r.TunnelPort, "dnsPort", r.DNSPort)
}

func (l logListeners) Remove(r nodeagent.Registration) {
	l.log.Info("registration removed", "podUID", r.PodUID(), "interface", r.Interface)
}

// apiEndpoints returns the API server's endpoint addresses (the kubernetes
// Service's EndpointSlices), falling back to the last known ones and to the
// client's own host.
type apiEndpoints struct {
	cs      kubernetes.Interface
	cfg     *rest.Config
	timeout time.Duration
	log     *slog.Logger
	mu      sync.Mutex
	last    []string
}

func (a *apiEndpoints) get() []string {
	ctx, cancel := context.WithTimeout(context.Background(), a.timeout)
	defer cancel()
	list, err := a.cs.DiscoveryV1().EndpointSlices(metav1.NamespaceDefault).List(ctx, metav1.ListOptions{
		LabelSelector: discoveryv1.LabelServiceName + "=kubernetes",
	})
	a.mu.Lock()
	defer a.mu.Unlock()
	if err == nil {
		var eps []string
		for _, s := range list.Items {
			for _, p := range s.Ports {
				if p.Port == nil {
					continue
				}
				for _, e := range s.Endpoints {
					for _, addr := range e.Addresses {
						eps = append(eps, net.JoinHostPort(addr, strconv.Itoa(int(*p.Port))))
					}
				}
			}
		}
		if len(eps) > 0 {
			a.last = eps
		}
	}
	if len(a.last) == 0 {
		host := a.cfg.Host
		if u, err := url.Parse(host); err == nil && u.Host != "" {
			host = u.Host
		}
		if _, _, err := net.SplitHostPort(host); err != nil {
			host = net.JoinHostPort(host, "443")
		}
		return []string{host}
	}
	return a.last
}
