//go:build linux

package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	eventsv1 "k8s.io/api/events/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	corelisters "k8s.io/client-go/listers/core/v1"
	networkinglisters "k8s.io/client-go/listers/networking/v1"
	"k8s.io/client-go/metadata"
	"k8s.io/client-go/metadata/metadatalister"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/boxeai/boxe/api/v1alpha1"
	"github.com/boxeai/boxe/internal/ciliumstatus"
	"github.com/boxeai/boxe/internal/decisionlog"
	"github.com/boxeai/boxe/internal/delivery"
	"github.com/boxeai/boxe/internal/dnsrelay"
	"github.com/boxeai/boxe/internal/enforce"
	"github.com/boxeai/boxe/internal/freshness"
	"github.com/boxeai/boxe/internal/installsettings"
	"github.com/boxeai/boxe/internal/nodeagent"
	"github.com/boxeai/boxe/internal/podnet"
	"github.com/boxeai/boxe/internal/policy"
	"github.com/boxeai/boxe/internal/runtimecheck"
	"github.com/boxeai/boxe/internal/sandboxbinding"
	"github.com/boxeai/boxe/internal/version"
)

var sandboxGVR = sandboxbinding.SandboxGVR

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
	runtimeClasses, err := installsettings.ParseRuntimeClasses(o.runtimeClasses)
	if err != nil {
		return fmt.Errorf("-sandbox-runtime-classes: %w", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	log.Info("boxe-node starting", "version", version.Version, "node", o.nodeName, "sandbox_runtime_classes", runtimeClasses)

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

	watches := &delivery.WatchHealth{}
	onEvent := cache.ResourceEventHandlerFuncs{
		AddFunc:    func(any) { watches.Event() },
		UpdateFunc: func(any, any) { watches.Event() },
		DeleteFunc: func(any) { watches.Event() },
	}
	// Freshness from positive proof. Every informer's watch is
	// wrapped, and the node's own Node is read every -heartbeat-interval
	// (10 s); while either proof is -stale-after (30 s) old the DNS relay
	// answers SERVFAIL and delivery refuses. The rule set and the Tunnel
	// are untouched.
	reg := decisionlog.NewRegistry()
	nodeMetrics := nodeagent.NewMetrics(reg)
	fresh := freshness.New(nil, log.With("component", "freshness"))
	if err := fresh.SetTiming(freshness.Timing{StaleAfter: o.staleAfter, HeartbeatEvery: o.heartbeatEvery, HeartbeatTimeout: o.heartbeatTimeout}); err != nil {
		return err
	}
	if o.narrowingWindow <= 0 {
		return fmt.Errorf("-narrowing-window must be positive")
	}
	if o.netpolCheck <= 0 {
		return fmt.Errorf("-networkpolicy-check must be positive")
	}
	if ft := fresh.Timing(); ft != (freshness.Timing{StaleAfter: freshness.StaleAfter, HeartbeatEvery: freshness.HeartbeatEvery, HeartbeatTimeout: freshness.HeartbeatTimeout}) || o.narrowingWindow != nodeagent.NarrowingWindow {
		log.Warn("fail-closed timings differ from the defaults (a test cluster)", "staleAfter", ft.StaleAfter.String(),
			"heartbeatInterval", ft.HeartbeatEvery.String(), "heartbeatTimeout", ft.HeartbeatTimeout.String(), "narrowingWindow", o.narrowingWindow.String())
	}
	var policiesRef atomic.Pointer[nodeagent.PolicyCache]
	fresh.OnChange = func(stale bool) {
		nodeMetrics.SetStale(stale)
		if p := policiesRef.Load(); p != nil && !stale {
			// The narrowing comparison runs against the re-listed policies.
			p.Changed()
		}
	}
	podLW := cache.NewFilteredListWatchFromClient(cs.CoreV1().RESTClient(), "pods", metav1.NamespaceAll, func(lo *metav1.ListOptions) {
		lo.FieldSelector = "spec.nodeName=" + o.nodeName
	})
	nsIdx := cache.Indexers{cache.NamespaceIndex: cache.MetaNamespaceIndexFunc}
	podInf := cache.NewSharedIndexInformer(fresh.Watch("pods").Wrap(podLW), &corev1.Pod{}, 0, nsIdx)
	podLister := corelisters.NewPodLister(podInf.GetIndexer())
	if _, err := podInf.AddEventHandler(handler); err != nil {
		return err
	}
	if _, err := podInf.AddEventHandler(onEvent); err != nil {
		return err
	}
	if err := podInf.SetWatchErrorHandlerWithContext(watches.Failed); err != nil {
		return err
	}
	sbxLW := &cache.ListWatch{
		ListWithContextFunc: func(ctx context.Context, lo metav1.ListOptions) (runtime.Object, error) {
			return mc.Resource(sandboxGVR).Namespace(metav1.NamespaceAll).List(ctx, lo)
		},
		WatchFuncWithContext: func(ctx context.Context, lo metav1.ListOptions) (watch.Interface, error) {
			return mc.Resource(sandboxGVR).Namespace(metav1.NamespaceAll).Watch(ctx, lo)
		},
	}
	sbxInf := cache.NewSharedIndexInformer(fresh.Watch("sandboxes").Wrap(sbxLW), &metav1.PartialObjectMetadata{}, 0, nsIdx)
	sbxLister := metadatalister.NewRuntimeObjectShim(metadatalister.New(sbxInf.GetIndexer(), sandboxGVR))
	if _, err := sbxInf.AddEventHandler(handler); err != nil {
		return err
	}
	if _, err := sbxInf.AddEventHandler(onEvent); err != nil {
		return err
	}
	if err := sbxInf.SetWatchErrorHandlerWithContext(watches.Failed); err != nil {
		return err
	}
	policyWatch := fresh.Watch("egresspolicies")
	watches.Synced = func() bool { return podInf.HasSynced() && sbxInf.HasSynced() }
	watches.Stale = fresh.Err
	go podInf.Run(ctx.Done())
	go sbxInf.Run(ctx.Done())
	go fresh.Run(ctx, func(ctx context.Context) error {
		_, err := cs.CoreV1().Nodes().Get(ctx, o.nodeName, metav1.GetOptions{})
		return err
	})
	log.Info("waiting for caches; the rule set is not touched until they sync")
	if !cache.WaitForCacheSync(ctx.Done(), podInf.HasSynced, sbxInf.HasSynced) {
		return ctx.Err()
	}

	install := policy.Install{IngressDomain: o.ingressDomain, IngressAudience: o.ingressAudience}
	if err := install.Validate(); err != nil {
		return err
	}
	tunnels, ic, err := startTunnel(ctx, o, cs, log)
	if err != nil {
		return err
	}
	defer tunnels.Close()
	// The Tunnel resets a Sandbox's tunnels when its policy narrows.
	narrowing := &nodeagent.Narrowing{
		Install: install, Reset: tunnels.ResetStreams, OnReset: nodeMetrics.OnReset,
		Window: o.narrowingWindow,
		Log:    log.With("component", "narrowing"),
	}
	defer narrowing.Close()
	policies, err := startPolicyCache(ctx, cfg, install, log, policyWatch, func(pc *nodeagent.PolicyCache) {
		pc.Stale = fresh.Err
		narrowing.Slots = func(ns string, labels map[string]string) ([]policy.Slot, error) {
			p, err := pc.Policy(ns, labels)
			if err != nil {
				return nil, err
			}
			return p.Slots(), nil
		}
		pc.OnChange = narrowing.Changed
		policiesRef.Store(pc)
	})
	if err != nil {
		return err
	}
	upstreams, err := dnsUpstreams(o)
	if err != nil {
		return err
	}
	if len(upstreams) == 0 {
		log.Error("DNS relay has no upstream resolvers; covered names get SERVFAIL")
	}
	log.Info("DNS relay upstreams", "upstreams", upstreams)
	relayMetrics := decisionlog.NewMetrics(reg, "dns-relay")
	events := &dnsrelay.Events{W: os.Stdout, Instance: o.instance, Node: o.nodeName, Metrics: relayMetrics}
	if o.eventRate > 0 {
		events.Limiter = &decisionlog.Limiter{Rate: o.eventRate, Burst: o.eventBurst, MaxKeys: 4096}
	}
	go events.Run(ctx, o.eventSummaryEvery)
	decisionlog.Serve(ctx, o.metricsListen, reg, log)
	relay := dnsrelay.New(dnsrelay.Config{
		Upstreams: upstreams, Policies: policies, Log: log, AttemptTimeout: o.dnsTimeout,
		Events: events,
	})
	defer relay.Close()
	deliv, err := startDelivery(ctx, o, pr, ic,
		&deliverySource{WatchHealth: watches, pods: podLister, sandboxes: sbxLister},
		reg, relayMetrics.ForComponent(reg, "ingress-delivery"), log)
	if err != nil {
		return err
	}
	notice := startNetpolNotice(ctx, o, cs, podLister, log)
	// The Tunnel before the narrowing tracker: a narrowing resets tunnels
	// the Tunnel already knows.
	listeners := fanout{relay, tunnels, narrowing, deliv, notice}
	health := &nodeagent.APIHealth{
		Endpoints: (&apiEndpoints{cs: cs, cfg: cfg, timeout: o.healthTimeout, log: log}).get,
		Ready: func(ctx context.Context) error {
			return cs.Discovery().RESTClient().Get().AbsPath("/readyz").Do(ctx).Error()
		},
		Timeout: o.healthTimeout, Attempts: 3, Pause: time.Second,
	}
	owner, err := enforce.ParseOwnerMode(o.tableOwner)
	if err != nil {
		return err
	}
	table := &enforce.Table{ListenerPorts: enforce.PortRange{Min: pr.Min, Max: pr.Max}, Owner: owner}
	if o.listenerAddress != "" {
		a, err := netip.ParseAddr(o.listenerAddress)
		if err != nil {
			return fmt.Errorf("-listener-address: %w", err)
		}
		table.ListenerAddr = a
	}
	go watchTable(ctx, table, o.tableCheck, poke, log)
	// A broken subscription is made again; meanwhile the periodic check
	// is the backstop. Each subscription pokes once, for what it missed.
	go enforce.Resubscribe(ctx, time.Second, time.Minute,
		func(ctx context.Context) error { poke(); return enforce.WatchKernel(ctx, poke) },
		func(err error, retryIn time.Duration) {
			log.Error("kernel change events lost; resubscribing, the periodic check covers meanwhile", "err", err, "retryIn", retryIn)
		})
	// With -cilium=legacy-host-routing the install states that Cilium
	// runs with legacy host routing; boxe-node believes the node's
	// cilium-agent, not the flag, and asks it again every 10 seconds.
	var ciliumHostRouting func() (string, error)
	switch o.cilium {
	case "refuse":
	case "legacy-host-routing":
		ciliumHostRouting = ciliumstatus.Cached(o.ciliumSocket, 10*time.Second, 3*time.Second)
	default:
		return fmt.Errorf("-cilium=%q: want refuse or legacy-host-routing", o.cilium)
	}
	taint := &nodeagent.NodeTaint{Client: cs, Node: o.nodeName}
	rec := &nodeagent.Reconciler{
		Config: nodeagent.Config{
			NodeName: o.nodeName, TrustDomain: o.trustDomain,
			ExemptNamespaces: splitList(o.exemptNamespaces), NodeInterfaces: splitList(o.nodeInterfaces),
			SandboxRuntimeClasses: runtimeClasses,
			// A privileged Sandbox pod is registered only when the
			// CRI runtime's handler for its RuntimeClass sets
			// privileged_without_host_devices.
			PrivilegedSafe: (&runtimecheck.Checker{CRI: cri, Kube: cs, TTL: time.Minute}).Safe,
		},
		Table: table,
		Taint: taint,
		// Cilium's devices keep the node tainted, whatever -node-interfaces
		// names, unless the install allows Cilium with legacy host routing
		// and the node's cilium-agent reports it.
		CiliumDevices:     func() ([]string, error) { return podnet.PresentLinks(nodeagent.CiliumDeviceNames) },
		CiliumHostRouting: ciliumHostRouting,
		Event:             taint.Event,
		Guard: &enforce.LinkGuard{AttachFailed: func(err error) {
			log.Warn("attaching boxe's TCX program to a pod interface failed; without it a tc qdisc on the interface is a bypass, and so is an egress hook without the to-Guest check", "err", err)
		}},
		Metrics:   nodeMetrics,
		Resolver:  &podnet.Resolver{CRI: cri, Timeout: 5 * time.Second},
		Health:    health,
		Listeners: listeners,
		Source:    &informerSource{pods: podLister, sandboxes: sbxLister},
		Uplinks:   podnet.Uplinks,
		Ports:     nodeagent.NewAllocator(pr, nil),
		Log:       log,
	}

	owned := table.Owned()
	log.Info("table ownership", "mode", owner, "owned", owned)
	for {
		res, err := rec.Reconcile(ctx)
		if table.Owned() != owned {
			owned = table.Owned()
			if !owned && owner == enforce.OwnerAuto {
				log.Warn("the kernel does not support owned, persistent nftables tables (6.9+); table inet boxe is built unowned, so any process with CAP_NET_ADMIN can change it until the next check repairs it")
			}
		}
		if owned {
			nodeMetrics.TableOwned.Set(1)
		} else {
			nodeMetrics.TableOwned.Set(0)
		}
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

// watchTable checks the table and the pod interfaces every interval and
// pokes the reconcile loop as soon as the table is missing, not as built,
// or holds other elements than were applied, or a pod interface has a
// bypass or is quarantined, so that it is repaired (and the node tainted
// meanwhile) without waiting for the next resync. The kernel's change
// events (enforce.WatchKernel) poke it sooner; this is the backstop.
func watchTable(ctx context.Context, t *enforce.Table, every time.Duration, poke func(), log *slog.Logger) {
	if every <= 0 {
		return
	}
	tick := time.NewTicker(every)
	defer tick.Stop()
	last := ""
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		// The same finding again pokes nothing: the reconcile it poked
		// acted on it, a failing reconcile retries on its own, and a
		// bypass that stays keeps its veth quarantined.
		why := checkNode(t)
		if why != "" && why != last {
			log.Debug("node check pokes the reconcile", "why", why)
			poke()
		}
		last = why
	}
}

// checkNode returns why the node needs a reconcile, or "".
func checkNode(t *enforce.Table) string {
	cur, err := t.Read()
	switch {
	case err != nil:
		return "reading the rule set: " + err.Error()
	case !cur.Exists:
		return "rule set missing"
	case !cur.Current:
		return "rule set not as built: " + cur.Mismatch
	}
	if a := t.Applied(); a != nil && !enforce.Diff(cur.Elements, a).Empty() {
		return "elements differ from those applied"
	}
	st := enforce.StateOf(cur.Elements)
	skip := map[string]bool{}
	for _, n := range append(st.NodeInterfaces, st.Exempt...) {
		skip[n] = true
	}
	found, err := enforce.ScanBypasses(func(n string) bool { return skip[n] })
	switch {
	case err != nil:
		return "bypass scan: " + err.Error()
	case len(found) > 0:
		var all []string
		for _, b := range found {
			all = append(all, b.String())
		}
		return "bypass: " + strings.Join(all, "; ")
	}
	if q, err := enforce.Quarantined(); err != nil || len(q) > 0 {
		return "quarantined interfaces"
	}
	return ""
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

// startNetpolNotice watches NetworkPolicies in every namespace and writes
// the Event that says a policy has no effect on the Sandbox pods it selects
// on this node (internal/nodeagent/netpolnotice.go). It is a report only: its watch is
// not part of the freshness proof, and nothing it does touches
// confinement.
func startNetpolNotice(ctx context.Context, o options, cs kubernetes.Interface, pods corelisters.PodLister, log *slog.Logger) *nodeagent.NetworkPolicyNotice {
	lw := cache.NewListWatchFromClient(cs.NetworkingV1().RESTClient(), "networkpolicies", metav1.NamespaceAll, fields.Everything())
	inf := cache.NewSharedIndexInformer(lw, &networkingv1.NetworkPolicy{}, 0, cache.Indexers{})
	lister := networkinglisters.NewNetworkPolicyLister(inf.GetIndexer())
	poke := make(chan struct{}, 1)
	pokeFn := func() {
		select {
		case poke <- struct{}{}:
		default:
		}
	}
	_, _ = inf.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    func(any) { pokeFn() },
		UpdateFunc: func(any, any) { pokeFn() },
	})
	n := &nodeagent.NetworkPolicyNotice{
		Node: o.nodeName,
		Policies: func() ([]*networkingv1.NetworkPolicy, bool) {
			if !inf.HasSynced() {
				return nil, false
			}
			ps, err := lister.List(labels.Everything())
			return ps, err == nil
		},
		PodLabels: func(ns, name string, uid types.UID) (map[string]string, bool) {
			p, err := pods.Pods(ns).Get(name)
			if err != nil || p.UID != uid {
				return nil, false
			}
			return p.Labels, true
		},
		Skipped: enforce.SkippedPrograms,
		Emit: func(ctx context.Context, ev *eventsv1.Event) error {
			_, err := cs.EventsV1().Events(ev.Namespace).Create(ctx, ev, metav1.CreateOptions{})
			return err
		},
		Log: log.With("component", "netpol-notice"),
	}
	go inf.Run(ctx.Done())
	go n.Run(ctx, o.netpolCheck, poke)
	return n
}

// fanout hands each registration to every consumer, in order.
type fanout []nodeagent.Listeners

func (f fanout) Add(r nodeagent.Registration) {
	for _, l := range f {
		l.Add(r)
	}
}

func (f fanout) Remove(r nodeagent.Registration) {
	for _, l := range f {
		l.Remove(r)
	}
}

// dnsUpstreams is -dns-upstreams, or the nameservers of -dns-resolv-conf.
// boxe-node runs with dnsPolicy ClusterFirstWithHostNet, so by default that
// is the cluster DNS Service, which is what the Guest's own resolv.conf
// names.
func dnsUpstreams(o options) ([]netip.AddrPort, error) {
	if o.dnsUpstreams != "" {
		return dnsrelay.ParseUpstreams(o.dnsUpstreams)
	}
	f, err := os.Open(o.dnsResolvConf)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return dnsrelay.ResolvConfUpstreams(f), nil
}

// startPolicyCache starts the EgressPolicy informer (all namespaces) and
// returns the cache the DNS relay reads. It does not wait for the sync:
// confinement must not depend on EgressPolicies being readable, and until
// they are, the relay denies.
//
// The policies are watched unstructured, not through a typed client, which
// would drop a field this build does not know: PolicyCache decodes them
// strictly, as the Egress Gateway does, and rejects such a policy as
// Invalid.
//
// hook is called with the cache before the informer starts, to install its
// consumers.
func startPolicyCache(ctx context.Context, cfg *rest.Config, install policy.Install, log *slog.Logger,
	fw *freshness.Watch, hook func(*nodeagent.PolicyCache)) (*nodeagent.PolicyCache, error) {
	dc, err := dynamic.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}
	gvr := v1alpha1.GroupVersion.WithResource("egresspolicies")
	pc := &nodeagent.PolicyCache{Log: log, Install: install}
	inner := &cache.ListWatch{
		ListWithContextFunc: func(ctx context.Context, o metav1.ListOptions) (runtime.Object, error) {
			return dc.Resource(gvr).Namespace(metav1.NamespaceAll).List(ctx, o)
		},
		WatchFuncWithContext: func(ctx context.Context, o metav1.ListOptions) (watch.Interface, error) {
			return dc.Resource(gvr).Namespace(metav1.NamespaceAll).Watch(ctx, o)
		},
	}
	report := func(err error) {
		if err != nil {
			pc.WatchFailed(err)
		} else {
			pc.WatchOK()
		}
	}
	lw := &cache.ListWatch{
		ListWithContextFunc: func(ctx context.Context, o metav1.ListOptions) (runtime.Object, error) {
			obj, err := inner.ListWithContext(ctx, o)
			report(err)
			return obj, err
		},
		WatchFuncWithContext: func(ctx context.Context, o metav1.ListOptions) (watch.Interface, error) {
			w, err := inner.WatchWithContext(ctx, o)
			report(err)
			return w, err
		},
	}
	inf := cache.NewSharedIndexInformer(fw.Wrap(lw), &unstructured.Unstructured{}, 0,
		cache.Indexers{cache.NamespaceIndex: cache.MetaNamespaceIndexFunc})
	if err := inf.SetWatchErrorHandler(func(r *cache.Reflector, err error) {
		pc.WatchFailed(err)
		cache.DefaultWatchErrorHandler(ctx, r, err)
	}); err != nil {
		return nil, err
	}
	if _, err := inf.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    func(any) { pc.Changed() },
		UpdateFunc: func(any, any) { pc.Changed() },
		DeleteFunc: func(any) { pc.Changed() },
	}); err != nil {
		return nil, err
	}
	idx := inf.GetIndexer()
	pc.List = func(ns string) ([]*unstructured.Unstructured, error) {
		objs, err := idx.ByIndex(cache.NamespaceIndex, ns)
		if err != nil {
			return nil, err
		}
		out := make([]*unstructured.Unstructured, 0, len(objs))
		for _, o := range objs {
			p, ok := o.(*unstructured.Unstructured)
			if !ok {
				return nil, fmt.Errorf("unexpected %T in the EgressPolicy cache", o)
			}
			out = append(out, p)
		}
		return out, nil
	}
	hook(pc)
	go inf.Run(ctx.Done())
	go func() {
		if cache.WaitForCacheSync(ctx.Done(), inf.HasSynced) {
			pc.Synced()
			log.Info("EgressPolicy cache synced")
		}
	}()
	return pc, nil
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
