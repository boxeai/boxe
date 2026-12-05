package ingress

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sync"
	"sync/atomic"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/metadata"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/cache"

	"github.com/samueltorres/boxe/api/v1alpha1"
	"github.com/samueltorres/boxe/internal/freshness"
	"github.com/samueltorres/boxe/internal/ingresspolicy"
	"github.com/samueltorres/boxe/internal/policyschema"
	"github.com/samueltorres/boxe/internal/sandboxbinding"
)

// Cluster is what the gateway reads about Sandboxes, their pods and nodes:
// its watch caches.
type Cluster interface {
	// Ready is nil when the Pod, Sandbox and Node caches are synced and
	// their watches are not failing.
	Ready() error
	// Pod returns the pod namespace/name, or nil.
	Pod(namespace, name string) *corev1.Pod
	// PodsByClaimName returns the pods whose annotation
	// agents.x-k8s.io/claim-name is claim, in namespace.
	PodsByClaimName(namespace, claim string) []*corev1.Pod
	// Sandbox returns a Sandbox's metadata, or nil.
	Sandbox(namespace, name string) *metav1.ObjectMeta
	// NodeAddress returns the node's InternalIP (IPv4).
	NodeAddress(name string) (netip.Addr, bool)
}

// Policies is the IngressPolicy cache, under the CRD skew guard (P5.7).
type Policies interface {
	// PoliciesReady is nil when policies can be decided from the cache: it
	// is synced from a LIST the gate trusted, its watch was opened under the
	// IngressPolicy CRD's current generation and is not failing, and the
	// schema sentinel in it is intact. An error that is
	// policyschema.ErrUntrusted says the cache is not shown to be decoded
	// under the current schema (ingress_policy_untrusted); any other says it
	// cannot be read (policy_unknown).
	PoliciesReady() error
	// Policies returns every IngressPolicy in namespace but the schema
	// sentinel, or PoliciesReady's error: nothing is ever decided from an
	// untrusted cache.
	Policies(namespace string) ([]*v1alpha1.IngressPolicy, error)
}

// SandboxGVR is agent-sandbox's Sandbox, as internal/sandboxbinding names it.
var SandboxGVR = sandboxbinding.SandboxGVR

// PolicyGVR is IngressPolicy.
var PolicyGVR = v1alpha1.GroupVersion.WithResource("ingresspolicies")

const claimIndex = "claim-name"

// health tracks one informer: synced, and whether its last list or watch
// call failed (as boxe-egress's caches, P1.9).
type health struct {
	name string
	log  *slog.Logger
	// fresh, if set, is this informer's watch as the freshness tracker
	// judges it.
	fresh   *freshness.Watch
	synced  atomic.Bool
	mu      sync.Mutex
	failing error
}

func (h *health) report(err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	switch {
	case err != nil && h.failing == nil:
		h.log.Warn("watch failing; the gateway refuses what depends on it until it recovers", "cache", h.name, "err", err)
		h.failing = err
	case err != nil:
		h.failing = err
	case h.failing != nil:
		h.log.Info("watch recovered", "cache", h.name)
		h.failing = nil
	}
}

func (h *health) ready() error {
	if !h.synced.Load() {
		return fmt.Errorf("%s cache not synced", h.name)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.failing != nil {
		return fmt.Errorf("%s watch failing: %w", h.name, h.failing)
	}
	return nil
}

func reporting(list func(context.Context, metav1.ListOptions) (runtime.Object, error),
	watchFn func(context.Context, metav1.ListOptions) (watch.Interface, error), h *health) *cache.ListWatch {
	lw := &cache.ListWatch{
		ListWithContextFunc: func(ctx context.Context, o metav1.ListOptions) (runtime.Object, error) {
			obj, err := list(ctx, o)
			h.report(err)
			return obj, err
		},
		WatchFuncWithContext: func(ctx context.Context, o metav1.ListOptions) (watch.Interface, error) {
			w, err := watchFn(ctx, o)
			h.report(err)
			return w, err
		},
	}
	if h.fresh == nil {
		return lw
	}
	return h.fresh.Wrap(lw)
}

// Watcher holds the gateway's watch caches over all namespaces: Pods (full
// objects, trimmed to what the binding, the known-port rule, the creator
// stamp and routing read), Sandboxes (metadata only), Nodes (addresses
// only) and IngressPolicies. It implements Cluster and Policies.
//
// Staleness is the egress gateway's: decisions lag the API server by the
// watch delivery latency while healthy; a failing list or watch makes its
// cache unready at once and every decision depending on it is refused until
// a call succeeds again. With a freshness tracker (WithFreshness, the
// gateway's), the view must also be proven fresh (internal/freshness), or
// every decision is refused the same way.
//
// IngressPolicies are watched under the CRD skew guard, as boxe-egress
// watches EgressPolicies (D25, D80; policyschema.Watch, the one copy of
// that logic): the IngressPolicy CRD by name, a new IngressPolicy watch on
// every change of its generation, every LIST through the gate (one unpaged
// response holding an intact IngressPolicy schema sentinel) and the cached
// sentinel held intact. Until all of that holds, no IngressPolicy is read.
type Watcher struct {
	TrustDomain string
	Log         *slog.Logger

	pods, sandboxes, nodes cache.SharedIndexInformer
	podH, sbxH, nodeH      *health
	pol                    *policyschema.Watch
	// fresh, if set, must judge the view fresh for anything to be decided.
	fresh *freshness.Tracker

	mu        sync.Mutex
	memo      map[types.UID]convertedPolicy
	memoCache *policyschema.Cache
}

type convertedPolicy struct {
	rv string
	p  *v1alpha1.IngressPolicy
}

// WatcherOption configures NewWatcher.
type WatcherOption func(*Watcher)

// WithFreshness has t judge every watch the Watcher opens (Pod, Sandbox,
// Node, the IngressPolicy CRD, IngressPolicy), and refuses every decision
// while t says the view is stale. The caller runs t's heartbeat.
func WithFreshness(t *freshness.Tracker) WatcherOption {
	return func(w *Watcher) { w.fresh = t }
}

// NewWatcher builds the informers.
func NewWatcher(cfg *rest.Config, trustDomain string, log *slog.Logger, opts ...WatcherOption) (*Watcher, error) {
	cs, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}
	mc, err := metadata.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}
	w := &Watcher{
		TrustDomain: trustDomain, Log: log,
		podH: &health{name: "Pod", log: log}, sbxH: &health{name: "Sandbox", log: log},
		nodeH: &health{name: "Node", log: log},
	}
	for _, o := range opts {
		o(w)
	}
	if w.fresh != nil {
		for _, h := range []*health{w.podH, w.sbxH, w.nodeH} {
			h.fresh = w.fresh.Watch(h.name)
		}
	}
	nsIdx := cache.Indexers{cache.NamespaceIndex: cache.MetaNamespaceIndexFunc}
	w.pods = cache.NewSharedIndexInformer(reporting(
		func(ctx context.Context, o metav1.ListOptions) (runtime.Object, error) {
			return cs.CoreV1().Pods(metav1.NamespaceAll).List(ctx, o)
		},
		func(ctx context.Context, o metav1.ListOptions) (watch.Interface, error) {
			return cs.CoreV1().Pods(metav1.NamespaceAll).Watch(ctx, o)
		}, w.podH), &corev1.Pod{}, 0, cache.Indexers{claimIndex: func(obj any) ([]string, error) {
		p, ok := obj.(*corev1.Pod)
		if !ok {
			return nil, nil
		}
		if c := p.Annotations[sandboxbinding.AnnotationClaimName]; c != "" {
			return []string{p.Namespace + "/" + c}, nil
		}
		return nil, nil
	}})
	if err := w.pods.SetTransform(trimPod); err != nil {
		return nil, err
	}
	metaLW := func(gvr schema.GroupVersionResource, h *health) *cache.ListWatch {
		return reporting(
			func(ctx context.Context, o metav1.ListOptions) (runtime.Object, error) {
				return mc.Resource(gvr).Namespace(metav1.NamespaceAll).List(ctx, o)
			},
			func(ctx context.Context, o metav1.ListOptions) (watch.Interface, error) {
				return mc.Resource(gvr).Namespace(metav1.NamespaceAll).Watch(ctx, o)
			}, h)
	}
	w.sandboxes = cache.NewSharedIndexInformer(metaLW(SandboxGVR, w.sbxH), &metav1.PartialObjectMetadata{}, 0, nsIdx)
	w.nodes = cache.NewSharedIndexInformer(reporting(
		func(ctx context.Context, o metav1.ListOptions) (runtime.Object, error) {
			return cs.CoreV1().Nodes().List(ctx, o)
		},
		func(ctx context.Context, o metav1.ListOptions) (watch.Interface, error) {
			return cs.CoreV1().Nodes().Watch(ctx, o)
		}, w.nodeH), &corev1.Node{}, 0, cache.Indexers{})
	if err := w.nodes.SetTransform(trimNode); err != nil {
		return nil, err
	}
	// IngressPolicies unstructured, so that a field this build does not know
	// is seen (and the policy refused) rather than dropped; the CRD by name,
	// so RBAC grants it by resourceName.
	crdLW, policyLW, err := policyschema.ClientListWatches(cfg, PolicyGVR, v1alpha1.IngressPolicyCRDName)
	if err != nil {
		return nil, err
	}
	if w.fresh != nil {
		crdLW = w.fresh.Watch("IngressPolicy CRD").Wrap(crdLW)
		policyLW = w.fresh.Watch("IngressPolicy").Wrap(policyLW)
	}
	if err := w.watchPolicies(crdLW, policyLW); err != nil {
		return nil, err
	}
	for _, x := range w.all() {
		h := x.h
		if err := x.inf.SetWatchErrorHandlerWithContext(func(ctx context.Context, r *cache.Reflector, err error) {
			h.report(err)
			cache.DefaultWatchErrorHandler(ctx, r, err)
		}); err != nil {
			return nil, err
		}
	}
	return w, nil
}

// watchPolicies sets the IngressPolicy side from these list-watches, under
// the CRD skew guard.
func (w *Watcher) watchPolicies(crdLW, policyLW cache.ListerWatcherWithContext) error {
	pol, err := policyschema.NewWatch(policyschema.WatchConfig{
		Schema: policyschema.Ingress, CRDName: v1alpha1.IngressPolicyCRDName, CRD: crdLW, Policies: policyLW,
		Indexers: cache.Indexers{cache.NamespaceIndex: cache.MetaNamespaceIndexFunc}, Log: w.Log,
	})
	if err != nil {
		return err
	}
	w.pol = pol
	return nil
}

func (w *Watcher) all() []struct {
	inf cache.SharedIndexInformer
	h   *health
} {
	return []struct {
		inf cache.SharedIndexInformer
		h   *health
	}{{w.pods, w.podH}, {w.sandboxes, w.sbxH}, {w.nodes, w.nodeH}}
}

// Run starts the informers; each cache reports synced once its first list
// is in. The IngressPolicy watch opens once the CRD has been seen.
func (w *Watcher) Run(ctx context.Context) {
	w.pol.Run(ctx)
	for _, x := range w.all() {
		inf, h := x.inf, x.h
		go inf.RunWithContext(ctx)
		go func() {
			if cache.WaitForCacheSync(ctx.Done(), inf.HasSynced) {
				h.synced.Store(true)
				w.Log.Info("cache synced", "cache", h.name)
			}
		}()
	}
}

// trimPod keeps what the gateway reads: metadata (without managed fields),
// spec.nodeName, the containers' ports, status.phase and status.podIP.
func trimPod(obj any) (any, error) {
	p, ok := obj.(*corev1.Pod)
	if !ok {
		return obj, nil
	}
	out := &corev1.Pod{ObjectMeta: p.ObjectMeta}
	out.ManagedFields = nil
	out.Spec.NodeName = p.Spec.NodeName
	for _, c := range p.Spec.Containers {
		out.Spec.Containers = append(out.Spec.Containers, corev1.Container{Name: c.Name, Ports: c.Ports})
	}
	out.Status.Phase, out.Status.PodIP = p.Status.Phase, p.Status.PodIP
	return out, nil
}

func trimNode(obj any) (any, error) {
	n, ok := obj.(*corev1.Node)
	if !ok {
		return obj, nil
	}
	out := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: n.Name, UID: n.UID, ResourceVersion: n.ResourceVersion}}
	out.Status.Addresses = n.Status.Addresses
	return out, nil
}

// freshErr says why the view is stale, nil while it is fresh or no tracker
// judges it.
func (w *Watcher) freshErr() error {
	if w.fresh == nil {
		return nil
	}
	return w.fresh.Err()
}

// Ready implements Cluster: the identity view (Pods, Sandboxes, Nodes). It
// is not ready while the view is stale for any reason but the policy
// watches, which PoliciesReady judges (so those refuse as policy_unknown).
func (w *Watcher) Ready() error {
	var fresh error
	if w.fresh != nil {
		fresh = w.fresh.ErrIgnoring("IngressPolicy CRD", "IngressPolicy")
	}
	return errors.Join(fresh, w.podH.ready(), w.sbxH.ready(), w.nodeH.ready())
}

// PoliciesReady implements Policies. A stale view is not ready.
func (w *Watcher) PoliciesReady() error {
	if err := w.freshErr(); err != nil {
		return err
	}
	_, err := w.pol.Trusted()
	return err
}

// Pod implements Cluster.
func (w *Watcher) Pod(namespace, name string) *corev1.Pod {
	obj, ok, err := w.pods.GetStore().GetByKey(namespace + "/" + name)
	if err != nil || !ok {
		return nil
	}
	p, _ := obj.(*corev1.Pod)
	return p
}

// PodsByClaimName implements Cluster.
func (w *Watcher) PodsByClaimName(namespace, claim string) []*corev1.Pod {
	objs, err := w.pods.GetIndexer().ByIndex(claimIndex, namespace+"/"+claim)
	if err != nil {
		return nil
	}
	out := make([]*corev1.Pod, 0, len(objs))
	for _, o := range objs {
		if p, ok := o.(*corev1.Pod); ok {
			out = append(out, p)
		}
	}
	return out
}

// Sandbox implements Cluster.
func (w *Watcher) Sandbox(namespace, name string) *metav1.ObjectMeta {
	obj, ok, err := w.sandboxes.GetStore().GetByKey(namespace + "/" + name)
	if err != nil || !ok {
		return nil
	}
	m, err := meta(obj)
	if err != nil {
		return nil
	}
	return m
}

func meta(obj any) (*metav1.ObjectMeta, error) {
	switch o := obj.(type) {
	case *metav1.PartialObjectMetadata:
		return &o.ObjectMeta, nil
	case *unstructured.Unstructured:
		m := &metav1.ObjectMeta{Name: o.GetName(), Namespace: o.GetNamespace(), UID: o.GetUID(),
			OwnerReferences: o.GetOwnerReferences(), Labels: o.GetLabels(), Annotations: o.GetAnnotations(),
			DeletionTimestamp: o.GetDeletionTimestamp()}
		return m, nil
	}
	return nil, fmt.Errorf("unexpected object %T", obj)
}

// NodeAddress implements Cluster.
func (w *Watcher) NodeAddress(name string) (netip.Addr, bool) {
	obj, ok, err := w.nodes.GetStore().GetByKey(name)
	if err != nil || !ok {
		return netip.Addr{}, false
	}
	n, _ := obj.(*corev1.Node)
	if n == nil {
		return netip.Addr{}, false
	}
	return InternalIP(n)
}

// InternalIP is the node's first IPv4 InternalIP address
// (ingress-delivery.md, Transport).
func InternalIP(n *corev1.Node) (netip.Addr, bool) {
	for _, a := range n.Status.Addresses {
		if a.Type != corev1.NodeInternalIP {
			continue
		}
		if ip, err := netip.ParseAddr(a.Address); err == nil && ip.Is4() {
			return ip, true
		}
	}
	return netip.Addr{}, false
}

// Policies implements Policies. A policy that does not convert to this
// build's IngressPolicy (an unknown field, a wrong type) is replaced by one
// that fails validation and whose selector cannot be parsed, so it allows
// nothing and makes its namespace's denials PolicyInvalid.
//
// The schema sentinel is never a policy, whatever it selects. Conversions
// are memoised per object version within one IngressPolicy watch: a new
// watch (a CRD change) may serve the same version decoded under another
// schema, so it starts a new memo.
func (w *Watcher) Policies(namespace string) ([]*v1alpha1.IngressPolicy, error) {
	if err := w.freshErr(); err != nil {
		return nil, err
	}
	c, err := w.pol.Trusted()
	if err != nil {
		return nil, err
	}
	objs, err := c.Indexer().ByIndex(cache.NamespaceIndex, namespace)
	if err != nil {
		return nil, err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.memo == nil || w.memoCache != c {
		w.memo, w.memoCache = map[types.UID]convertedPolicy{}, c
	}
	out := make([]*v1alpha1.IngressPolicy, 0, len(objs))
	for _, o := range objs {
		u, ok := o.(*unstructured.Unstructured)
		if !ok {
			return nil, fmt.Errorf("unexpected %T in the IngressPolicy cache", o)
		}
		if policyschema.Ingress.IsSentinel(u.GetNamespace(), u.GetName()) {
			continue
		}
		if c, ok := w.memo[u.GetUID()]; ok && c.rv == u.GetResourceVersion() {
			out = append(out, c.p)
			continue
		}
		p := ConvertPolicy(u)
		if p.Spec.Rules == nil && w.Log != nil {
			w.Log.Warn("IngressPolicy refused: it does not convert to this build's API", "policy", u.GetNamespace()+"/"+u.GetName())
		}
		w.memo[u.GetUID()] = convertedPolicy{rv: u.GetResourceVersion(), p: p}
		out = append(out, p)
	}
	return out, nil
}

// ConvertPolicy converts strictly (unknown fields are an error); a policy
// that does not convert becomes one that allows nothing.
func ConvertPolicy(u *unstructured.Unstructured) *v1alpha1.IngressPolicy {
	p, err := ingresspolicy.Decode(u.Object)
	if err != nil {
		bad := &v1alpha1.IngressPolicy{ObjectMeta: metav1.ObjectMeta{Name: u.GetName(), Namespace: u.GetNamespace(), UID: u.GetUID()}}
		bad.Spec.SandboxSelector.MatchLabels = map[string]string{"!unconvertible": "!"}
		return bad
	}
	return p
}
