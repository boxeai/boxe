package egress

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/metadata"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/cache"

	"github.com/boxeai/boxe/api/v1alpha1"
	"github.com/boxeai/boxe/internal/freshness"
	"github.com/boxeai/boxe/internal/policy"
	"github.com/boxeai/boxe/internal/sandboxbinding"
)

// SandboxGVR is agent-sandbox's Sandbox, as internal/sandboxbinding names it.
var SandboxGVR = sandboxbinding.SandboxGVR

const podUIDIndex = "uid"

// health tracks one informer: synced, and whether its last list or watch
// call failed. A failing watch makes the cache untrustworthy until a call
// succeeds again (a relist or a new watch).
type health struct {
	name    string
	log     *slog.Logger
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

// ready says why the cache cannot be trusted, the failing call first.
func (h *health) ready() error {
	h.mu.Lock()
	failing := h.failing
	h.mu.Unlock()
	if failing != nil {
		return fmt.Errorf("%s watch failing: %w", h.name, failing)
	}
	if !h.synced.Load() {
		return fmt.Errorf("%s cache not synced", h.name)
	}
	return nil
}

// reportingListWatch wraps lw so every list and watch call reports to h.
func reportingListWatch(lw cache.ListerWatcherWithContext, h *health) *cache.ListWatch {
	return &cache.ListWatch{
		ListWithContextFunc: func(ctx context.Context, o metav1.ListOptions) (runtime.Object, error) {
			obj, err := lw.ListWithContext(ctx, o)
			h.report(err)
			return obj, err
		},
		WatchFuncWithContext: func(ctx context.Context, o metav1.ListOptions) (watch.Interface, error) {
			w, err := lw.WatchWithContext(ctx, o)
			h.report(err)
			return w, err
		},
	}
}

// Watcher holds the gateway's watch caches: Pods and Sandboxes
// (metadata-only, all namespaces) and EgressPolicies (unstructured, all
// namespaces, so that a field this build does not know is seen and the
// policy rejected as Invalid rather than the field dropped). It implements
// Cluster and Policies.
//
// Staleness: a decision sees the objects as the watch last delivered them.
// While the watches are healthy that lags the API server by the event
// delivery latency (typically well under a second). A watch that errors
// marks its cache failing at once, and every decision is then refused
// (identity_state_unknown, policy_unknown) until a list or watch call
// succeeds. With a freshness tracker (WithFreshness, the gateway's), the
// view must also be proven fresh: every watch established and a heartbeat
// answered within its stale-after (internal/freshness); while it is not,
// every decision is refused the same way. So a connection that dies
// silently fails closed within stale-after, whatever client-go notices.
type Watcher struct {
	TrustDomain string
	Log         *slog.Logger

	pods, sandboxes, policies cache.SharedIndexInformer
	podH, sbxH, polH          *health
	onChange                  func()
	// fresh, if set, must judge the view fresh for anything to be decided.
	fresh *freshness.Tracker

	mu   sync.Mutex
	memo map[string]*policy.Policy
	// decoded holds each namespace's decoded policies, and compiled each
	// distinct selection's compiled policy (policy.SelectionKey), so
	// Sandboxes that differ only in boxe.dev/sandbox share one compile.
	decoded  map[string]decodedPolicies
	compiled map[string]*policy.Policy
	gen      uint64 // bumped with every change, which clears the three maps
}

type decodedPolicies struct {
	all     []*v1alpha1.EgressPolicy
	invalid map[policy.PolicyRef][]string
}

// WatcherOption configures NewWatcher.
type WatcherOption func(*Watcher)

// WithFreshness has t judge every watch the Watcher opens (one
// freshness.Watch each: Pod, Sandbox, EgressPolicy),
// and refuses every decision while t says the view is stale. The caller
// runs t's heartbeat.
func WithFreshness(t *freshness.Tracker) WatcherOption {
	return func(w *Watcher) { w.fresh = t }
}

// NewWatcher builds the informers. onChange is called (from informer
// goroutines) after every change to any of the objects.
func NewWatcher(cfg *rest.Config, trustDomain string, log *slog.Logger, onChange func(), opts ...WatcherOption) (*Watcher, error) {
	kc, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}
	mc, err := metadata.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}
	dc, err := dynamic.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}
	w := &Watcher{
		TrustDomain: trustDomain, Log: log, onChange: onChange,
		podH: &health{name: "Pod", log: log}, sbxH: &health{name: "Sandbox", log: log},
	}
	for _, o := range opts {
		o(w)
	}
	podLW := &cache.ListWatch{
		ListWithContextFunc: func(ctx context.Context, o metav1.ListOptions) (runtime.Object, error) {
			return kc.CoreV1().Pods(metav1.NamespaceAll).List(ctx, o)
		},
		WatchFuncWithContext: func(ctx context.Context, o metav1.ListOptions) (watch.Interface, error) {
			return kc.CoreV1().Pods(metav1.NamespaceAll).Watch(ctx, o)
		},
	}
	metaLW := func(gvr schema.GroupVersionResource) cache.ListerWatcherWithContext {
		return &cache.ListWatch{
			ListWithContextFunc: func(ctx context.Context, o metav1.ListOptions) (runtime.Object, error) {
				return mc.Resource(gvr).Namespace(metav1.NamespaceAll).List(ctx, o)
			},
			WatchFuncWithContext: func(ctx context.Context, o metav1.ListOptions) (watch.Interface, error) {
				return mc.Resource(gvr).Namespace(metav1.NamespaceAll).Watch(ctx, o)
			},
		}
	}
	nsIdx := cache.Indexers{cache.NamespaceIndex: cache.MetaNamespaceIndexFunc}
	w.pods = cache.NewSharedIndexInformer(reportingListWatch(w.tracked("Pod", podLW), w.podH), &corev1.Pod{}, 0,
		cache.Indexers{podUIDIndex: func(obj any) ([]string, error) {
			p, ok := podOf(obj)
			if !ok {
				return nil, fmt.Errorf("unexpected %T in Pod cache", obj)
			}
			return []string{string(p.UID)}, nil
		}})
	if err := w.pods.SetTransform(trimPod); err != nil {
		return nil, err
	}
	w.sandboxes = cache.NewSharedIndexInformer(reportingListWatch(w.tracked("Sandbox", metaLW(SandboxGVR)), w.sbxH), &metav1.PartialObjectMetadata{}, 0, nsIdx)
	// EgressPolicies are watched unstructured, so that fields this build
	// does not know are seen (decodePolicy) rather than dropped.
	w.watchPolicies(w.tracked("EgressPolicy", &cache.ListWatch{
		ListWithContextFunc: func(ctx context.Context, o metav1.ListOptions) (runtime.Object, error) {
			return dc.Resource(policyGVR).Namespace(metav1.NamespaceAll).List(ctx, o)
		},
		WatchFuncWithContext: func(ctx context.Context, o metav1.ListOptions) (watch.Interface, error) {
			return dc.Resource(policyGVR).Namespace(metav1.NamespaceAll).Watch(ctx, o)
		},
	}))
	for _, x := range w.informers() {
		if err := w.handle(x.inf, x.h); err != nil {
			return nil, err
		}
	}
	return w, nil
}

// tracked is lw judged by the freshness tracker as name, or lw without one.
func (w *Watcher) tracked(name string, lw cache.ListerWatcherWithContext) cache.ListerWatcherWithContext {
	if w.fresh == nil {
		return lw
	}
	return w.fresh.Watch(name).Wrap(lw)
}

// freshErr says why the view is stale, nil while it is fresh or no tracker
// judges it.
func (w *Watcher) freshErr() error {
	if w.fresh == nil {
		return nil
	}
	return w.fresh.Err()
}

// watchPolicies sets the EgressPolicy informer, from this list-watch.
func (w *Watcher) watchPolicies(lw cache.ListerWatcherWithContext) {
	w.polH = &health{name: "EgressPolicy", log: w.Log}
	w.policies = cache.NewSharedIndexInformer(reportingListWatch(lw, w.polH), &unstructured.Unstructured{}, 0,
		cache.Indexers{cache.NamespaceIndex: cache.MetaNamespaceIndexFunc})
}

// handle wires an informer's errors to h and its changes to changed.
func (w *Watcher) handle(inf cache.SharedIndexInformer, h *health) error {
	if err := inf.SetWatchErrorHandlerWithContext(func(ctx context.Context, r *cache.Reflector, err error) {
		h.report(err)
		cache.DefaultWatchErrorHandler(ctx, r, err)
	}); err != nil {
		return err
	}
	_, err := inf.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    func(any) { w.changed() },
		UpdateFunc: func(any, any) { w.changed() },
		DeleteFunc: func(any) { w.changed() },
	})
	return err
}

func (w *Watcher) informers() []struct {
	inf cache.SharedIndexInformer
	h   *health
} {
	return []struct {
		inf cache.SharedIndexInformer
		h   *health
	}{{w.pods, w.podH}, {w.sandboxes, w.sbxH}, {w.policies, w.polH}}
}

func (w *Watcher) changed() {
	w.mu.Lock()
	w.memo, w.decoded, w.compiled = nil, nil, nil
	w.gen++
	w.mu.Unlock()
	if w.onChange != nil {
		w.onChange()
	}
}

// Run starts the informers and marks each synced once it is.
func (w *Watcher) Run(ctx context.Context) {
	for _, x := range w.informers() {
		go x.inf.RunWithContext(ctx)
		go func() {
			if cache.WaitForCacheSync(ctx.Done(), x.inf.HasSynced) {
				x.h.synced.Store(true)
				w.Log.Info("cache synced", "cache", x.h.name)
				w.changed()
			}
		}()
	}
}

// Ready implements Cluster: the identity view (Pods, Sandboxes). It is not
// ready while the view is stale for any reason but the policy watch,
// which PoliciesReady judges (so it refuses as policy_unknown).
func (w *Watcher) Ready() error {
	var fresh error
	if w.fresh != nil {
		fresh = w.fresh.ErrIgnoring("EgressPolicy")
	}
	return errors.Join(fresh, w.podH.ready(), w.sbxH.ready())
}

// PoliciesReady reports whether the EgressPolicy cache can be trusted: the
// view is fresh (with a freshness tracker), and the watch is synced and
// healthy.
func (w *Watcher) PoliciesReady() error {
	if err := w.freshErr(); err != nil {
		return err
	}
	return w.polH.ready()
}

// Sandbox implements Cluster.
func (w *Watcher) Sandbox(namespace, name string) (*metav1.ObjectMeta, bool) {
	obj, ok, err := w.sandboxes.GetStore().GetByKey(namespace + "/" + name)
	if err != nil || !ok {
		return nil, false
	}
	m, err := metaOf(obj)
	return m, err == nil
}

// Pod implements Cluster. The cached Pod is trimmed to ObjectMeta,
// Spec.{RuntimeClassName,NodeName}, and Status.{Phase,PodIP,PodIPs}.
func (w *Watcher) Pod(namespace, name string) (*corev1.Pod, bool) {
	obj, ok, err := w.pods.GetStore().GetByKey(namespace + "/" + name)
	if err != nil || !ok {
		return nil, false
	}
	return podOf(obj)
}

// PodByUID implements Cluster.
func (w *Watcher) PodByUID(uid string) (*corev1.Pod, bool) {
	objs, err := w.pods.GetIndexer().ByIndex(podUIDIndex, uid)
	if err != nil || len(objs) != 1 {
		return nil, false
	}
	return podOf(objs[0])
}

func trimPod(obj any) (any, error) {
	p, ok := obj.(*corev1.Pod)
	if !ok {
		return obj, nil
	}
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:              p.Name,
			Namespace:         p.Namespace,
			UID:               p.UID,
			Labels:            p.Labels,
			Annotations:       p.Annotations,
			OwnerReferences:   p.OwnerReferences,
			DeletionTimestamp: p.DeletionTimestamp,
			ResourceVersion:   p.ResourceVersion,
		},
		Spec: corev1.PodSpec{
			RuntimeClassName: p.Spec.RuntimeClassName,
			NodeName:         p.Spec.NodeName,
		},
		Status: corev1.PodStatus{
			Phase:  p.Status.Phase,
			PodIP:  p.Status.PodIP,
			PodIPs: p.Status.PodIPs,
		},
	}, nil
}

func podOf(obj any) (*corev1.Pod, bool) {
	if t, ok := obj.(cache.DeletedFinalStateUnknown); ok {
		obj = t.Obj
	}
	p, ok := obj.(*corev1.Pod)
	if !ok {
		return nil, false
	}
	return p, true
}

func metaOf(obj any) (*metav1.ObjectMeta, error) {
	if t, ok := obj.(cache.DeletedFinalStateUnknown); ok {
		obj = t.Obj
	}
	m, ok := obj.(*metav1.PartialObjectMetadata)
	if !ok {
		return nil, fmt.Errorf("unexpected %T in a metadata cache", obj)
	}
	return &m.ObjectMeta, nil
}

// Policy implements Policies: policy.Compile of policy.Select over the
// cache, memoised until the next change to any watched object. A policy
// whose selector does not parse selects nothing (and is logged), as in
// policy.Select.
func (w *Watcher) Policy(namespace string, labels map[string]string) (*policy.Policy, error) {
	if err := w.PoliciesReady(); err != nil {
		return nil, errors.Join(ErrPolicyUnknown, err)
	}
	key := memoKey(namespace, labels)
	w.mu.Lock()
	if p, ok := w.memo[key]; ok {
		w.mu.Unlock()
		return p, nil
	}
	// A change delivered while this compiles must not leave the result,
	// computed from the older cache, memoised.
	gen := w.gen
	dec, haveDec := w.decoded[namespace]
	w.mu.Unlock()
	if !haveDec {
		objs, err := w.policies.GetIndexer().ByIndex(cache.NamespaceIndex, namespace)
		if err != nil {
			return nil, errors.Join(ErrPolicyUnknown, err)
		}
		dec = decodedPolicies{all: make([]*v1alpha1.EgressPolicy, 0, len(objs)), invalid: map[policy.PolicyRef][]string{}}
		for _, o := range objs {
			u, ok := o.(*unstructured.Unstructured)
			if !ok {
				return nil, fmt.Errorf("%w: unexpected %T in the EgressPolicy cache", ErrPolicyUnknown, o)
			}
			p, problems := decodePolicy(u)
			if len(problems) > 0 {
				w.Log.Warn("EgressPolicy rejected: it holds what this gateway cannot decode", "namespace", p.Namespace, "name", p.Name, "problems", problems)
				dec.invalid[policy.PolicyRef{Namespace: p.Namespace, Name: p.Name}] = problems
			}
			dec.all = append(dec.all, p)
		}
	}
	selected, errs := policy.Select(dec.all, namespace, labels)
	for _, e := range errs {
		w.Log.Warn("EgressPolicy selects nothing", "err", e)
	}
	skey := policy.SelectionKey(namespace, selected)
	w.mu.Lock()
	p, haveP := w.compiled[skey]
	if w.gen != gen {
		haveP = false
	}
	w.mu.Unlock()
	if !haveP {
		p = policy.CompileChecked(selected, dec.invalid)
	}
	w.mu.Lock()
	if w.gen == gen {
		if w.memo == nil {
			w.memo, w.decoded, w.compiled = map[string]*policy.Policy{}, map[string]decodedPolicies{}, map[string]*policy.Policy{}
		}
		w.memo[key], w.decoded[namespace], w.compiled[skey] = p, dec, p
	}
	w.mu.Unlock()
	return p, nil
}

func memoKey(namespace string, labels map[string]string) string {
	var b strings.Builder
	b.WriteString(namespace)
	for _, k := range slices.Sorted(maps.Keys(labels)) {
		b.WriteByte(0)
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(labels[k])
	}
	return b.String()
}

// LiveTables computes the server-name table of every Sandbox that could
// open a tunnel now (bound with an identity, pod not deleting), for
// Tables.SetLive. It returns false when a cache cannot be trusted, in which
// case the caller keeps what it had.
func (w *Watcher) LiveTables() (map[string]Table, map[string]*policy.Policy, bool) {
	if w.Ready() != nil || w.PoliciesReady() != nil {
		return nil, nil, false
	}
	tables, policies := map[string]Table{}, map[string]*policy.Policy{}
	for _, obj := range w.pods.GetStore().List() {
		pod, ok := podOf(obj)
		if !ok || pod.DeletionTimestamp != nil {
			continue
		}
		name := sandboxbinding.SandboxName(pod)
		if name == "" {
			continue
		}
		sbx, _ := w.Sandbox(pod.Namespace, name)
		b := sandboxbinding.Compute(pod, sbx, w.TrustDomain)
		if !b.State.HasIdentity() {
			continue
		}
		p, err := w.Policy(b.Namespace, b.SelectionLabels)
		if err != nil || !p.Selected() {
			continue
		}
		t := NewTable(p)
		tables[t.Key], policies[t.Key] = t, p
	}
	return tables, policies, true
}

// RunLive keeps tables.SetLive current: after each poke, debounced.
func RunLive(ctx context.Context, w *Watcher, tables *Tables, poke <-chan struct{}, debounce time.Duration) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-poke:
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(debounce):
		}
		if t, p, ok := w.LiveTables(); ok {
			tables.SetLive(t, p)
		}
	}
}
