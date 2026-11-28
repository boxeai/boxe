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
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/runtime/serializer"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/metadata"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/cache"

	"github.com/samueltorres/boxe/api/v1alpha1"
	"github.com/samueltorres/boxe/internal/policy"
	"github.com/samueltorres/boxe/internal/sandboxbinding"
)

// SandboxGVR is agent-sandbox's Sandbox.
var SandboxGVR = schema.GroupVersionResource{Group: "agents.x-k8s.io", Version: "v1beta1", Resource: "sandboxes"}

var podGVR = schema.GroupVersionResource{Version: "v1", Resource: "pods"}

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
// (metadata-only, all namespaces) and EgressPolicies. It implements Cluster
// and Policies.
//
// Staleness: a decision sees the objects as the watch last delivered them.
// While the watches are healthy that lags the API server by the event
// delivery latency (typically well under a second). A watch that errors
// marks its cache failing at once, and every CONNECT is then refused
// (identity_state_unknown, policy_unknown) until a list or watch call
// succeeds. A connection that dies silently is detected by client-go's
// HTTP/2 health check (ping after 30 s idle, 15 s timeout), so the worst
// case before failing closed is about 45 s plus the delivery latency.
type Watcher struct {
	TrustDomain string
	Log         *slog.Logger

	pods, sandboxes, policies cache.SharedIndexInformer
	podH, sbxH, polH          *health
	onChange                  func()

	mu   sync.Mutex
	memo map[string]*policy.Policy
}

// NewWatcher builds the informers. onChange is called (from informer
// goroutines) after every change to any of the objects.
func NewWatcher(cfg *rest.Config, trustDomain string, log *slog.Logger, onChange func()) (*Watcher, error) {
	mc, err := metadata.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}
	scheme := runtime.NewScheme()
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		return nil, err
	}
	rc := rest.CopyConfig(cfg)
	rc.GroupVersion = &v1alpha1.GroupVersion
	rc.APIPath = "/apis"
	rc.NegotiatedSerializer = serializer.NewCodecFactory(scheme).WithoutConversion()
	pc, err := rest.RESTClientFor(rc)
	if err != nil {
		return nil, err
	}
	w := &Watcher{
		TrustDomain: trustDomain, Log: log, onChange: onChange,
		podH: &health{name: "Pod", log: log}, sbxH: &health{name: "Sandbox", log: log}, polH: &health{name: "EgressPolicy", log: log},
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
	w.pods = cache.NewSharedIndexInformer(reportingListWatch(metaLW(podGVR), w.podH), &metav1.PartialObjectMetadata{}, 0,
		cache.Indexers{podUIDIndex: func(obj any) ([]string, error) {
			m, err := metaOf(obj)
			if err != nil {
				return nil, err
			}
			return []string{string(m.UID)}, nil
		}})
	w.sandboxes = cache.NewSharedIndexInformer(reportingListWatch(metaLW(SandboxGVR), w.sbxH), &metav1.PartialObjectMetadata{}, 0, nsIdx)
	w.policies = cache.NewSharedIndexInformer(
		reportingListWatch(cache.ToListerWatcherWithContext(cache.NewListWatchFromClient(pc, "egresspolicies", metav1.NamespaceAll, fields.Everything())), w.polH),
		&v1alpha1.EgressPolicy{}, 0, nsIdx)
	for _, x := range []struct {
		inf cache.SharedIndexInformer
		h   *health
	}{{w.pods, w.podH}, {w.sandboxes, w.sbxH}, {w.policies, w.polH}} {
		h := x.h
		if err := x.inf.SetWatchErrorHandlerWithContext(func(ctx context.Context, r *cache.Reflector, err error) {
			h.report(err)
			cache.DefaultWatchErrorHandler(ctx, r, err)
		}); err != nil {
			return nil, err
		}
		if _, err := x.inf.AddEventHandler(cache.ResourceEventHandlerFuncs{
			AddFunc:    func(any) { w.changed() },
			UpdateFunc: func(any, any) { w.changed() },
			DeleteFunc: func(any) { w.changed() },
		}); err != nil {
			return nil, err
		}
	}
	return w, nil
}

func (w *Watcher) changed() {
	w.mu.Lock()
	w.memo = nil
	w.mu.Unlock()
	if w.onChange != nil {
		w.onChange()
	}
}

// Run starts the informers and marks each synced once it is.
func (w *Watcher) Run(ctx context.Context) {
	for _, x := range []struct {
		inf cache.SharedIndexInformer
		h   *health
	}{{w.pods, w.podH}, {w.sandboxes, w.sbxH}, {w.policies, w.polH}} {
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

// Ready implements Cluster.
func (w *Watcher) Ready() error { return errors.Join(w.podH.ready(), w.sbxH.ready()) }

// PoliciesReady reports whether the EgressPolicy cache can be trusted.
func (w *Watcher) PoliciesReady() error { return w.polH.ready() }

// Sandbox implements Cluster.
func (w *Watcher) Sandbox(namespace, name string) (*metav1.ObjectMeta, bool) {
	obj, ok, err := w.sandboxes.GetStore().GetByKey(namespace + "/" + name)
	if err != nil || !ok {
		return nil, false
	}
	m, err := metaOf(obj)
	return m, err == nil
}

// Pod implements Cluster. The Pod has metadata only: the gateway uses
// deletionTimestamp for "active" and no status or spec field.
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

func podOf(obj any) (*corev1.Pod, bool) {
	m, err := metaOf(obj)
	if err != nil {
		return nil, false
	}
	return &corev1.Pod{ObjectMeta: *m}, true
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
	if err := w.polH.ready(); err != nil {
		return nil, errors.Join(ErrPolicyUnknown, err)
	}
	key := memoKey(namespace, labels)
	w.mu.Lock()
	if p, ok := w.memo[key]; ok {
		w.mu.Unlock()
		return p, nil
	}
	w.mu.Unlock()
	objs, err := w.policies.GetIndexer().ByIndex(cache.NamespaceIndex, namespace)
	if err != nil {
		return nil, errors.Join(ErrPolicyUnknown, err)
	}
	all := make([]*v1alpha1.EgressPolicy, 0, len(objs))
	for _, o := range objs {
		p, ok := o.(*v1alpha1.EgressPolicy)
		if !ok {
			return nil, fmt.Errorf("%w: unexpected %T in the EgressPolicy cache", ErrPolicyUnknown, o)
		}
		all = append(all, p)
	}
	selected, errs := policy.Select(all, namespace, labels)
	for _, e := range errs {
		w.Log.Warn("EgressPolicy selects nothing", "err", e)
	}
	p := policy.Compile(selected)
	w.mu.Lock()
	if w.memo == nil {
		w.memo = map[string]*policy.Policy{}
	}
	w.memo[key] = p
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
