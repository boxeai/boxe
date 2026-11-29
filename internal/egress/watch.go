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
	"k8s.io/client-go/metadata"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/cache"

	"github.com/samueltorres/boxe/api/v1alpha1"
	"github.com/samueltorres/boxe/internal/policy"
	"github.com/samueltorres/boxe/internal/policyschema"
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

// failingErr is the error of the last list or watch call, nil if it
// succeeded.
func (h *health) failingErr() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.failing
}

// ready says why the cache cannot be trusted, the failing call first (it
// names a LIST the gate refused).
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
//
// EgressPolicies are watched per generation of their CRD (the CRD skew
// guard, schema.go): a watch opened under one schema can keep delivering
// objects the API server decoded, and pruned, under it after the CRD
// changes. So every change of the CRD's generation replaces the EgressPolicy
// watch with a new one. Every LIST of it passes the LIST gate
// (internal/policyschema, D80): one unpaged response whose schema sentinel
// is intact, or nothing of it enters the cache, policies are unknown and the
// reflector lists again with its backoff. The sentinel in the cache must
// also stay intact.
type Watcher struct {
	TrustDomain string
	Log         *slog.Logger
	// Install is the install the policies are compiled for (the ingress
	// domain and audience, P4.6); the zero value is policy.DefaultInstall.
	Install policy.Install

	pods, sandboxes, crd cache.SharedIndexInformer
	podH, sbxH, crdH     *health
	onChange             func()
	// policyLW lists and watches EgressPolicies, unstructured, in all
	// namespaces.
	policyLW cache.ListerWatcherWithContext

	pmu   sync.Mutex
	ctx   context.Context
	polW  *policyWatch
	nPolW int

	mu   sync.Mutex
	memo map[string]*policy.Policy
	gen  uint64 // bumped with every change, which clears memo
}

// policyWatch is the EgressPolicy watch opened for one generation of the CRD.
type policyWatch struct {
	inf    cache.SharedIndexInformer
	h      *health
	crdGen int64
	cancel context.CancelFunc
	// rejected is the last LIST the gate refused, until a LIST is trusted:
	// for boxe-controller's report only (PolicyState), never decided from.
	rejected atomic.Pointer[rejectedList]
}

type rejectedList struct {
	items []unstructured.Unstructured
	err   error
}

// NewWatcher builds the informers. onChange is called (from informer
// goroutines) after every change to any of the objects.
func NewWatcher(cfg *rest.Config, trustDomain string, log *slog.Logger, onChange func()) (*Watcher, error) {
	mc, err := metadata.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}
	// EgressPolicies are watched unstructured, so that fields this build
	// does not know are seen (decodePolicy) rather than dropped.
	dc, err := dynamic.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}
	w := &Watcher{
		TrustDomain: trustDomain, Log: log, onChange: onChange,
		podH: &health{name: "Pod", log: log}, sbxH: &health{name: "Sandbox", log: log},
		crdH: &health{name: "EgressPolicy CRD", log: log},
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
	w.policyLW = &cache.ListWatch{
		ListWithContextFunc: func(ctx context.Context, o metav1.ListOptions) (runtime.Object, error) {
			return dc.Resource(policyGVR).Namespace(metav1.NamespaceAll).List(ctx, o)
		},
		WatchFuncWithContext: func(ctx context.Context, o metav1.ListOptions) (watch.Interface, error) {
			return dc.Resource(policyGVR).Namespace(metav1.NamespaceAll).Watch(ctx, o)
		},
	}
	// The one EgressPolicy CRD, metadata only, for its schema revision. The
	// field selector makes list and watch name it, so RBAC grants them by
	// resourceName.
	crdName := func(o *metav1.ListOptions) { o.FieldSelector = "metadata.name=" + v1alpha1.EgressPolicyCRDName }
	w.crd = cache.NewSharedIndexInformer(reportingListWatch(&cache.ListWatch{
		ListWithContextFunc: func(ctx context.Context, o metav1.ListOptions) (runtime.Object, error) {
			crdName(&o)
			return mc.Resource(crdGVR).List(ctx, o)
		},
		WatchFuncWithContext: func(ctx context.Context, o metav1.ListOptions) (watch.Interface, error) {
			crdName(&o)
			return mc.Resource(crdGVR).Watch(ctx, o)
		},
	}, w.crdH), &metav1.PartialObjectMetadata{}, 0, cache.Indexers{})
	for _, x := range w.informers() {
		if err := w.handle(x.inf, x.h); err != nil {
			return nil, err
		}
	}
	if _, err := w.crd.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    func(any) { w.crdChanged() },
		UpdateFunc: func(any, any) { w.crdChanged() },
		DeleteFunc: func(any) { w.crdChanged() },
	}); err != nil {
		return nil, err
	}
	return w, nil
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
	}{{w.pods, w.podH}, {w.sandboxes, w.sbxH}, {w.crd, w.crdH}}
}

// crdMeta is the EgressPolicy CRD as last watched, or nil when it does not
// exist.
func (w *Watcher) crdMeta() (*metav1.ObjectMeta, error) {
	obj, ok, err := w.crd.GetStore().GetByKey(v1alpha1.EgressPolicyCRDName)
	if err != nil || !ok {
		return nil, err
	}
	return metaOf(obj)
}

// crdChanged opens a new EgressPolicy watch when the CRD's generation
// differs from the one the current watch was opened under.
func (w *Watcher) crdChanged() {
	crd, err := w.crdMeta()
	if err != nil || crd == nil {
		return
	}
	w.pmu.Lock()
	defer w.pmu.Unlock()
	if w.ctx == nil || (w.polW != nil && w.polW.crdGen == crd.Generation) {
		return
	}
	if w.polW != nil {
		w.polW.cancel()
		w.Log.Info("EgressPolicy CRD changed; re-opening the EgressPolicy watch", "generation", crd.Generation)
	}
	w.nPolW++
	pw := &policyWatch{crdGen: crd.Generation}
	pw.h = &health{name: fmt.Sprintf("EgressPolicy (CRD generation %d)", crd.Generation), log: w.Log}
	h := pw.h
	inf := w.newPolicyInformer(pw)
	if err := w.handle(inf, h); err != nil {
		w.Log.Error("EgressPolicy watch not opened", "err", err)
		w.polW = nil
		return
	}
	ctx, cancel := context.WithCancel(w.ctx)
	pw.inf, pw.cancel = inf, cancel
	w.polW = pw
	go inf.RunWithContext(ctx)
	go func() {
		if cache.WaitForCacheSync(ctx.Done(), inf.HasSynced) {
			h.synced.Store(true)
			w.Log.Info("cache synced", "cache", h.name)
			w.changed()
		}
	}()
	go w.changed()
}

// newPolicyInformer is the EgressPolicy informer of pw, its LISTs gated
// (policyschema.ListWatch): a refused LIST is a list error, which marks pw.h
// failing until a LIST is trusted. WatchList stays off for it.
func (w *Watcher) newPolicyInformer(pw *policyWatch) cache.SharedIndexInformer {
	gated := policyschema.ListWatch(w.policyLW,
		func(l *unstructured.UnstructuredList, err error) {
			rj := &rejectedList{err: err}
			if l != nil {
				rj.items = l.Items
			}
			pw.rejected.Store(rj)
			w.changed()
		},
		func() { pw.rejected.Store(nil) })
	lw := cache.ToListWatcherWithWatchListSemantics(reportingListWatch(gated, pw.h), gated)
	return cache.NewSharedIndexInformer(lw, &unstructured.Unstructured{}, 0,
		cache.Indexers{cache.NamespaceIndex: cache.MetaNamespaceIndexFunc})
}

// cachedSentinel checks the schema sentinel as pw's cache holds it now: a
// delete or a pruned watch event after a trusted LIST.
func (pw *policyWatch) cachedSentinel() error {
	obj, ok, err := pw.inf.GetStore().GetByKey(v1alpha1.SchemaSentinelNamespace + "/" + v1alpha1.SchemaSentinelName)
	if err != nil {
		return err
	}
	if !ok {
		return policyschema.CheckSentinel(nil)
	}
	u, isU := obj.(*unstructured.Unstructured)
	if !isU {
		return fmt.Errorf("%w: unexpected %T in the EgressPolicy cache", policyschema.ErrSentinel, obj)
	}
	return policyschema.CheckSentinel(u)
}

func (w *Watcher) policyWatch() *policyWatch {
	w.pmu.Lock()
	defer w.pmu.Unlock()
	return w.polW
}

func (w *Watcher) changed() {
	w.mu.Lock()
	w.memo = nil
	w.gen++
	w.mu.Unlock()
	if w.onChange != nil {
		w.onChange()
	}
}

// Run starts the informers and marks each synced once it is. The
// EgressPolicy watch starts once the CRD has been seen.
func (w *Watcher) Run(ctx context.Context) {
	w.pmu.Lock()
	w.ctx = ctx
	w.pmu.Unlock()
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

// Ready implements Cluster.
func (w *Watcher) Ready() error { return errors.Join(w.podH.ready(), w.sbxH.ready()) }

// PoliciesReady reports whether the EgressPolicy cache can be trusted: the
// cluster's EgressPolicy CRD carries a schema revision at least
// v1alpha1.SchemaRevision, the watch was opened under the CRD's generation,
// is synced from a LIST the gate trusted and is healthy, and the schema
// sentinel in it is intact (the CRD skew guard, schema.go).
func (w *Watcher) PoliciesReady() error {
	_, err := w.readyPolicyWatch()
	return err
}

// readyPolicyWatch is the EgressPolicy watch, if policies can be decided.
func (w *Watcher) readyPolicyWatch() (*policyWatch, error) {
	if err := w.crdH.ready(); err != nil {
		return nil, err
	}
	crd, err := w.crdMeta()
	if err != nil {
		return nil, err
	}
	if err := checkSchemaRevision(crd); err != nil {
		return nil, err
	}
	pw := w.policyWatch()
	switch {
	case pw == nil:
		return nil, errors.New("EgressPolicy watch not open")
	case pw.crdGen != crd.Generation:
		return nil, fmt.Errorf("EgressPolicy watch opened under CRD generation %d, CRD is at %d", pw.crdGen, crd.Generation)
	}
	if err := pw.h.ready(); err != nil {
		return nil, err
	}
	if err := pw.cachedSentinel(); err != nil {
		return nil, err
	}
	return pw, nil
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
	pw, err := w.readyPolicyWatch()
	if err != nil {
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
	w.mu.Unlock()
	objs, err := pw.inf.GetIndexer().ByIndex(cache.NamespaceIndex, namespace)
	if err != nil {
		return nil, errors.Join(ErrPolicyUnknown, err)
	}
	all := make([]*v1alpha1.EgressPolicy, 0, len(objs))
	invalid := map[policy.PolicyRef][]string{}
	for _, o := range objs {
		u, ok := o.(*unstructured.Unstructured)
		if !ok {
			return nil, fmt.Errorf("%w: unexpected %T in the EgressPolicy cache", ErrPolicyUnknown, o)
		}
		if policyschema.IsSentinel(u.GetNamespace(), u.GetName()) {
			// Never a policy, whatever it selects.
			continue
		}
		p, problems := decodePolicy(u)
		if len(problems) > 0 {
			w.Log.Warn("EgressPolicy rejected: it holds what this gateway cannot decode", "namespace", p.Namespace, "name", p.Name, "problems", problems)
			invalid[policy.PolicyRef{Namespace: p.Namespace, Name: p.Name}] = problems
		}
		all = append(all, p)
	}
	selected, errs := policy.Select(all, namespace, labels)
	for _, e := range errs {
		w.Log.Warn("EgressPolicy selects nothing", "err", e)
	}
	p := policy.CompileInstall(w.Install.OrDefault(), selected, invalid)
	w.mu.Lock()
	if w.gen == gen {
		if w.memo == nil {
			w.memo = map[string]*policy.Policy{}
		}
		w.memo[key] = p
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
