package policyschema

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/metadata"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/cache"
)

// CRDGVR is apiextensions' CustomResourceDefinition.
var CRDGVR = schema.GroupVersionResource{Group: "apiextensions.k8s.io", Version: "v1", Resource: "customresourcedefinitions"}

// health tracks one informer: synced, and whether its last list or watch
// call failed. A failing call makes the cache untrustworthy until a call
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
	case err != nil && h.failing == nil && h.log != nil:
		h.log.Warn("watch failing; nothing is decided from this cache until it recovers", "cache", h.name, "err", err)
	case err == nil && h.failing != nil && h.log != nil:
		h.log.Info("watch recovered", "cache", h.name)
	}
	h.failing = err
}

func (h *health) failingErr() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.failing
}

// ready says why the cache cannot be read, the failing call first (it names
// a LIST the gate refused, which is ErrUntrusted).
func (h *health) ready() error {
	if err := h.failingErr(); err != nil {
		return fmt.Errorf("%s watch failing: %w", h.name, err)
	}
	if !h.synced.Load() {
		return fmt.Errorf("%s cache not synced", h.name)
	}
	return nil
}

func reporting(lw cache.ListerWatcherWithContext, h *health) *cache.ListWatch {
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

// ClientListWatches are the list-watches a Watch of gvr needs against a real
// API server: the one CRD crdName, metadata only, named by field selector
// (so RBAC can grant get, list and watch on it by resourceName), and the
// policies, unstructured (so that fields this build does not know are seen,
// not dropped), in all namespaces.
func ClientListWatches(cfg *rest.Config, gvr schema.GroupVersionResource, crdName string) (crd, policies cache.ListerWatcherWithContext, err error) {
	mc, err := metadata.NewForConfig(cfg)
	if err != nil {
		return nil, nil, err
	}
	dc, err := dynamic.NewForConfig(cfg)
	if err != nil {
		return nil, nil, err
	}
	named := func(o *metav1.ListOptions) { o.FieldSelector = "metadata.name=" + crdName }
	crd = &cache.ListWatch{
		ListWithContextFunc: func(ctx context.Context, o metav1.ListOptions) (runtime.Object, error) {
			named(&o)
			return mc.Resource(CRDGVR).List(ctx, o)
		},
		WatchFuncWithContext: func(ctx context.Context, o metav1.ListOptions) (watch.Interface, error) {
			named(&o)
			return mc.Resource(CRDGVR).Watch(ctx, o)
		},
	}
	policies = &cache.ListWatch{
		ListWithContextFunc: func(ctx context.Context, o metav1.ListOptions) (runtime.Object, error) {
			return dc.Resource(gvr).Namespace(metav1.NamespaceAll).List(ctx, o)
		},
		WatchFuncWithContext: func(ctx context.Context, o metav1.ListOptions) (watch.Interface, error) {
			return dc.Resource(gvr).Namespace(metav1.NamespaceAll).Watch(ctx, o)
		},
	}
	return crd, policies, nil
}

// WatchConfig configures a Watch.
type WatchConfig struct {
	Schema *Schema
	// CRDName is the policy kind's CRD.
	CRDName string
	// CRD lists and watches that CRD as metadata (PartialObjectMetadata);
	// Policies lists and watches the policies, unstructured. See
	// ClientListWatches.
	CRD, Policies cache.ListerWatcherWithContext
	// Indexers of each policy cache.
	Indexers cache.Indexers
	Log      *slog.Logger
	// OnChange, if not nil, is called (from informer goroutines) after
	// every change to the CRD, the policies, or whether they can be
	// trusted.
	OnChange func()
}

// Watch is the CRD skew guard over one policy kind (D25, D80, and P5.7 for
// IngressPolicy): the one place its trust logic lives, for boxe-egress,
// boxe-controller and boxe-ingress.
//
//   - The kind's CRD is watched by name.
//   - The policies are watched per generation of that CRD: a watch opened
//     under one schema can keep delivering objects the API server decoded,
//     and pruned, under it after the CRD changes, so every change of the
//     generation replaces the policy watch with a new one.
//   - Every LIST of a policy watch passes the LIST gate (Schema.ListWatch):
//     one unpaged response whose schema sentinel is intact, or nothing of it
//     enters the cache and the reflector lists again with its backoff.
//   - The sentinel in the cache must stay intact (a delete, or a pruned watch
//     event, after a trusted LIST).
//
// A component decides from the policies only through Trusted. What a CRD
// revision means (EgressPolicy's schema-revision annotation) is the
// caller's check, on CRD.
type Watch struct {
	schema   *Schema
	crdName  string
	log      *slog.Logger
	onChange func()
	policyLW cache.ListerWatcherWithContext
	indexers cache.Indexers

	crd  cache.SharedIndexInformer
	crdH *health

	mu     sync.Mutex
	ctx    context.Context
	cur    *Cache
	opened int
}

// Cache is the policy watch opened under one generation of the CRD.
type Cache struct {
	schema   *Schema
	inf      cache.SharedIndexInformer
	h        *health
	gen      int64
	cancel   context.CancelFunc
	rejected atomic.Pointer[Rejected]
}

// Rejected is a LIST the gate refused: its items, as served, and why.
type Rejected struct {
	Items []unstructured.Unstructured
	Err   error
}

// NewWatch builds the CRD informer. Nothing runs until Run.
func NewWatch(c WatchConfig) (*Watch, error) {
	if c.Indexers == nil {
		c.Indexers = cache.Indexers{}
	}
	w := &Watch{schema: c.Schema, crdName: c.CRDName, log: c.Log, onChange: c.OnChange, policyLW: c.Policies, indexers: c.Indexers,
		crdH: &health{name: c.Schema.Kind + " CRD", log: c.Log}}
	w.crd = cache.NewSharedIndexInformer(reporting(c.CRD, w.crdH), &metav1.PartialObjectMetadata{}, 0, cache.Indexers{})
	if err := w.handle(w.crd, w.crdH); err != nil {
		return nil, err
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
func (w *Watch) handle(inf cache.SharedIndexInformer, h *health) error {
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

func (w *Watch) changed() {
	if w.onChange != nil {
		w.onChange()
	}
}

// Run starts the CRD informer; the policy watch opens once the CRD has been
// seen.
func (w *Watch) Run(ctx context.Context) {
	w.mu.Lock()
	w.ctx = ctx
	w.mu.Unlock()
	go w.crd.RunWithContext(ctx)
	go func() {
		if cache.WaitForCacheSync(ctx.Done(), w.crd.HasSynced) {
			w.crdH.synced.Store(true)
			if w.log != nil {
				w.log.Info("cache synced", "cache", w.crdH.name)
			}
			// The CRD may have been delivered before Run set ctx.
			w.crdChanged()
			w.changed()
		}
	}()
}

// CRD is the CRD as last watched, nil when it does not exist; an error
// while the CRD cache is not synced or its watch is failing.
func (w *Watch) CRD() (*metav1.ObjectMeta, error) {
	if err := w.crdH.ready(); err != nil {
		return nil, err
	}
	return w.crdMeta()
}

func (w *Watch) crdMeta() (*metav1.ObjectMeta, error) {
	obj, ok, err := w.crd.GetStore().GetByKey(w.crdName)
	if err != nil || !ok {
		return nil, err
	}
	if t, isT := obj.(cache.DeletedFinalStateUnknown); isT {
		obj = t.Obj
	}
	m, isMeta := obj.(*metav1.PartialObjectMetadata)
	if !isMeta {
		return nil, fmt.Errorf("unexpected %T in the %s CRD cache", obj, w.schema.Kind)
	}
	return &m.ObjectMeta, nil
}

// crdChanged opens a new policy watch when the CRD's generation differs
// from the one the current watch was opened under.
func (w *Watch) crdChanged() {
	crd, err := w.crdMeta()
	if err != nil || crd == nil {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.ctx == nil || (w.cur != nil && w.cur.gen == crd.Generation) {
		return
	}
	if w.cur != nil {
		w.cur.cancel()
		if w.log != nil {
			w.log.Info(w.schema.Kind+" CRD changed; re-opening the "+w.schema.Kind+" watch", "generation", crd.Generation)
		}
	}
	c := &Cache{schema: w.schema, gen: crd.Generation,
		h: &health{name: fmt.Sprintf("%s (CRD generation %d)", w.schema.Kind, crd.Generation), log: w.log}}
	gated := w.schema.ListWatch(w.policyLW,
		func(l *unstructured.UnstructuredList, err error) {
			rj := &Rejected{Err: err}
			if l != nil {
				rj.Items = l.Items
			}
			c.rejected.Store(rj)
			w.changed()
		},
		func() { c.rejected.Store(nil) })
	// WatchList stays off for the gated informer (Schema.ListWatch).
	lw := cache.ToListWatcherWithWatchListSemantics(reporting(gated, c.h), gated)
	inf := cache.NewSharedIndexInformer(lw, &unstructured.Unstructured{}, 0, w.indexers)
	if err := w.handle(inf, c.h); err != nil {
		if w.log != nil {
			w.log.Error(w.schema.Kind+" watch not opened", "err", err)
		}
		w.cur = nil
		return
	}
	ctx, cancel := context.WithCancel(w.ctx)
	c.inf, c.cancel = inf, cancel
	w.cur = c
	w.opened++
	go inf.RunWithContext(ctx)
	go func() {
		if cache.WaitForCacheSync(ctx.Done(), inf.HasSynced) {
			c.h.synced.Store(true)
			if w.log != nil {
				w.log.Info("cache synced", "cache", c.h.name)
			}
			w.changed()
		}
	}()
	go w.changed()
}

// Opened is how many policy watches have been opened, one per CRD
// generation seen.
func (w *Watch) Opened() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.opened
}

// Current is the policy watch opened under the CRD's current generation.
// It is an error while the CRD cache cannot be read or no watch is open, and
// ErrUntrusted while the CRD does not exist or the open watch was opened
// under another generation.
func (w *Watch) Current() (*Cache, error) {
	crd, err := w.CRD()
	if err != nil {
		return nil, err
	}
	if crd == nil {
		return nil, fmt.Errorf("%w: CRD %s not found", ErrUntrusted, w.crdName)
	}
	w.mu.Lock()
	c := w.cur
	w.mu.Unlock()
	switch {
	case c == nil:
		return nil, fmt.Errorf("%s watch not open", w.schema.Kind)
	case c.gen != crd.Generation:
		return nil, fmt.Errorf("%w: %s watch opened under CRD generation %d, CRD is at %d", ErrUntrusted, w.schema.Kind, c.gen, crd.Generation)
	}
	return c, nil
}

// Trusted is the policy cache, when policies can be decided from it: the
// watch was opened under the CRD's current generation, is synced from a
// LIST the gate trusted and is healthy, and the sentinel in it is intact.
// Each error that says the schema is not shown current is ErrUntrusted.
func (w *Watch) Trusted() (*Cache, error) {
	c, err := w.Current()
	if err != nil {
		return nil, err
	}
	if err := c.Ready(); err != nil {
		return nil, err
	}
	return c, nil
}

// Indexer is the cache's objects, unstructured, the sentinel included.
func (c *Cache) Indexer() cache.Indexer { return c.inf.GetIndexer() }

// Healthy says whether the cache is synced from a trusted LIST and its watch
// is not failing; a LIST the gate refused makes it ErrUntrusted.
func (c *Cache) Healthy() error { return c.h.ready() }

// Sentinel checks the schema sentinel as the cache holds it now.
func (c *Cache) Sentinel() error {
	obj, ok, err := c.inf.GetStore().GetByKey(c.schema.Namespace + "/" + c.schema.Name)
	if err != nil {
		return err
	}
	if !ok {
		return c.schema.CheckSentinel(nil)
	}
	u, isU := obj.(*unstructured.Unstructured)
	if !isU {
		return fmt.Errorf("%w: unexpected %T in the %s cache", c.schema.Err, obj, c.schema.Kind)
	}
	return c.schema.CheckSentinel(u)
}

// Ready is Healthy, then Sentinel.
func (c *Cache) Ready() error {
	if err := c.Healthy(); err != nil {
		return err
	}
	return c.Sentinel()
}

// Refused is the last LIST the gate refused, while that refusal is why the
// watch fails; nil otherwise. It is for reporting (boxe-controller's view of
// what the gateways decide none of), never for deciding.
func (c *Cache) Refused() *Rejected {
	rj := c.rejected.Load()
	if rj == nil || !errors.Is(c.h.failingErr(), c.schema.Err) {
		return nil
	}
	return rj
}
