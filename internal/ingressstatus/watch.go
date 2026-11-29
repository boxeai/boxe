package ingressstatus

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

	"github.com/samueltorres/boxe/api/v1alpha1"
	"github.com/samueltorres/boxe/internal/policyschema"
)

// PolicyGVR is IngressPolicy.
var PolicyGVR = v1alpha1.GroupVersion.WithResource("ingresspolicies")

var crdGVR = schema.GroupVersionResource{Group: "apiextensions.k8s.io", Version: "v1", Resource: "customresourcedefinitions"}

// health tracks one informer: synced, and its last list or watch error.
type health struct {
	name    string
	synced  atomic.Bool
	mu      sync.Mutex
	failing error
}

func (h *health) report(err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.failing = err
}

func (h *health) failingErr() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.failing
}

func (h *health) ready() error {
	if !h.synced.Load() {
		return fmt.Errorf("%s cache not synced", h.name)
	}
	if err := h.failingErr(); err != nil {
		return fmt.Errorf("%s watch failing: %w", h.name, err)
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

// Watcher holds boxe-controller's IngressPolicy caches: the IngressPolicy
// CRD (metadata only, by name) and IngressPolicies, unstructured, in all
// namespaces, as boxe-egress watches EgressPolicies (D25, D80):
//
//   - every LIST passes the LIST gate (policyschema.Ingress.ListWatch): one
//     unpaged response whose IngressPolicy schema sentinel is intact, or
//     nothing of it enters the cache and the reflector lists again;
//   - the sentinel in the cache must stay intact (a delete or a pruned watch
//     event after a trusted LIST);
//   - every change of the CRD's generation replaces the IngressPolicy watch
//     with a new one, because a watch opened under one schema can keep
//     delivering objects decoded under it.
//
// The Ingress Gateway does not watch through this: it reads IngressPolicies
// itself (internal/ingress).
type Watcher struct {
	Log *slog.Logger

	crd      cache.SharedIndexInformer
	crdH     *health
	policyLW cache.ListerWatcherWithContext
	onChange func()

	mu  sync.Mutex
	ctx context.Context
	pw  *policyWatch
}

type policyWatch struct {
	inf      cache.SharedIndexInformer
	h        *health
	crdGen   int64
	cancel   context.CancelFunc
	rejected atomic.Pointer[error]
}

// NewWatcher builds the informers. onChange is called (from informer
// goroutines) after every change.
func NewWatcher(cfg *rest.Config, log *slog.Logger, onChange func()) (*Watcher, error) {
	mc, err := metadata.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}
	dc, err := dynamic.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}
	policyLW := &cache.ListWatch{
		ListWithContextFunc: func(ctx context.Context, o metav1.ListOptions) (runtime.Object, error) {
			return dc.Resource(PolicyGVR).Namespace(metav1.NamespaceAll).List(ctx, o)
		},
		WatchFuncWithContext: func(ctx context.Context, o metav1.ListOptions) (watch.Interface, error) {
			return dc.Resource(PolicyGVR).Namespace(metav1.NamespaceAll).Watch(ctx, o)
		},
	}
	crdName := func(o *metav1.ListOptions) { o.FieldSelector = "metadata.name=" + v1alpha1.IngressPolicyCRDName }
	crdLW := &cache.ListWatch{
		ListWithContextFunc: func(ctx context.Context, o metav1.ListOptions) (runtime.Object, error) {
			crdName(&o)
			return mc.Resource(crdGVR).List(ctx, o)
		},
		WatchFuncWithContext: func(ctx context.Context, o metav1.ListOptions) (watch.Interface, error) {
			crdName(&o)
			return mc.Resource(crdGVR).Watch(ctx, o)
		},
	}
	return newWatcher(crdLW, policyLW, log, onChange)
}

func newWatcher(crdLW, policyLW cache.ListerWatcherWithContext, log *slog.Logger, onChange func()) (*Watcher, error) {
	w := &Watcher{Log: log, policyLW: policyLW, onChange: onChange, crdH: &health{name: "IngressPolicy CRD"}}
	w.crd = cache.NewSharedIndexInformer(reporting(crdLW, w.crdH), &metav1.PartialObjectMetadata{}, 0, cache.Indexers{})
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

func (w *Watcher) changed() {
	if w.onChange != nil {
		w.onChange()
	}
}

// Run starts the CRD informer; the IngressPolicy watch starts once the CRD
// has been seen.
func (w *Watcher) Run(ctx context.Context) {
	w.mu.Lock()
	w.ctx = ctx
	w.mu.Unlock()
	go w.crd.RunWithContext(ctx)
	go func() {
		if cache.WaitForCacheSync(ctx.Done(), w.crd.HasSynced) {
			w.crdH.synced.Store(true)
			w.changed()
		}
	}()
}

func (w *Watcher) crdGeneration() (int64, bool, error) {
	obj, ok, err := w.crd.GetStore().GetByKey(v1alpha1.IngressPolicyCRDName)
	if err != nil || !ok {
		return 0, false, err
	}
	m, isMeta := obj.(*metav1.PartialObjectMetadata)
	if !isMeta {
		return 0, false, fmt.Errorf("unexpected %T in the CRD cache", obj)
	}
	return m.Generation, true, nil
}

// crdChanged opens a new IngressPolicy watch when the CRD's generation
// differs from the one the current watch was opened under.
func (w *Watcher) crdChanged() {
	gen, ok, err := w.crdGeneration()
	if err != nil || !ok {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.ctx == nil || (w.pw != nil && w.pw.crdGen == gen) {
		return
	}
	if w.pw != nil {
		w.pw.cancel()
		w.Log.Info("IngressPolicy CRD changed; re-opening the IngressPolicy watch", "generation", gen)
	}
	pw := &policyWatch{crdGen: gen, h: &health{name: fmt.Sprintf("IngressPolicy (CRD generation %d)", gen)}}
	gated := policyschema.Ingress.ListWatch(w.policyLW,
		func(_ *unstructured.UnstructuredList, err error) {
			pw.rejected.Store(&err)
			w.changed()
		},
		func() { pw.rejected.Store(nil) })
	lw := cache.ToListWatcherWithWatchListSemantics(reporting(gated, pw.h), gated)
	inf := cache.NewSharedIndexInformer(lw, &unstructured.Unstructured{}, 0, cache.Indexers{})
	if err := w.handle(inf, pw.h); err != nil {
		w.Log.Error("IngressPolicy watch not opened", "err", err)
		w.pw = nil
		return
	}
	ctx, cancel := context.WithCancel(w.ctx)
	pw.inf, pw.cancel = inf, cancel
	w.pw = pw
	go inf.RunWithContext(ctx)
	go func() {
		if cache.WaitForCacheSync(ctx.Done(), inf.HasSynced) {
			pw.h.synced.Store(true)
			w.changed()
		}
	}()
	go w.changed()
}

// State is the controller's Input. It is an error while the caches cannot
// be read (the CRD not synced or absent, the watch not open, opened under
// an older generation, failing for another reason than the LIST gate, or
// not synced). While the gate refuses LISTs, or the cached sentinel is not
// intact, it carries SentinelErr and no policies: the controller writes
// nothing then.
func (w *Watcher) State() (Input, error) {
	if err := w.crdH.ready(); err != nil {
		return Input{}, err
	}
	gen, ok, err := w.crdGeneration()
	if err != nil {
		return Input{}, err
	}
	if !ok {
		return Input{}, fmt.Errorf("CRD %s not found", v1alpha1.IngressPolicyCRDName)
	}
	w.mu.Lock()
	pw := w.pw
	w.mu.Unlock()
	switch {
	case pw == nil:
		return Input{}, errors.New("IngressPolicy watch not open")
	case pw.crdGen != gen:
		return Input{}, fmt.Errorf("IngressPolicy watch opened under CRD generation %d, CRD is at %d", pw.crdGen, gen)
	}
	if rj := pw.rejected.Load(); rj != nil && errors.Is(pw.h.failingErr(), policyschema.ErrIngressSentinel) {
		return Input{SentinelErr: *rj}, nil
	}
	if err := pw.h.ready(); err != nil {
		return Input{}, err
	}
	in := Input{}
	obj, found, err := pw.inf.GetStore().GetByKey(v1alpha1.IngressSchemaSentinelNamespace + "/" + v1alpha1.IngressSchemaSentinelName)
	switch {
	case err != nil:
		return Input{}, err
	case !found:
		in.SentinelErr = policyschema.Ingress.CheckSentinel(nil)
	default:
		u, isU := obj.(*unstructured.Unstructured)
		if !isU {
			return Input{}, fmt.Errorf("unexpected %T in the IngressPolicy cache", obj)
		}
		in.SentinelErr = policyschema.Ingress.CheckSentinel(u)
	}
	if in.SentinelErr != nil {
		return in, nil
	}
	for _, o := range pw.inf.GetStore().List() {
		u, isU := o.(*unstructured.Unstructured)
		if !isU {
			return Input{}, fmt.Errorf("unexpected %T in the IngressPolicy cache", o)
		}
		if policyschema.Ingress.IsSentinel(u.GetNamespace(), u.GetName()) {
			continue
		}
		in.Policies = append(in.Policies, u)
	}
	return in, nil
}
