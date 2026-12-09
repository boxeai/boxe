package ingressstatus

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/cache"

	"github.com/boxeai/boxe/api/v1alpha1"
)

// PolicyGVR is IngressPolicy.
var PolicyGVR = v1alpha1.GroupVersion.WithResource("ingresspolicies")

// Watcher holds boxe-controller's IngressPolicy cache: IngressPolicies,
// unstructured (so a field this build does not know is seen, and the policy
// reported Invalid, rather than dropped), in all namespaces.
type Watcher struct {
	Log      *slog.Logger
	inf      cache.SharedIndexInformer
	onChange func()

	synced  atomic.Bool
	mu      sync.Mutex
	failing error
}

// NewWatcher builds the informer. onChange is called (from informer
// goroutines) after every change.
func NewWatcher(cfg *rest.Config, log *slog.Logger, onChange func()) (*Watcher, error) {
	dc, err := dynamic.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}
	return newWatcher(&cache.ListWatch{
		ListWithContextFunc: func(ctx context.Context, o metav1.ListOptions) (runtime.Object, error) {
			return dc.Resource(PolicyGVR).Namespace(metav1.NamespaceAll).List(ctx, o)
		},
		WatchFuncWithContext: func(ctx context.Context, o metav1.ListOptions) (watch.Interface, error) {
			return dc.Resource(PolicyGVR).Namespace(metav1.NamespaceAll).Watch(ctx, o)
		},
	}, log, onChange)
}

func newWatcher(lw cache.ListerWatcherWithContext, log *slog.Logger, onChange func()) (*Watcher, error) {
	w := &Watcher{Log: log, onChange: onChange}
	reported := &cache.ListWatch{
		ListWithContextFunc: func(ctx context.Context, o metav1.ListOptions) (runtime.Object, error) {
			obj, err := lw.ListWithContext(ctx, o)
			w.report(err)
			return obj, err
		},
		WatchFuncWithContext: func(ctx context.Context, o metav1.ListOptions) (watch.Interface, error) {
			wi, err := lw.WatchWithContext(ctx, o)
			w.report(err)
			return wi, err
		},
	}
	w.inf = cache.NewSharedIndexInformer(reported, &unstructured.Unstructured{}, 0, cache.Indexers{})
	if err := w.inf.SetWatchErrorHandlerWithContext(func(ctx context.Context, r *cache.Reflector, err error) {
		w.report(err)
		cache.DefaultWatchErrorHandler(ctx, r, err)
	}); err != nil {
		return nil, err
	}
	if _, err := w.inf.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    func(any) { w.changed() },
		UpdateFunc: func(any, any) { w.changed() },
		DeleteFunc: func(any) { w.changed() },
	}); err != nil {
		return nil, err
	}
	return w, nil
}

func (w *Watcher) changed() {
	if w.onChange != nil {
		w.onChange()
	}
}

// report records the outcome of a list or watch call: a failing call makes
// the cache unreadable until a call succeeds again.
func (w *Watcher) report(err error) {
	w.mu.Lock()
	recovered := err == nil && w.failing != nil
	switch {
	case err != nil && w.failing == nil && w.Log != nil:
		w.Log.Warn("IngressPolicy watch failing; no status is written until it recovers", "err", err)
	case recovered && w.Log != nil:
		w.Log.Info("IngressPolicy watch recovered")
	}
	w.failing = err
	w.mu.Unlock()
	if recovered && w.synced.Load() {
		w.changed()
	}
}

// Run starts the informer.
func (w *Watcher) Run(ctx context.Context) {
	go w.inf.RunWithContext(ctx)
	go func() {
		if cache.WaitForCacheSync(ctx.Done(), w.inf.HasSynced) {
			w.synced.Store(true)
			w.changed()
			if w.Log != nil {
				w.Log.Info("cache synced", "cache", "IngressPolicy")
			}
		}
	}()
}

// State is the controller's Input. It is an error while the cache is not
// synced or its watch is failing.
func (w *Watcher) State() (Input, error) {
	w.mu.Lock()
	failing := w.failing
	w.mu.Unlock()
	if failing != nil {
		return Input{}, fmt.Errorf("IngressPolicy watch failing: %w", failing)
	}
	if !w.synced.Load() {
		return Input{}, fmt.Errorf("IngressPolicy cache not synced")
	}
	var in Input
	for _, o := range w.inf.GetStore().List() {
		u, isU := o.(*unstructured.Unstructured)
		if !isU {
			return Input{}, fmt.Errorf("unexpected %T in the IngressPolicy cache", o)
		}
		in.Policies = append(in.Policies, u)
	}
	return in, nil
}
