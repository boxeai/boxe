package fence

import (
	"context"
	"errors"
	"sync/atomic"
	"time"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/util/workqueue"
)

// Controller watches Namespaces and boxe-fence NetworkPolicies and runs
// Reconciler whenever a sandbox namespace is created, changed, or its fence
// NetworkPolicy is modified or deleted.
type Controller struct {
	R       *Reconciler
	Workers int

	synced atomic.Bool
}

// Ready reports whether the namespace and NetworkPolicy informers have synced.
func (c *Controller) Ready() error {
	if !c.synced.Load() {
		return errors.New("the namespace and fence NetworkPolicy watches have not synced")
	}
	return nil
}

// Run runs until ctx is done.
func (c *Controller) Run(ctx context.Context) {
	q := workqueue.NewTypedRateLimitingQueue(workqueue.DefaultTypedControllerRateLimiter[string]())
	go func() {
		<-ctx.Done()
		q.ShutDown()
	}()

	nsf := informers.NewSharedInformerFactory(c.R.Kube, 10*time.Minute)
	nsInf := nsf.Core().V1().Namespaces().Informer()
	enqueueNS := func(obj any) {
		if d, ok := obj.(cache.DeletedFinalStateUnknown); ok {
			obj = d.Obj
		}
		if ns, ok := obj.(*corev1.Namespace); ok && WantFence(ns) {
			q.Add(ns.Name)
		}
	}
	_, _ = nsInf.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    enqueueNS,
		UpdateFunc: func(_, n any) { enqueueNS(n) },
	})

	npf := informers.NewSharedInformerFactoryWithOptions(c.R.Kube, 10*time.Minute,
		informers.WithTweakListOptions(func(o *metav1.ListOptions) {
			o.FieldSelector = fields.OneTermEqualSelector("metadata.name", NetworkPolicyName).String()
		}))
	npInf := npf.Networking().V1().NetworkPolicies().Informer()
	enqueueNP := func(obj any) {
		if d, ok := obj.(cache.DeletedFinalStateUnknown); ok {
			obj = d.Obj
		}
		if np, ok := obj.(*networkingv1.NetworkPolicy); ok && !IsSystemNamespace(np.Namespace) {
			q.Add(np.Namespace)
		}
	}
	_, _ = npInf.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    enqueueNP,
		UpdateFunc: func(_, n any) { enqueueNP(n) },
		DeleteFunc: enqueueNP,
	})

	nsf.Start(ctx.Done())
	npf.Start(ctx.Done())
	if !cache.WaitForCacheSync(ctx.Done(), nsInf.HasSynced, npInf.HasSynced) {
		return
	}
	c.synced.Store(true)

	workers := max(c.Workers, 1)
	for range workers {
		go func() {
			for c.work(ctx, q) {
			}
		}()
	}
	<-ctx.Done()
}

func (c *Controller) work(ctx context.Context, q workqueue.TypedRateLimitingInterface[string]) bool {
	ns, quit := q.Get()
	if quit {
		return false
	}
	defer q.Done(ns)
	rctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	err := c.R.Reconcile(rctx, ns)
	cancel()
	if err != nil {
		c.R.log().Warn("namespace fence reconcile failed", "namespace", ns, "err", err)
		q.AddRateLimited(ns)
		return true
	}
	q.Forget(ns)
	return true
}
