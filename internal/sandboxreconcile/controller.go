package sandboxreconcile

import (
	"context"
	"errors"
	"sync/atomic"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/dynamic/dynamicinformer"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/util/workqueue"

	"github.com/boxeai/boxe/internal/sandboxbinding"
	"github.com/boxeai/boxe/internal/sandboxcli"
)

// Controller runs the Reconciler for every boxe Sandbox: on each change to
// a Sandbox or a Pod (so a Sandbox turns Ready as soon as its Pod is Running
// and Ready), and again after the delay each reconcile asks for.
type Controller struct {
	R       *Reconciler
	Workers int

	synced atomic.Bool
}

// Ready reports whether the informers have synced.
func (c *Controller) Ready() error {
	if !c.synced.Load() {
		return errors.New("the boxe Sandbox, SandboxClass and Pod watches have not synced")
	}
	return nil
}

// Run runs until ctx is done.
func (c *Controller) Run(ctx context.Context) {
	q := workqueue.NewTypedRateLimitingQueue(workqueue.DefaultTypedControllerRateLimiter[cache.ObjectName]())
	go func() {
		<-ctx.Done()
		q.ShutDown()
	}()
	f := dynamicinformer.NewDynamicSharedInformerFactory(c.R.Dynamic, 10*time.Minute)
	boxes := f.ForResource(sandboxcli.BoxeSandboxGVR).Informer()
	classes := f.ForResource(ClassGVR).Informer()
	snaps := f.ForResource(SnapshotGVR).Informer()
	cq := workqueue.NewTypedRateLimitingQueue(workqueue.DefaultTypedControllerRateLimiter[string]())
	sq := workqueue.NewTypedRateLimitingQueue(workqueue.DefaultTypedControllerRateLimiter[cache.ObjectName]())
	go func() {
		<-ctx.Done()
		cq.ShutDown()
		sq.ShutDown()
	}()
	enqueueSnap := func(obj any) {
		if d, ok := obj.(cache.DeletedFinalStateUnknown); ok {
			obj = d.Obj
		}
		if m, err := metaOf(obj); err == nil {
			sq.Add(cache.ObjectName{Namespace: m.GetNamespace(), Name: m.GetName()})
		}
	}
	_, _ = snaps.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    enqueueSnap,
		UpdateFunc: func(_, n any) { enqueueSnap(n) },
		DeleteFunc: enqueueSnap,
	})
	enqueueClass := func(obj any) {
		if d, ok := obj.(cache.DeletedFinalStateUnknown); ok {
			obj = d.Obj
		}
		if m, err := metaOf(obj); err == nil {
			cq.Add(m.GetName())
		}
	}
	_, _ = classes.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    enqueueClass,
		UpdateFunc: func(_, n any) { enqueueClass(n) },
	})
	enqueue := func(obj any) {
		if d, ok := obj.(cache.DeletedFinalStateUnknown); ok {
			obj = d.Obj
		}
		if m, err := metaOf(obj); err == nil {
			q.Add(cache.ObjectName{Namespace: m.GetNamespace(), Name: m.GetName()})
		}
	}
	_, _ = boxes.AddEventHandler(cache.ResourceEventHandlerFuncs{AddFunc: enqueue, UpdateFunc: func(_, n any) { enqueue(n) }, DeleteFunc: enqueue})

	kf := informers.NewSharedInformerFactory(c.R.Kube, 10*time.Minute)
	pods := kf.Core().V1().Pods().Informer()
	enqueuePod := func(obj any) {
		if d, ok := obj.(cache.DeletedFinalStateUnknown); ok {
			obj = d.Obj
		}
		p, ok := obj.(*corev1.Pod)
		if !ok {
			return
		}
		key := p.Namespace + "/" + p.Name
		if _, exists, _ := boxes.GetIndexer().GetByKey(key); exists || sandboxbinding.SandboxName(p) != "" {
			q.Add(cache.ObjectName{Namespace: p.Namespace, Name: p.Name})
		}
	}
	_, _ = pods.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    enqueuePod,
		UpdateFunc: func(_, n any) { enqueuePod(n) },
		DeleteFunc: enqueuePod,
	})

	f.Start(ctx.Done())
	kf.Start(ctx.Done())
	if !cache.WaitForCacheSync(ctx.Done(), boxes.HasSynced, classes.HasSynced, snaps.HasSynced, pods.HasSynced) {
		return
	}
	c.synced.Store(true)
	go func() {
		for c.workClass(ctx, cq) {
		}
	}()
	go func() {
		for c.workSnapshot(ctx, sq) {
		}
	}()
	workers := max(c.Workers, 1)
	for range workers {
		go func() {
			for c.work(ctx, q) {
			}
		}()
	}
	<-ctx.Done()
}

func (c *Controller) work(ctx context.Context, q workqueue.TypedRateLimitingInterface[cache.ObjectName]) bool {
	key, quit := q.Get()
	if quit {
		return false
	}
	defer q.Done(key)
	rctx, cancel := context.WithTimeout(ctx, time.Minute)
	after, err := c.R.Reconcile(rctx, key.Namespace, key.Name)
	cancel()
	if err != nil {
		c.R.Log.Warn("Sandbox reconcile failed", "namespace", key.Namespace, "sandbox", key.Name, "err", err)
		q.AddRateLimited(key)
		return true
	}
	q.Forget(key)
	if after > 0 {
		q.AddAfter(key, after)
	}
	return true
}

func (c *Controller) workClass(ctx context.Context, q workqueue.TypedRateLimitingInterface[string]) bool {
	name, quit := q.Get()
	if quit {
		return false
	}
	defer q.Done(name)
	rctx, cancel := context.WithTimeout(ctx, time.Minute)
	err := c.R.ReconcileClass(rctx, name)
	cancel()
	if err != nil {
		c.R.Log.Warn("SandboxClass status not written", "class", name, "err", err)
		q.AddRateLimited(name)
		return true
	}
	q.Forget(name)
	return true
}

func (c *Controller) workSnapshot(ctx context.Context, q workqueue.TypedRateLimitingInterface[cache.ObjectName]) bool {
	key, quit := q.Get()
	if quit {
		return false
	}
	defer q.Done(key)
	rctx, cancel := context.WithTimeout(ctx, time.Minute)
	after, err := c.R.ReconcileSnapshot(rctx, key.Namespace, key.Name)
	cancel()
	if err != nil {
		c.R.Log.Warn("SandboxSnapshot reconcile failed", "namespace", key.Namespace, "snapshot", key.Name, "err", err)
		q.AddRateLimited(key)
		return true
	}
	q.Forget(key)
	if after > 0 {
		q.AddAfter(key, after)
	}
	return true
}

func metaOf(obj any) (metav1.Object, error) {
	if u, ok := obj.(*unstructured.Unstructured); ok {
		return u, nil
	}
	return nil, errors.New("not an object")
}
