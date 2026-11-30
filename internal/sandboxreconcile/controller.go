package sandboxreconcile

import (
	"context"
	"errors"
	"sync/atomic"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/dynamic/dynamicinformer"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/util/workqueue"

	"github.com/samueltorres/boxe/internal/sandboxbinding"
	"github.com/samueltorres/boxe/internal/sandboxcli"
)

// Controller runs the Reconciler for every boxe Sandbox: on each change to
// a Sandbox or to a claim, and again after the delay each reconcile asks
// for. The informers only say which Sandbox to look at; Reconcile reads
// what it decides from the API server.
type Controller struct {
	R       *Reconciler
	Workers int

	synced atomic.Bool
}

// Ready reports whether the informers have synced.
func (c *Controller) Ready() error {
	if !c.synced.Load() {
		return errors.New("the boxe Sandbox, SandboxClaim and SandboxClass watches have not synced")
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
	claims := f.ForResource(sandboxbinding.ClaimGVR).Informer()
	classes := f.ForResource(ClassGVR).Informer()
	cq := workqueue.NewTypedRateLimitingQueue(workqueue.DefaultTypedControllerRateLimiter[string]())
	go func() {
		<-ctx.Done()
		cq.ShutDown()
	}()
	enqueueClass := func(obj any) {
		if d, ok := obj.(cache.DeletedFinalStateUnknown); ok {
			obj = d.Obj
		}
		if m, err := metaOf(obj); err == nil {
			cq.Add(m.GetName())
		}
	}
	_, _ = classes.AddEventHandler(cache.ResourceEventHandlerFuncs{AddFunc: enqueueClass, UpdateFunc: func(_, n any) { enqueueClass(n) }})
	enqueue := func(obj any) {
		if d, ok := obj.(cache.DeletedFinalStateUnknown); ok {
			obj = d.Obj
		}
		if m, err := metaOf(obj); err == nil {
			q.Add(cache.ObjectName{Namespace: m.GetNamespace(), Name: m.GetName()})
		}
	}
	h := cache.ResourceEventHandlerFuncs{AddFunc: enqueue, UpdateFunc: func(_, n any) { enqueue(n) }, DeleteFunc: enqueue}
	_, _ = boxes.AddEventHandler(h)
	// A claim's change is its same-named Sandbox's, owned or not: an
	// unowned claim going away lets the Sandbox claim.
	_, _ = claims.AddEventHandler(h)
	f.Start(ctx.Done())
	if !cache.WaitForCacheSync(ctx.Done(), boxes.HasSynced, claims.HasSynced, classes.HasSynced) {
		return
	}
	c.synced.Store(true)
	go func() {
		for c.workClass(ctx, cq) {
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

// workClass writes one SandboxClass's Accepted condition. A class is
// looked at again every resync, so a change to the install's settings
// reaches its condition after a restart.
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

func metaOf(obj any) (metav1.Object, error) {
	if u, ok := obj.(*unstructured.Unstructured); ok {
		return u, nil
	}
	return nil, errors.New("not an object")
}
