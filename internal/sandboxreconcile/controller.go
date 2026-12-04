package sandboxreconcile

import (
	"context"
	"errors"
	"sync/atomic"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/client-go/dynamic/dynamicinformer"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/util/workqueue"

	"github.com/samueltorres/boxe/internal/certrecord"
	"github.com/samueltorres/boxe/internal/sandboxbinding"
	"github.com/samueltorres/boxe/internal/sandboxcli"
)

// Controller runs the Reconciler for every boxe Sandbox: on each change to
// a Sandbox, to a claim, to its agent-sandbox Sandbox, to a claimed pod or
// to a certificate record of one (so a Sandbox turns Ready as soon as its pod and certificate are),
// and again after the delay each reconcile asks for. It runs ReconcilePool for every SandboxPool: on each change to the
// pool, to its template or warm pool, or to its class. The informers only say which Sandbox to look at; Reconcile reads
// what it decides from the API server.
type Controller struct {
	R       *Reconciler
	Workers int

	synced atomic.Bool
}

// Ready reports whether the informers have synced.
func (c *Controller) Ready() error {
	if !c.synced.Load() {
		return errors.New("the boxe Sandbox, SandboxPool, SandboxClaim, SandboxClass, SandboxTemplate, SandboxWarmPool, claimed pod and certificate record watches have not synced")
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
	pools := f.ForResource(PoolGVR).Informer()
	warmPools := f.ForResource(sandboxbinding.WarmPoolGVR).Informer()
	templates := f.ForResource(sandboxbinding.TemplateGVR).Informer()
	pq := workqueue.NewTypedRateLimitingQueue(workqueue.DefaultTypedControllerRateLimiter[cache.ObjectName]())
	go func() {
		<-ctx.Done()
		pq.ShutDown()
	}()
	enqueuePool := func(obj any) {
		if d, ok := obj.(cache.DeletedFinalStateUnknown); ok {
			obj = d.Obj
		}
		if m, err := metaOf(obj); err == nil {
			pq.Add(cache.ObjectName{Namespace: m.GetNamespace(), Name: m.GetName()})
		}
	}
	// A warm pool's or template's change is its SandboxPool's: the warm
	// pool's status gives the pool's replicas, and a deleted one is made
	// again.
	enqueueOwner := func(obj any) {
		if d, ok := obj.(cache.DeletedFinalStateUnknown); ok {
			obj = d.Obj
		}
		m, err := metaOf(obj)
		if err != nil {
			return
		}
		if ref := metav1.GetControllerOfNoCopy(m); ref != nil && ref.Kind == "SandboxPool" {
			pq.Add(cache.ObjectName{Namespace: m.GetNamespace(), Name: ref.Name})
		}
	}
	// A class's change is every pool's of that class: the pool follows it.
	enqueueClassPools := func(obj any) {
		if d, ok := obj.(cache.DeletedFinalStateUnknown); ok {
			obj = d.Obj
		}
		m, err := metaOf(obj)
		if err != nil {
			return
		}
		for _, o := range pools.GetStore().List() {
			if u, ok := o.(*unstructured.Unstructured); ok {
				if cn, _, _ := unstructured.NestedString(u.Object, "spec", "className"); cn == m.GetName() {
					pq.Add(cache.ObjectName{Namespace: u.GetNamespace(), Name: u.GetName()})
				}
			}
		}
	}
	_, _ = pools.AddEventHandler(cache.ResourceEventHandlerFuncs{AddFunc: enqueuePool, UpdateFunc: func(_, n any) { enqueuePool(n) }})
	ownerH := cache.ResourceEventHandlerFuncs{AddFunc: enqueueOwner, UpdateFunc: func(_, n any) { enqueueOwner(n) }, DeleteFunc: enqueueOwner}
	_, _ = warmPools.AddEventHandler(ownerH)
	_, _ = templates.AddEventHandler(ownerH)
	_, _ = classes.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    func(o any) { enqueueClass(o); enqueueClassPools(o) },
		UpdateFunc: func(_, n any) { enqueueClass(n); enqueueClassPools(n) },
		DeleteFunc: enqueueClassPools,
	})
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
	_ = claims.AddIndexers(cache.Indexers{byUID: func(obj any) ([]string, error) {
		if m, err := metaOf(obj); err == nil {
			return []string{string(m.GetUID())}, nil
		}
		return nil, nil
	}})

	// A claimed pod's change (scheduled, running, Ready) and a certificate
	// record for it are its claim's Sandbox's: the pod carries the claim's
	// UID, and the claim the Sandbox's name.
	kf := informers.NewSharedInformerFactoryWithOptions(c.R.Kube, 10*time.Minute,
		informers.WithTweakListOptions(func(o *metav1.ListOptions) { o.LabelSelector = sandboxbinding.LabelClaimUID }))
	pods := kf.Core().V1().Pods().Informer()
	enqueueClaimOf := func(pod *corev1.Pod) {
		objs, _ := claims.GetIndexer().ByIndex(byUID, pod.Labels[sandboxbinding.LabelClaimUID])
		for _, o := range objs {
			enqueue(o)
		}
	}
	_, _ = pods.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    func(o any) { podOf(o, enqueueClaimOf) },
		UpdateFunc: func(_, n any) { podOf(n, enqueueClaimOf) },
	})
	// The agent-sandbox Sandbox's status (its Ready condition, the pod's
	// phase as it reports it) is what a boxe Sandbox's status is made from:
	// its change is the claim's Sandbox's too. It carries the claim's UID.
	af := dynamicinformer.NewFilteredDynamicSharedInformerFactory(c.R.Dynamic, 10*time.Minute, "",
		func(o *metav1.ListOptions) { o.LabelSelector = sandboxbinding.LabelClaimUID })
	agents := af.ForResource(sandboxbinding.SandboxGVR).Informer()
	enqueueByClaimUID := func(obj any) {
		if m, err := metaOf(obj); err == nil {
			objs, _ := claims.GetIndexer().ByIndex(byUID, m.GetLabels()[sandboxbinding.LabelClaimUID])
			for _, o := range objs {
				enqueue(o)
			}
		}
	}
	_, _ = agents.AddEventHandler(cache.ResourceEventHandlerFuncs{AddFunc: enqueueByClaimUID, UpdateFunc: func(_, n any) { enqueueByClaimUID(n) }})
	ef := informers.NewSharedInformerFactoryWithOptions(c.R.Kube, 10*time.Minute,
		informers.WithTweakListOptions(func(o *metav1.ListOptions) {
			o.FieldSelector = fields.OneTermEqualSelector("reason", certrecord.Reason).String()
		}))
	records := ef.Core().V1().Events().Informer()
	onRecord := func(o any) {
		e, ok := o.(*corev1.Event)
		if !ok || e.InvolvedObject.Kind != "Pod" {
			return
		}
		if p, exists, _ := pods.GetStore().GetByKey(e.InvolvedObject.Namespace + "/" + e.InvolvedObject.Name); exists {
			podOf(p, enqueueClaimOf)
		}
	}
	_, _ = records.AddEventHandler(cache.ResourceEventHandlerFuncs{AddFunc: onRecord, UpdateFunc: func(_, n any) { onRecord(n) }})

	f.Start(ctx.Done())
	kf.Start(ctx.Done())
	ef.Start(ctx.Done())
	af.Start(ctx.Done())
	if !cache.WaitForCacheSync(ctx.Done(), boxes.HasSynced, claims.HasSynced, classes.HasSynced,
		pools.HasSynced, warmPools.HasSynced, templates.HasSynced, pods.HasSynced, records.HasSynced, agents.HasSynced) {
		return
	}
	c.synced.Store(true)
	go func() {
		for c.workClass(ctx, cq) {
		}
	}()
	go func() {
		for c.workPool(ctx, pq) {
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

func (c *Controller) workPool(ctx context.Context, q workqueue.TypedRateLimitingInterface[cache.ObjectName]) bool {
	key, quit := q.Get()
	if quit {
		return false
	}
	defer q.Done(key)
	rctx, cancel := context.WithTimeout(ctx, time.Minute)
	after, err := c.R.ReconcilePool(rctx, key.Namespace, key.Name)
	cancel()
	if err != nil {
		c.R.Log.Warn("SandboxPool reconcile failed", "namespace", key.Namespace, "pool", key.Name, "err", err)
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

const byUID = "uid"

func podOf(obj any, f func(*corev1.Pod)) {
	if p, ok := obj.(*corev1.Pod); ok {
		f(p)
	}
}

func metaOf(obj any) (metav1.Object, error) {
	if u, ok := obj.(*unstructured.Unstructured); ok {
		return u, nil
	}
	return nil, errors.New("not an object")
}
