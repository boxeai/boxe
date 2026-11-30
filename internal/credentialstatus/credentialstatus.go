// Package credentialstatus writes the Accepted condition of
// CredentialProviders and CredentialGrants, from boxe-controller. It
// reports and never decides: the Egress Gateway validates each
// CredentialProvider itself, and the k8s provider each CredentialGrant,
// with the same checks (credprovider.ValidateProvider and ValidateGrant).
package credentialstatus

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"sync/atomic"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/dynamic/dynamicinformer"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/util/workqueue"

	"github.com/samueltorres/boxe/api/v1alpha1"
	"github.com/samueltorres/boxe/internal/credprovider"
)

// FieldManager is the field manager of the status writes.
const FieldManager = "boxe-controller"

// Condition is the Accepted condition of the object u, without
// ObservedGeneration and LastTransitionTime.
func Condition(gvr schema.GroupVersionResource, u *unstructured.Unstructured, trustDomain string) metav1.Condition {
	invalid := func(err error) metav1.Condition {
		return metav1.Condition{Type: v1alpha1.ConditionAccepted, Status: metav1.ConditionFalse, Reason: v1alpha1.ReasonInvalid,
			Message: strings.ReplaceAll(err.Error(), "\n", "; ")}
	}
	accepted := func(msg string) metav1.Condition {
		return metav1.Condition{Type: v1alpha1.ConditionAccepted, Status: metav1.ConditionTrue, Reason: v1alpha1.ReasonAccepted, Message: msg}
	}
	switch gvr {
	case credprovider.ProviderGVR:
		p, err := credprovider.DecodeProvider(u)
		if err != nil {
			return invalid(err)
		}
		r, err := credprovider.ValidateProvider(p, trustDomain)
		if err != nil {
			return invalid(err)
		}
		return accepted(credprovider.ProviderMessage(r))
	case credprovider.GrantGVR:
		g, err := credprovider.DecodeGrant(u)
		if err != nil {
			return invalid(err)
		}
		if err := credprovider.ValidateGrant(g); err != nil {
			return invalid(err)
		}
		return accepted(credprovider.GrantMessage(g))
	}
	return invalid(errors.New("not a credential kind"))
}

// Controller keeps the Accepted condition of every CredentialProvider and
// CredentialGrant current.
type Controller struct {
	Dynamic     dynamic.Interface
	TrustDomain string
	Log         *slog.Logger
	// Now is the clock (default time.Now).
	Now func() time.Time

	synced atomic.Bool
}

type key struct {
	gvr  schema.GroupVersionResource
	name string
}

// Run watches both kinds and writes status until ctx ends.
func (c *Controller) Run(ctx context.Context) {
	if c.Now == nil {
		c.Now = time.Now
	}
	q := workqueue.NewTypedRateLimitingQueue(workqueue.DefaultTypedControllerRateLimiter[key]())
	go func() { <-ctx.Done(); q.ShutDown() }()
	var syncs []cache.InformerSynced
	for _, gvr := range []schema.GroupVersionResource{credprovider.ProviderGVR, credprovider.GrantGVR} {
		inf := dynamicinformer.NewFilteredDynamicInformer(c.Dynamic, gvr, "", 10*time.Minute, cache.Indexers{}, nil).Informer()
		enqueue := func(obj any) {
			if d, ok := obj.(cache.DeletedFinalStateUnknown); ok {
				obj = d.Obj
			}
			if u, ok := obj.(*unstructured.Unstructured); ok {
				q.Add(key{gvr, u.GetName()})
			}
		}
		h, err := inf.AddEventHandler(cache.ResourceEventHandlerFuncs{
			AddFunc: enqueue, UpdateFunc: func(_, o any) { enqueue(o) }, DeleteFunc: enqueue,
		})
		if err != nil {
			c.Log.Error("credential status watch not started", "resource", gvr.Resource, "err", err)
			return
		}
		syncs = append(syncs, h.HasSynced)
		go inf.RunWithContext(ctx)
	}
	go func() {
		if cache.WaitForCacheSync(ctx.Done(), syncs...) {
			c.synced.Store(true)
		}
	}()
	for {
		k, shutdown := q.Get()
		if shutdown {
			return
		}
		if err := c.Reconcile(ctx, k.gvr, k.name); err != nil {
			c.Log.Error("credential status", "resource", k.gvr.Resource, "name", k.name, "err", err)
			q.AddRateLimited(k)
		} else {
			q.Forget(k)
		}
		q.Done(k)
	}
}

// Ready is nil once both kinds are listed.
func (c *Controller) Ready() error {
	if !c.synced.Load() {
		return errors.New("CredentialProviders and CredentialGrants not listed yet")
	}
	return nil
}

// Reconcile writes the Accepted condition of one object, if it changed.
func (c *Controller) Reconcile(ctx context.Context, gvr schema.GroupVersionResource, name string) error {
	if c.Now == nil {
		c.Now = time.Now
	}
	u, err := c.Dynamic.Resource(gvr).Get(ctx, name, metav1.GetOptions{})
	switch {
	case apierrors.IsNotFound(err):
		return nil
	case err != nil:
		return err
	}
	cond := Condition(gvr, u, c.TrustDomain)
	cond.ObservedGeneration = u.GetGeneration()
	cond.LastTransitionTime = metav1.NewTime(c.Now())
	var old v1alpha1.CredentialStatus
	if raw, ok := u.Object["status"]; ok {
		b, _ := json.Marshal(raw)
		_ = json.Unmarshal(b, &old)
	}
	st := v1alpha1.CredentialStatus{ObservedGeneration: u.GetGeneration(), Conditions: append([]metav1.Condition(nil), old.Conditions...)}
	meta.SetStatusCondition(&st.Conditions, cond)
	a, _ := json.Marshal(old)
	b, _ := json.Marshal(st)
	if string(a) == string(b) {
		return nil
	}
	patch, err := json.Marshal([]map[string]any{
		{"op": "test", "path": "/metadata/uid", "value": string(u.GetUID())},
		{"op": "add", "path": "/status", "value": st},
	})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	_, err = c.Dynamic.Resource(gvr).Patch(ctx, name, types.JSONPatchType, patch, metav1.PatchOptions{FieldManager: FieldManager}, "status")
	if err == nil {
		c.Log.Info("credential status", "resource", gvr.Resource, "name", name, "accepted", cond.Status, "message", cond.Message)
	}
	return err
}
