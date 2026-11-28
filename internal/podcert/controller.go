package podcert

import (
	"context"
	"errors"
	"log/slog"
	"time"

	certsv1 "k8s.io/api/certificates/v1"
	apiequality "k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	certslisters "k8s.io/client-go/listers/certificates/v1"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/util/workqueue"

	"github.com/samueltorres/boxe/internal/localca"
)

// PoolSource yields the current CA pool, or nil when none is loaded.
type PoolSource interface {
	Current() *localca.Pool
	Changed() <-chan struct{}
}

// Controller watches PodCertificateRequests for SignerName and answers them.
type Controller struct {
	cs       kubernetes.Interface
	issuer   *Issuer
	pools    PoolSource
	informer cache.SharedIndexInformer
	lister   certslisters.PodCertificateRequestLister
	queue    workqueue.TypedRateLimitingInterface[string]

	// BundleResync is how often the ClusterTrustBundle is reconciled even
	// without a pool change.
	BundleResync time.Duration
}

// NewController builds a controller. The informer lists and watches only
// requests whose spec.signerName is SignerName.
func NewController(cs kubernetes.Interface, issuer *Issuer, pools PoolSource) *Controller {
	f := informers.NewSharedInformerFactoryWithOptions(cs, 0,
		informers.WithTweakListOptions(func(o *metav1.ListOptions) {
			o.FieldSelector = fields.OneTermEqualSelector("spec.signerName", SignerName).String()
		}))
	pcrs := f.Certificates().V1().PodCertificateRequests()
	c := &Controller{
		cs:           cs,
		issuer:       issuer,
		pools:        pools,
		informer:     pcrs.Informer(),
		lister:       pcrs.Lister(),
		queue:        workqueue.NewTypedRateLimitingQueue(workqueue.DefaultTypedControllerRateLimiter[string]()),
		BundleResync: 5 * time.Minute,
	}
	enqueue := func(obj any) {
		if key, err := cache.MetaNamespaceKeyFunc(obj); err == nil {
			c.queue.Add(key)
		}
	}
	_, _ = c.informer.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    enqueue,
		UpdateFunc: func(_, obj any) { enqueue(obj) },
	})
	return c
}

// Run processes requests until ctx is done. It waits for a CA pool before
// signing anything.
func (c *Controller) Run(ctx context.Context, workers int) {
	defer c.queue.ShutDown()
	go c.informer.Run(ctx.Done())
	go c.runBundle(ctx)
	if !cache.WaitForCacheSync(ctx.Done(), c.informer.HasSynced) {
		return
	}
	slog.Info("signer ready", "signer", SignerName, "trustDomain", c.issuer.TrustDomain,
		"maxLifetime", c.issuer.MaxLifetime.String(), "refreshFraction", c.issuer.RefreshFraction)
	for range max(workers, 1) {
		go wait.UntilWithContext(ctx, func(ctx context.Context) {
			for c.processNext(ctx) {
			}
		}, time.Second)
	}
	<-ctx.Done()
}

func (c *Controller) processNext(ctx context.Context) bool {
	key, quit := c.queue.Get()
	if quit {
		return false
	}
	defer c.queue.Done(key)
	if err := c.handle(ctx, key); err != nil {
		slog.Error("handling PodCertificateRequest", "key", key, "err", err)
		c.queue.AddRateLimited(key)
		return true
	}
	c.queue.Forget(key)
	return true
}

func (c *Controller) handle(ctx context.Context, key string) error {
	ns, name, err := cache.SplitMetaNamespaceKey(key)
	if err != nil {
		return nil
	}
	pcr, err := c.lister.PodCertificateRequests(ns).Get(name)
	if apierrors.IsNotFound(err) {
		return nil
	} else if err != nil {
		return err
	}
	if pcr.Spec.SignerName != SignerName || IsFinished(pcr) {
		return nil
	}

	err = c.checkPod(ctx, pcr)
	var status *certsv1.PodCertificateRequestStatus
	if err == nil {
		status, err = c.issuer.Issue(pcr, c.pools.Current())
	}
	var reqErr *RequestError
	switch {
	case errors.As(err, &reqErr):
		slog.Warn("refusing PodCertificateRequest", "key", key, "pod", pcr.Spec.PodName, "podUID", pcr.Spec.PodUID,
			"serviceAccount", pcr.Spec.ServiceAccountName, "condition", reqErr.Type, "reason", reqErr.Reason, "message", reqErr.Message)
		status = TerminalStatus(reqErr, time.Now())
	case err != nil:
		return err
	}

	out := pcr.DeepCopy()
	out.Status = *status
	if _, err := c.cs.CertificatesV1().PodCertificateRequests(ns).UpdateStatus(ctx, out, metav1.UpdateOptions{}); err != nil {
		return err
	}
	if reqErr == nil {
		slog.Info("issued", "key", key, "pod", pcr.Spec.PodName, "podUID", pcr.Spec.PodUID, "node", pcr.Spec.NodeName,
			"message", status.Conditions[0].Message,
			"notBefore", status.NotBefore.UTC().Format(time.RFC3339),
			"beginRefreshAt", status.BeginRefreshAt.UTC().Format(time.RFC3339),
			"notAfter", status.NotAfter.UTC().Format(time.RFC3339))
	}
	return nil
}

// checkPod fetches the request's pod and node from the API (not a cache, so
// a pod deleted and re-created under the same name is seen as it is now) and
// applies CheckPod.
func (c *Controller) checkPod(ctx context.Context, pcr *certsv1.PodCertificateRequest) error {
	pod, err := c.cs.CoreV1().Pods(pcr.Namespace).Get(ctx, pcr.Spec.PodName, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		pod = nil
	} else if err != nil {
		return err
	}
	node, err := c.cs.CoreV1().Nodes().Get(ctx, string(pcr.Spec.NodeName), metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		node = nil
	} else if err != nil {
		return err
	}
	return CheckPod(pcr, pod, node)
}

// runBundle keeps the ClusterTrustBundle equal to the pool's roots: on every
// pool change and every BundleResync.
func (c *Controller) runBundle(ctx context.Context) {
	t := time.NewTicker(c.BundleResync)
	defer t.Stop()
	for {
		if pool := c.pools.Current(); pool != nil {
			if err := EnsureTrustBundle(ctx, c.cs, pool); err != nil {
				slog.Error("reconciling ClusterTrustBundle", "name", TrustBundleName, "err", err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-c.pools.Changed():
		case <-t.C:
		}
	}
}

// EnsureTrustBundle creates or updates the signer's ClusterTrustBundle to
// hold every root in pool.
func EnsureTrustBundle(ctx context.Context, cs kubernetes.Interface, pool *localca.Pool) error {
	want := &certsv1.ClusterTrustBundle{
		ObjectMeta: metav1.ObjectMeta{
			Name:   TrustBundleName,
			Labels: map[string]string{"app.kubernetes.io/part-of": "boxe", "boxe.dev/trust-bundle": "component-identity"},
		},
		Spec: certsv1.ClusterTrustBundleSpec{SignerName: SignerName, TrustBundle: pool.TrustBundlePEM()},
	}
	api := cs.CertificatesV1().ClusterTrustBundles()
	got, err := api.Get(ctx, want.Name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		if _, err := api.Create(ctx, want, metav1.CreateOptions{}); err != nil {
			return err
		}
		slog.Info("ClusterTrustBundle created", "name", want.Name, "roots", len(pool.CAs))
		return nil
	} else if err != nil {
		return err
	}
	if apiequality.Semantic.DeepEqual(got.Spec, want.Spec) && apiequality.Semantic.DeepEqual(got.Labels, want.Labels) {
		return nil
	}
	got = got.DeepCopy()
	got.Labels = want.Labels
	got.Spec = want.Spec
	if _, err := api.Update(ctx, got, metav1.UpdateOptions{}); err != nil {
		return err
	}
	slog.Info("ClusterTrustBundle updated", "name", want.Name, "roots", len(pool.CAs))
	return nil
}
