package ingressstatus

import (
	"context"
	"fmt"
	"log/slog"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/cache"

	"github.com/samueltorres/boxe/api/v1alpha1"
	"github.com/samueltorres/boxe/internal/policyschema"
)

// PolicyGVR is IngressPolicy.
var PolicyGVR = v1alpha1.GroupVersion.WithResource("ingresspolicies")

var crdGVR = policyschema.CRDGVR

// Watcher holds boxe-controller's IngressPolicy caches: the IngressPolicy
// CRD (metadata only, by name) and IngressPolicies, unstructured, in all
// namespaces, under the CRD skew guard (policyschema.Watch, the same one
// boxe-egress and boxe-ingress decide through):
//
//   - every LIST passes the LIST gate (policyschema.Ingress.ListWatch): one
//     unpaged response whose IngressPolicy schema sentinel is intact, or
//     nothing of it enters the cache and the reflector lists again;
//   - the sentinel in the cache must stay intact (a delete or a pruned watch
//     event after a trusted LIST);
//   - every change of the CRD's generation replaces the IngressPolicy watch
//     with a new one, because a watch opened under one schema can keep
//     delivering objects decoded under it.
type Watcher struct {
	Log *slog.Logger
	pol *policyschema.Watch
}

// NewWatcher builds the informers. onChange is called (from informer
// goroutines) after every change.
func NewWatcher(cfg *rest.Config, log *slog.Logger, onChange func()) (*Watcher, error) {
	crdLW, policyLW, err := policyschema.ClientListWatches(cfg, PolicyGVR, v1alpha1.IngressPolicyCRDName)
	if err != nil {
		return nil, err
	}
	return newWatcher(crdLW, policyLW, log, onChange)
}

func newWatcher(crdLW, policyLW cache.ListerWatcherWithContext, log *slog.Logger, onChange func()) (*Watcher, error) {
	pol, err := policyschema.NewWatch(policyschema.WatchConfig{
		Schema: policyschema.Ingress, CRDName: v1alpha1.IngressPolicyCRDName, CRD: crdLW, Policies: policyLW,
		Log: log, OnChange: onChange,
	})
	if err != nil {
		return nil, err
	}
	return &Watcher{Log: log, pol: pol}, nil
}

// Run starts the CRD informer; the IngressPolicy watch starts once the CRD
// has been seen.
func (w *Watcher) Run(ctx context.Context) { w.pol.Run(ctx) }

// State is the controller's Input. It is an error while the caches cannot
// be read (the CRD not synced or absent, the watch not open, opened under
// an older generation, failing for another reason than the LIST gate, or
// not synced). While the gate refuses LISTs, or the cached sentinel is not
// intact, it carries SentinelErr and no policies: the controller writes
// nothing then.
func (w *Watcher) State() (Input, error) {
	c, err := w.pol.Current()
	if err != nil {
		return Input{}, err
	}
	if rj := c.Refused(); rj != nil {
		return Input{SentinelErr: rj.Err}, nil
	}
	if err := c.Healthy(); err != nil {
		return Input{}, err
	}
	in := Input{SentinelErr: c.Sentinel()}
	if in.SentinelErr != nil {
		return in, nil
	}
	for _, o := range c.Indexer().List() {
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
