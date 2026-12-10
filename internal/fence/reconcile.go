package fence

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/prometheus/client_golang/prometheus"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
)

// Metrics are the fence reconciler's counters.
type Metrics struct {
	Reconciles *prometheus.CounterVec
}

// NewMetrics registers boxe_fence_reconciles_total{result} on reg.
func NewMetrics(reg prometheus.Registerer) *Metrics {
	m := &Metrics{Reconciles: prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "boxe_fence_reconciles_total",
		Help: "Namespace fence reconciles by result: fenced, unchanged, skipped or error.",
	}, []string{"result"})}
	reg.MustRegister(m.Reconciles)
	return m
}

// Reconciler writes boxe-fence into sandbox namespaces and marks them fenced.
type Reconciler struct {
	Kube             kubernetes.Interface
	InstallNamespace string
	Log              *slog.Logger
	Metrics          *Metrics
}

func (r *Reconciler) count(result string) {
	if r.Metrics != nil {
		r.Metrics.Reconciles.WithLabelValues(result).Inc()
	}
}

func (r *Reconciler) log() *slog.Logger {
	if r.Log != nil {
		return r.Log
	}
	return slog.New(slog.DiscardHandler)
}

var fencedNamespacePatch = []byte(`{"metadata":{"labels":{"` + LabelFenced + `":"true"}}}`)

// Reconcile brings namespace's fence to the desired state: ensures NetworkPolicy
// boxe-fence exists with the exact spec first, and only then sets
// boxe.dev/fenced=true on the namespace.
func (r *Reconciler) Reconcile(ctx context.Context, namespace string) error {
	ns, err := r.Kube.CoreV1().Namespaces().Get(ctx, namespace, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		r.count("skipped")
		return nil
	}
	if err != nil {
		r.count("error")
		return fmt.Errorf("reading namespace %s: %w", namespace, err)
	}
	if !WantFence(ns) {
		r.count("skipped")
		return nil
	}

	want := DesiredNetworkPolicy(namespace, r.InstallNamespace)
	nps := r.Kube.NetworkingV1().NetworkPolicies(namespace)
	changed := false
	have, err := nps.Get(ctx, NetworkPolicyName, metav1.GetOptions{})
	switch {
	case apierrors.IsNotFound(err):
		if _, err := nps.Create(ctx, want, metav1.CreateOptions{FieldManager: FieldManager}); err != nil {
			r.count("error")
			return fmt.Errorf("creating NetworkPolicy %s/%s: %w", namespace, NetworkPolicyName, err)
		}
		changed = true
	case err != nil:
		r.count("error")
		return fmt.Errorf("reading NetworkPolicy %s/%s: %w", namespace, NetworkPolicyName, err)
	case !Equal(have, want):
		upd := have.DeepCopy()
		if upd.Labels == nil {
			upd.Labels = map[string]string{}
		}
		upd.Labels[partOfLabel] = partOfValue
		upd.Spec = want.Spec
		if _, err := nps.Update(ctx, upd, metav1.UpdateOptions{FieldManager: FieldManager}); err != nil {
			r.count("error")
			return fmt.Errorf("updating NetworkPolicy %s/%s: %w", namespace, NetworkPolicyName, err)
		}
		changed = true
	}

	if ns.Labels[LabelFenced] != "true" {
		if _, err := r.Kube.CoreV1().Namespaces().Patch(ctx, namespace, types.MergePatchType, fencedNamespacePatch, metav1.PatchOptions{FieldManager: FieldManager}); err != nil {
			r.count("error")
			return fmt.Errorf("marking namespace %s fenced: %w", namespace, err)
		}
		changed = true
	}

	if changed {
		r.count("fenced")
		r.log().Info("namespace fenced", "namespace", namespace, "networkPolicy", NetworkPolicyName)
	} else {
		r.count("unchanged")
	}
	return nil
}
