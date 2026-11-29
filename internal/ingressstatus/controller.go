package ingressstatus

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/samueltorres/boxe/api/v1alpha1"
	"github.com/samueltorres/boxe/internal/ingresspolicy"
	"github.com/samueltorres/boxe/internal/policyschema"
)

// Source reads the current Input (Watcher.State). It fails while the caches
// cannot be read at all.
type Source func() (Input, error)

// Patcher writes a JSON patch (application/json-patch+json) to an
// IngressPolicy's status subresource. Its first op tests /spec: the API
// server must refuse it (422), and the Patcher return an error, when the
// policy as that API server decodes it differs.
type Patcher func(ctx context.Context, ref ingresspolicy.PolicyRef, patch []byte) error

// Metrics are the controller's IngressPolicy gauges and counters. Labels are
// bounded: never a policy or namespace name.
type Metrics struct {
	// Policies: boxe_ingress_policies{state,reason}.
	Policies *prometheus.GaugeVec
	// SentinelInvalid: boxe_ingress_policy_schema_sentinel_invalid, 1 while
	// the IngressPolicy schema sentinel is missing or pruned (no status is
	// written then), else 0.
	SentinelInvalid prometheus.Gauge
	// Writes: boxe_ingress_policy_status_writes_total{result}.
	Writes *prometheus.CounterVec
	// Syncs: boxe_ingress_policy_status_syncs_total{result}: rounds that
	// read the caches ("ok") or could not ("unready").
	Syncs *prometheus.CounterVec
}

// NewMetrics registers the metrics with reg.
func NewMetrics(reg prometheus.Registerer) *Metrics {
	m := &Metrics{
		Policies: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "boxe_ingress_policies",
			Help: "IngressPolicies by Accepted state (accepted, rejected) and reason, as last computed from a trusted LIST.",
		}, []string{"state", "reason"}),
		SentinelInvalid: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "boxe_ingress_policy_schema_sentinel_invalid",
			Help: "1 while the IngressPolicy schema sentinel (boxe-system/boxe-schema-sentinel) is missing or pruned: boxe-controller then writes no IngressPolicy status.",
		}),
		Writes: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "boxe_ingress_policy_status_writes_total",
			Help: "IngressPolicy status patches, by result (ok, error).",
		}, []string{"result"}),
		Syncs: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "boxe_ingress_policy_status_syncs_total",
			Help: "IngressPolicy status rounds, by result: ok, or unready when the watch caches could not be read.",
		}, []string{"result"}),
	}
	m.zeroPolicies()
	m.Writes.WithLabelValues("ok")
	m.Writes.WithLabelValues("error")
	m.Syncs.WithLabelValues("ok")
	m.Syncs.WithLabelValues("unready")
	reg.MustRegister(m.Policies, m.SentinelInvalid, m.Writes, m.Syncs)
	return m
}

func (m *Metrics) zeroPolicies() {
	m.Policies.WithLabelValues("accepted", v1alpha1.ReasonAccepted)
	m.Policies.WithLabelValues("rejected", v1alpha1.ReasonInvalid)
}

// Controller writes the Accepted condition of every IngressPolicy. One
// replica runs (boxe-controller's Deployment).
type Controller struct {
	Source  Source
	Patch   Patcher
	Metrics *Metrics
	Log     *slog.Logger
	Now     func() time.Time

	synced atomic.Bool
}

// Ready reports whether the last round read the caches and wrote what it
// had to.
func (c *Controller) Ready() error {
	if !c.synced.Load() {
		return errors.New("IngressPolicy status not synced")
	}
	return nil
}

// Run syncs after every poke, debounced, and every resync interval.
func (c *Controller) Run(ctx context.Context, poke <-chan struct{}, debounce, resync time.Duration) {
	t := time.NewTicker(resync)
	defer t.Stop()
	for {
		c.Sync(ctx)
		select {
		case <-ctx.Done():
			return
		case <-poke:
		case <-t.C:
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(debounce):
		}
	}
}

// Sync is one round: compute every policy's status and write the ones that
// changed.
func (c *Controller) Sync(ctx context.Context) {
	in, err := c.Source()
	if err != nil {
		c.synced.Store(false)
		c.Metrics.Syncs.WithLabelValues("unready").Inc()
		c.Log.Info("IngressPolicy status not computed: caches not ready", "err", err)
		return
	}
	c.Metrics.Syncs.WithLabelValues("ok").Inc()
	if in.SentinelErr != nil {
		// D81, applied to IngressPolicy: under a pruning schema every write
		// stores the policy pruned, so none is made, not even to report it.
		c.Metrics.SentinelInvalid.Set(1)
		c.synced.Store(true)
		c.Log.Warn("IngressPolicy status not written: the IngressPolicy schema is not trusted, and a write now could store pruned policies",
			"sentinel", in.SentinelErr.Error())
		return
	}
	c.Metrics.SentinelInvalid.Set(0)
	c.Metrics.Policies.Reset()
	c.Metrics.zeroPolicies()
	failed := false
	for _, u := range in.Policies {
		if u == nil || policyschema.Ingress.IsSentinel(u.GetNamespace(), u.GetName()) {
			continue
		}
		ref := ingresspolicy.PolicyRef{Namespace: u.GetNamespace(), Name: u.GetName()}
		st := Compute(u)
		state := "accepted"
		if !st.Accepted {
			state = "rejected"
		}
		c.Metrics.Policies.WithLabelValues(state, st.Reason).Inc()
		patch, changed := c.patchFor(u, st)
		if !changed {
			continue
		}
		if patch == nil {
			failed = true
			c.Log.Warn("IngressPolicy status not written: no spec as served to guard the write", "namespace", ref.Namespace, "name", ref.Name)
			continue
		}
		if err := c.Patch(ctx, ref, patch); err != nil {
			failed = true
			c.Metrics.Writes.WithLabelValues("error").Inc()
			c.Log.Warn("IngressPolicy status not written", "namespace", ref.Namespace, "name", ref.Name, "err", err)
			continue
		}
		c.Metrics.Writes.WithLabelValues("ok").Inc()
		lvl := slog.LevelInfo
		if !st.Accepted {
			lvl = slog.LevelWarn
		}
		c.Log.Log(ctx, lvl, "IngressPolicy status written", "namespace", ref.Namespace, "name", ref.Name,
			"accepted", st.Accepted, "reason", st.Reason, "message", st.Message)
	}
	c.synced.Store(!failed)
}

// patchFor is the status patch for u, and whether it changes anything.
// lastTransitionTime moves only when the condition's status does. The patch
// is a JSON patch whose first op tests /spec against u's spec as served, so
// the API server refuses the write if it decodes the policy differently
// now. With no spec the patch is nil: the write is not made.
func (c *Controller) patchFor(u *unstructured.Unstructured, st Status) ([]byte, bool) {
	status := metav1.ConditionTrue
	if !st.Accepted {
		status = metav1.ConditionFalse
	}
	gen := u.GetGeneration()
	want := metav1.Condition{
		Type: v1alpha1.ConditionAccepted, Status: status, Reason: st.Reason, Message: st.Message,
		ObservedGeneration: gen,
	}
	obsGen, conds := currentStatus(u)
	var old *metav1.Condition
	for i := range conds {
		if conds[i].Type == v1alpha1.ConditionAccepted {
			old = &conds[i]
		}
	}
	if old != nil && old.Status == want.Status && old.Reason == want.Reason && old.Message == want.Message &&
		old.ObservedGeneration == want.ObservedGeneration && obsGen == gen && len(conds) == 1 {
		return nil, false
	}
	now := time.Now
	if c.Now != nil {
		now = c.Now
	}
	want.LastTransitionTime = metav1.NewTime(now().UTC().Truncate(time.Second))
	if old != nil && old.Status == want.Status && !old.LastTransitionTime.IsZero() {
		want.LastTransitionTime = old.LastTransitionTime
	}
	spec := servedSpec(u)
	if len(spec) == 0 {
		return nil, true
	}
	b, err := json.Marshal([]map[string]any{
		{"op": "test", "path": "/spec", "value": spec},
		{"op": "add", "path": "/status", "value": map[string]any{
			"observedGeneration": gen,
			"conditions":         []metav1.Condition{want},
		}},
	})
	if err != nil {
		return nil, true
	}
	return b, true
}
