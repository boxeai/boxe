package policystatus

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/samueltorres/boxe/api/v1alpha1"
	"github.com/samueltorres/boxe/internal/policy"
	"github.com/samueltorres/boxe/internal/policyschema"
)

// Source reads the current Input (egress.Watcher.PolicyState, adapted). It
// fails while the caches cannot be trusted.
type Source func() (Input, error)

// Patcher writes a JSON patch (application/json-patch+json) to an
// EgressPolicy's status subresource. Its first op tests /spec (D81): the
// API server must refuse it, and the Patcher return an error, when the
// policy as that API server decodes it differs.
type Patcher func(ctx context.Context, ref policy.PolicyRef, patch []byte) error

// Metrics are boxe-controller's gauges and counters. Labels are bounded:
// never a policy or namespace name.
type Metrics struct {
	// Policies: boxe_egress_policies{state,reason,mode}, the number of
	// EgressPolicies by Accepted state ("accepted", "rejected"), reason and
	// mode. Rejected policies are state="rejected".
	Policies *prometheus.GaugeVec
	// SchemaOutdated: boxe_egress_policy_crd_schema_outdated, 1 while the
	// EgressPolicy CRD's schema revision is missing, unreadable or older
	// than this build's (the gateway then denies all egress), else 0.
	SchemaOutdated prometheus.Gauge
	// SentinelInvalid: boxe_egress_policy_schema_sentinel_invalid, 1 while
	// the EgressPolicy schema sentinel is missing or pruned (the gateway
	// then denies all egress, D80), else 0.
	SentinelInvalid prometheus.Gauge
	// Writes: boxe_egress_policy_status_writes_total{result}.
	Writes *prometheus.CounterVec
	// Syncs: boxe_egress_policy_status_syncs_total{result}: rounds that
	// read the caches ("ok") or could not ("unready").
	Syncs *prometheus.CounterVec
}

// NewMetrics registers the controller's metrics with reg.
func NewMetrics(reg prometheus.Registerer) *Metrics {
	m := &Metrics{
		Policies: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "boxe_egress_policies",
			Help: "EgressPolicies by Accepted state (accepted, rejected), reason and enforcement mode.",
		}, []string{"state", "reason", "mode"}),
		SchemaOutdated: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "boxe_egress_policy_crd_schema_outdated",
			Help: "1 while the EgressPolicy CRD's schema revision is missing, unreadable or older than boxe's: boxe-egress then decides no policy and denies all egress.",
		}),
		SentinelInvalid: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "boxe_egress_policy_schema_sentinel_invalid",
			Help: "1 while the EgressPolicy schema sentinel (boxe-system/boxe-schema-sentinel) is missing or pruned: boxe-egress then trusts no EgressPolicy LIST and denies all egress.",
		}),
		Writes: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "boxe_egress_policy_status_writes_total",
			Help: "EgressPolicy status patches, by result (ok, error).",
		}, []string{"result"}),
		Syncs: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "boxe_egress_policy_status_syncs_total",
			Help: "Status rounds, by result: ok, or unready when the watch caches could not be trusted.",
		}, []string{"result"}),
	}
	m.zeroPolicies()
	m.Writes.WithLabelValues("ok")
	m.Writes.WithLabelValues("error")
	m.Syncs.WithLabelValues("ok")
	m.Syncs.WithLabelValues("unready")
	reg.MustRegister(m.Policies, m.SchemaOutdated, m.SentinelInvalid, m.Writes, m.Syncs)
	return m
}

// zeroPolicies creates every series of boxe_egress_policies' closed label
// sets at zero, so an alert on a rejected count works before the first
// rejection.
func (m *Metrics) zeroPolicies() {
	for _, mode := range []v1alpha1.EnforcementMode{v1alpha1.EnforcementModeEnforce, v1alpha1.EnforcementModeAudit} {
		m.Policies.WithLabelValues("accepted", v1alpha1.ReasonAccepted, string(mode))
		for _, r := range []string{v1alpha1.ReasonConflict, v1alpha1.ReasonInvalid} {
			m.Policies.WithLabelValues("rejected", r, string(mode))
		}
	}
}

// Controller writes the Accepted condition of every EgressPolicy. Only one
// replica runs (the Deployment has one, Recreate): two would compute the
// same status, but could race on lastTransitionTime.
type Controller struct {
	Source  Source
	Patch   Patcher
	Metrics *Metrics
	Log     *slog.Logger
	Now     func() time.Time

	synced atomic.Bool
}

// Ready reports whether the last round read the caches.
func (c *Controller) Ready() error {
	if !c.synced.Load() {
		return errors.New("policy status not synced")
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
		c.Log.Info("policy status not computed: caches not ready", "err", err)
		return
	}
	c.Metrics.Syncs.WithLabelValues("ok").Inc()
	if in.SchemaErr != nil {
		c.Metrics.SchemaOutdated.Set(1)
	} else {
		c.Metrics.SchemaOutdated.Set(0)
	}
	if in.SentinelErr != nil {
		c.Metrics.SentinelInvalid.Set(1)
	} else {
		c.Metrics.SentinelInvalid.Set(0)
	}
	if in.SchemaErr != nil || in.SentinelErr != nil {
		// D81: the API server stores every write as it decodes the object,
		// and under an older schema that prunes the policy for good. So no
		// status is written from an untrusted state, not even to report it:
		// the conditions go stale and the gauges and this log say why.
		c.synced.Store(true)
		c.Log.Warn("EgressPolicy status not written: the EgressPolicy schema is not trusted, and a write now would store pruned policies",
			"schema", errString(in.SchemaErr), "sentinel", errString(in.SentinelErr))
		return
	}
	statuses := Compute(in)
	c.Metrics.Policies.Reset()
	c.Metrics.zeroPolicies()
	failed := false
	for _, p := range in.Policies {
		if p == nil || policyschema.IsSentinel(p.Namespace, p.Name) {
			continue
		}
		ref := policy.PolicyRef{Namespace: p.Namespace, Name: p.Name}
		st, ok := statuses[ref]
		if !ok {
			continue
		}
		state := "accepted"
		if !st.Accepted {
			state = "rejected"
		}
		c.Metrics.Policies.WithLabelValues(state, st.Reason, string(st.Mode)).Inc()
		patch, changed := c.patchFor(p, st, in.Specs[ref])
		if !changed {
			continue
		}
		if patch == nil {
			failed = true
			c.Log.Warn("EgressPolicy status not written: no spec as served to guard the write", "namespace", ref.Namespace, "name", ref.Name)
			continue
		}
		if err := c.Patch(ctx, ref, patch); err != nil {
			failed = true
			c.Metrics.Writes.WithLabelValues("error").Inc()
			c.Log.Warn("EgressPolicy status not written", "namespace", ref.Namespace, "name", ref.Name, "err", err)
			continue
		}
		c.Metrics.Writes.WithLabelValues("ok").Inc()
		lvl := slog.LevelInfo
		if !st.Accepted {
			lvl = slog.LevelWarn
		}
		c.Log.Log(ctx, lvl, "EgressPolicy status written", "namespace", ref.Namespace, "name", ref.Name,
			"accepted", st.Accepted, "reason", st.Reason, "message", st.Message)
	}
	c.synced.Store(!failed)
}

// patchFor is the status patch for p, and whether it changes anything.
// lastTransitionTime moves only when the condition's status does. The patch
// is a JSON patch whose first op tests /spec against spec, the policy's spec
// as served (D81), so the API server refuses the write if it decodes the
// policy differently now, such as pruned by an older schema. With no spec
// the patch is nil: the write is not made.
func (c *Controller) patchFor(p *v1alpha1.EgressPolicy, st Status, spec json.RawMessage) ([]byte, bool) {
	status := metav1.ConditionTrue
	if !st.Accepted {
		status = metav1.ConditionFalse
	}
	want := metav1.Condition{
		Type: v1alpha1.ConditionAccepted, Status: status, Reason: st.Reason, Message: st.Message,
		ObservedGeneration: p.Generation,
	}
	var old *metav1.Condition
	for i := range p.Status.Conditions {
		if p.Status.Conditions[i].Type == v1alpha1.ConditionAccepted {
			old = &p.Status.Conditions[i]
		}
	}
	if old != nil && old.Status == want.Status && old.Reason == want.Reason && old.Message == want.Message &&
		old.ObservedGeneration == want.ObservedGeneration && p.Status.ObservedGeneration == p.Generation && len(p.Status.Conditions) == 1 {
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
	if len(spec) == 0 {
		return nil, true
	}
	b, err := json.Marshal([]map[string]any{
		{"op": "test", "path": "/spec", "value": spec},
		{"op": "add", "path": "/status", "value": map[string]any{
			"observedGeneration": p.Generation,
			"conditions":         []metav1.Condition{want},
		}},
	})
	if err != nil {
		return nil, true
	}
	return b, true
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
