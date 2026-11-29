package nodeagent

import "github.com/prometheus/client_golang/prometheus"

// Metrics are boxe-node's own gauges and counters (the decision metrics are
// decisionlog's).
type Metrics struct {
	// PolicyResets counts tunnels the Tunnel reset because their Sandbox's
	// Egress Policy narrowed (D97), by phase: "narrowed" at t0, "window"
	// at t0 + NarrowingWindow.
	PolicyResets *prometheus.CounterVec
	// Narrowings counts the narrowings detected.
	Narrowings prometheus.Counter
}

// NewMetrics registers boxe-node's metrics on reg, every label value
// created at 0.
func NewMetrics(reg prometheus.Registerer) *Metrics {
	m := &Metrics{
		PolicyResets: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "boxe_node_tunnel_policy_resets_total",
			Help: "Tunnels reset because their Sandbox's Egress Policy narrowed (D97), by phase: narrowed (at once) or window (opened within the 90 s after).",
		}, []string{"phase"}),
		Narrowings: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "boxe_node_policy_narrowings_total",
			Help: "Narrowings of a Sandbox's Egress Policy detected by boxe-node (D97).",
		}),
	}
	for _, p := range []string{"narrowed", "window"} {
		m.PolicyResets.WithLabelValues(p)
	}
	reg.MustRegister(m.PolicyResets, m.Narrowings)
	return m
}

// OnReset is Narrowing.OnReset.
func (m *Metrics) OnReset(phase string, n int) {
	if phase == "narrowed" {
		m.Narrowings.Inc()
	}
	m.PolicyResets.WithLabelValues(phase).Add(float64(n))
}
