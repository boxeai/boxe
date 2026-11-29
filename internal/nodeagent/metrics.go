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
	// APIStale is 1 while boxe-node's view of the API is stale (D98).
	APIStale prometheus.Gauge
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
		APIStale: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "boxe_node_api_stale",
			Help: "1 while boxe-node cannot prove its view of the API fresh (D98: a watch not established, or no successful heartbeat, for 30 s); its DNS relay then answers SERVFAIL and ingress delivery refuses.",
		}),
	}
	// Stale until proven fresh.
	m.APIStale.Set(1)
	for _, p := range []string{"narrowed", "window"} {
		m.PolicyResets.WithLabelValues(p)
	}
	reg.MustRegister(m.PolicyResets, m.Narrowings, m.APIStale)
	return m
}

// OnReset is Narrowing.OnReset.
func (m *Metrics) OnReset(phase string, n int) {
	if phase == "narrowed" {
		m.Narrowings.Inc()
	}
	m.PolicyResets.WithLabelValues(phase).Add(float64(n))
}

// SetStale sets boxe_node_api_stale.
func (m *Metrics) SetStale(stale bool) {
	v := 0.0
	if stale {
		v = 1
	}
	m.APIStale.Set(v)
}
