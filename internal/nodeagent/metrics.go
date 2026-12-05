package nodeagent

import "github.com/prometheus/client_golang/prometheus"

// Metrics are boxe-node's own gauges and counters (the decision metrics are
// decisionlog's).
type Metrics struct {
	// PolicyResets counts tunnels the Tunnel reset because their Sandbox's
	// Egress Policy narrowed, by phase: "narrowed" at t0, "window"
	// at t0 + the narrowing window.
	PolicyResets *prometheus.CounterVec
	// Narrowings counts the narrowings detected.
	Narrowings prometheus.Counter
	// APIStale is 1 while boxe-node's view of the API is stale.
	APIStale prometheus.Gauge
	// TableOwned is 1 while table inet boxe is built owned by boxe-node.
	TableOwned prometheus.Gauge
	// Bypasses is the number of bypasses the last scan found on pod
	// interfaces, -1 if it failed.
	Bypasses prometheus.Gauge
	// Quarantined is the number of pod interfaces boxe-node set down.
	Quarantined prometheus.Gauge
}

// NewMetrics registers boxe-node's metrics on reg, every label value
// created at 0.
func NewMetrics(reg prometheus.Registerer) *Metrics {
	m := &Metrics{
		PolicyResets: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "boxe_node_tunnel_policy_resets_total",
			Help: "Tunnels reset because their Sandbox's Egress Policy narrowed, by phase: narrowed (at once) or window (opened within the 90 s after).",
		}, []string{"phase"}),
		Narrowings: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "boxe_node_policy_narrowings_total",
			Help: "Narrowings of a Sandbox's Egress Policy detected by boxe-node.",
		}),
		APIStale: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "boxe_node_api_stale",
			Help: "1 while boxe-node cannot prove its view of the API fresh (a watch not established, or no successful heartbeat, for 30 s); its DNS relay then answers SERVFAIL and ingress delivery refuses.",
		}),
		TableOwned: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "boxe_node_table_owned",
			Help: "1 while table inet boxe is owned by boxe-node's netlink socket, so that no other process can change it; 0 when it is built unowned (-table-owner=never, or a kernel before 6.9 under auto).",
		}),
		Bypasses: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "boxe_node_pod_interface_bypasses",
			Help: "Hooks found on pod interfaces that let packets skip table inet boxe (XDP, tc, TCX, master or upper devices, nftables device hooks), at the last scan; -1 if the scan failed.",
		}),
		Quarantined: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "boxe_node_quarantined_interfaces",
			Help: "Pod interfaces boxe-node has set down because of a bypass.",
		}),
		TableOwned: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "boxe_node_table_owned",
			Help: "1 while table inet boxe is owned by boxe-node's netlink socket, so that no other process can change it; 0 when it is built unowned (-table-owner=never, or a kernel before 6.9 under auto).",
		}),
		Bypasses: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "boxe_node_pod_interface_bypasses",
			Help: "Hooks found on pod interfaces that let packets skip table inet boxe (XDP, tc, TCX, master or upper devices, nftables device hooks), at the last scan; -1 if the scan failed.",
		}),
		Quarantined: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "boxe_node_quarantined_interfaces",
			Help: "Pod interfaces boxe-node has set down because of a bypass.",
		}),
	}
	// Stale until proven fresh.
	m.APIStale.Set(1)
	for _, p := range []string{"narrowed", "window"} {
		m.PolicyResets.WithLabelValues(p)
	}
	reg.MustRegister(m.PolicyResets, m.Narrowings, m.APIStale, m.TableOwned, m.Bypasses, m.Quarantined)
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
