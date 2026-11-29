package certminter

import "github.com/prometheus/client_golang/prometheus"

// IngressMetricsPrefix is the metric prefix of the Ingress Gateway's serving
// minter (boxe-ingress, container certs). The egress MITM minter has no
// metrics.
const IngressMetricsPrefix = "boxe_ingress_certs"

// Metrics are a minter's counters. A nil *Metrics counts nothing.
type Metrics struct {
	Mints    prometheus.Counter
	Hits     prometheus.Counter
	Refusals *prometheus.CounterVec
	Live     prometheus.Gauge
	// MaxLeaves and NewNameRate are the configured bounds (SetLimits), so
	// an alert can compare Live with the cap without restating it (P5.2).
	MaxLeaves   prometheus.Gauge
	NewNameRate prometheus.Gauge
}

// NewMetrics registers prefix_mints_total, prefix_cache_hits_total,
// prefix_refusals_total{reason}, prefix_live_leaves, prefix_max_leaves and
// prefix_new_name_rate on reg.
func NewMetrics(reg prometheus.Registerer, prefix string) *Metrics {
	m := &Metrics{
		Mints: prometheus.NewCounter(prometheus.CounterOpts{Name: prefix + "_mints_total",
			Help: "Leaves signed (new names and renewals)."}),
		Hits: prometheus.NewCounter(prometheus.CounterOpts{Name: prefix + "_cache_hits_total",
			Help: "Leaf requests answered from the cache or by joining a mint in flight for the same name."}),
		Refusals: prometheus.NewCounterVec(prometheus.CounterOpts{Name: prefix + "_refusals_total",
			Help: "Leaf requests refused, by reason."}, []string{"reason"}),
		Live: prometheus.NewGauge(prometheus.GaugeOpts{Name: prefix + "_live_leaves",
			Help: "Names holding an unexpired leaf in the minter's cache (the quantity the cap bounds)."}),
		MaxLeaves: prometheus.NewGauge(prometheus.GaugeOpts{Name: prefix + "_max_leaves",
			Help: "The configured cap on names holding a live leaf (--max-leaves; 0: no cap)."}),
		NewNameRate: prometheus.NewGauge(prometheus.GaugeOpts{Name: prefix + "_new_name_rate",
			Help: "The configured sustained rate of new names per second (--new-name-rate; 0: no limit)."}),
	}
	for _, r := range RefusalReasons {
		m.Refusals.WithLabelValues(r)
	}
	reg.MustRegister(m.Mints, m.Hits, m.Refusals, m.Live, m.MaxLeaves, m.NewNameRate)
	return m
}

// SetLimits records the minter's configured bounds.
func (m *Metrics) SetLimits(maxLeaves int, newNameRate float64) {
	if m != nil {
		m.MaxLeaves.Set(float64(maxLeaves))
		m.NewNameRate.Set(newNameRate)
	}
}

func (m *Metrics) minted() {
	if m != nil {
		m.Mints.Inc()
	}
}

func (m *Metrics) hit() {
	if m != nil {
		m.Hits.Inc()
	}
}

func (m *Metrics) refused(reason string) {
	if m != nil {
		m.Refusals.WithLabelValues(reason).Inc()
	}
}

func (m *Metrics) leaves(n int) {
	if m != nil {
		m.Live.Set(float64(n))
	}
}
