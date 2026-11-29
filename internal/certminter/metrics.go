package certminter

import "github.com/prometheus/client_golang/prometheus"

// Metrics are a minter's counters. A nil *Metrics counts nothing.
type Metrics struct {
	Mints    prometheus.Counter
	Hits     prometheus.Counter
	Refusals *prometheus.CounterVec
	Live     prometheus.Gauge
}

// NewMetrics registers prefix_mints_total, prefix_cache_hits_total,
// prefix_refusals_total{reason} and prefix_live_leaves on reg.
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
	}
	for _, r := range RefusalReasons {
		m.Refusals.WithLabelValues(r)
	}
	reg.MustRegister(m.Mints, m.Hits, m.Refusals, m.Live)
	return m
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
