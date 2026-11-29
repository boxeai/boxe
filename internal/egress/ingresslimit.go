package egress

import (
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

// The D67 limit on new ingress hostnames, per Sandbox, per gateway replica.
//
// DECISION(P4.6): a token bucket of 16 with one new hostname every 10
// seconds, a hostname being new when this Sandbox has not opened it on this
// replica within the last 15 minutes (the Ingress Gateway's leaf lifetime;
// a hostname in use is refreshed on every request and so never new again).
// Per Sandbox and replica that admits at most 16 + 0.1 x 900 = 106 new
// names per 15 minutes, against the 64 + 1 x 900 = 964 one boxe-ingress
// replica certifies (D60), so a single Guest cycling hostnames uses at most
// a ninth of it per egress replica (two replicas: under a quarter), while an
// agent that talks to a handful of peers never meets the limit.
const (
	DefaultIngressNewHostRate   = 0.1
	DefaultIngressNewHostBurst  = 16
	DefaultIngressNewHostWindow = 15 * time.Minute
	defaultIngressMaxSandboxes  = 65536
)

// IngressLimiter is the per-Sandbox token bucket on new ingress-domain
// hostnames (D67). It is consulted after the policy allowed a request and
// before any token is minted or any connection to boxe-ingress made, and
// it never asks whether the target exists. Repeat hostnames are never
// limited and spend nothing.
type IngressLimiter struct {
	// Rate is new hostnames per second, Burst the bucket size, Window how
	// long an opened hostname stays known (defaults above).
	Rate   float64
	Burst  int
	Window time.Duration
	// MaxSandboxes caps the Sandboxes tracked; past it, after a sweep, a
	// new Sandbox's new hostname is refused (fail closed).
	MaxSandboxes int
	Now          func() time.Time
	Metrics      *IngressLimitMetrics

	mu        sync.Mutex
	sandboxes map[string]*hostBucket
	calls     int
}

type hostBucket struct {
	tokens float64
	last   time.Time
	seen   map[string]time.Time
}

func (l *IngressLimiter) now() time.Time {
	if l.Now != nil {
		return l.Now()
	}
	return time.Now()
}

func (l *IngressLimiter) params() (float64, float64, time.Duration, int) {
	rate, burst, window, max := l.Rate, float64(l.Burst), l.Window, l.MaxSandboxes
	if rate <= 0 {
		rate = DefaultIngressNewHostRate
	}
	if burst <= 0 {
		burst = DefaultIngressNewHostBurst
	}
	if window <= 0 {
		window = DefaultIngressNewHostWindow
	}
	if max <= 0 {
		max = defaultIngressMaxSandboxes
	}
	return rate, burst, window, max
}

// Allow reports whether sandbox (its UID) may send a request to host now. A
// nil limiter allows everything; an empty sandbox key is refused.
func (l *IngressLimiter) Allow(sandbox, host string) bool {
	if l == nil {
		return true
	}
	if sandbox == "" {
		l.Metrics.count("refused")
		return false
	}
	rate, burst, window, max := l.params()
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.sandboxes == nil {
		l.sandboxes = map[string]*hostBucket{}
	}
	l.calls++
	if l.calls%1024 == 0 {
		l.sweepLocked(now, rate, burst, window)
	}
	b := l.sandboxes[sandbox]
	if b == nil {
		if len(l.sandboxes) >= max {
			l.sweepLocked(now, rate, burst, window)
		}
		if len(l.sandboxes) >= max {
			l.Metrics.count("refused")
			return false
		}
		b = &hostBucket{tokens: burst, last: now, seen: map[string]time.Time{}}
		l.sandboxes[sandbox] = b
		l.Metrics.setSandboxes(len(l.sandboxes))
	}
	if at, ok := b.seen[host]; ok && now.Sub(at) < window {
		b.seen[host] = now
		l.Metrics.count("repeat")
		return true
	}
	b.refill(now, rate, burst)
	if b.tokens < 1 {
		l.Metrics.count("rate_limited")
		return false
	}
	b.tokens--
	b.seen[host] = now
	l.Metrics.count("new")
	return true
}

func (b *hostBucket) refill(now time.Time, rate, burst float64) {
	if el := now.Sub(b.last).Seconds(); el > 0 {
		b.tokens = min(burst, b.tokens+el*rate)
	}
	b.last = now
}

// sweepLocked forgets hostnames past the window and Sandboxes with none
// left and a full bucket (forgetting them changes no answer).
func (l *IngressLimiter) sweepLocked(now time.Time, rate, burst float64, window time.Duration) {
	for k, b := range l.sandboxes {
		for h, at := range b.seen {
			if now.Sub(at) >= window {
				delete(b.seen, h)
			}
		}
		b.refill(now, rate, burst)
		if len(b.seen) == 0 && b.tokens >= burst {
			delete(l.sandboxes, k)
		}
	}
	l.Metrics.setSandboxes(len(l.sandboxes))
}

// IngressHostResults are the result label values of
// boxe_egress_ingress_hosts_total.
var IngressHostResults = []string{"repeat", "new", "rate_limited", "refused"}

// IngressLimitMetrics counts the limiter's answers.
type IngressLimitMetrics struct {
	Checks    *prometheus.CounterVec
	Sandboxes prometheus.Gauge
}

// NewIngressLimitMetrics registers boxe_egress_ingress_hosts_total and
// boxe_egress_ingress_limiter_sandboxes with reg.
func NewIngressLimitMetrics(reg prometheus.Registerer) *IngressLimitMetrics {
	m := &IngressLimitMetrics{
		Checks: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "boxe_egress_ingress_hosts_total",
			Help: "Requests to ingress-domain hostnames checked by the per-Sandbox new-hostname limit (D67), by result: repeat (opened within the window), new (admitted, one token spent), rate_limited (refused), refused (no Sandbox, or too many tracked).",
		}, []string{"result"}),
		Sandboxes: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "boxe_egress_ingress_limiter_sandboxes",
			Help: "Sandboxes the new-ingress-hostname limit currently tracks on this replica.",
		}),
	}
	// Every result exists from the start, at 0, so increase() over a
	// replica's first refusal is not lost (an alert, P5.2).
	for _, r := range IngressHostResults {
		m.Checks.WithLabelValues(r)
	}
	reg.MustRegister(m.Checks, m.Sandboxes)
	return m
}

func (m *IngressLimitMetrics) count(result string) {
	if m != nil {
		m.Checks.WithLabelValues(result).Inc()
	}
}

func (m *IngressLimitMetrics) setSandboxes(n int) {
	if m != nil {
		m.Sandboxes.Set(float64(n))
	}
}
