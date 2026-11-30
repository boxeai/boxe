package decisionlog

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Metrics are the counters derived from decision events. Every label has a
// closed set of values (docs/dev/contracts/decision-event.md, Metrics): never a
// host, path, name or Sandbox.
type Metrics struct {
	// Decisions counts every decision, whether or not its event was
	// written: boxe_decisions_total{component,stage,decision,reason,verdict,mode}.
	Decisions *prometheus.CounterVec
	// Suppressed counts events the budget did not write:
	// boxe_decision_events_suppressed_total{component,stage,decision,reason}.
	Suppressed *prometheus.CounterVec
	// Summaries counts summary events written.
	Summaries prometheus.Counter
	// WriteErrors counts events that could not be encoded or written.
	WriteErrors prometheus.Counter

	component string
}

// NewMetrics registers the decision counters of component with reg.
func NewMetrics(reg prometheus.Registerer, component string) *Metrics {
	m := &Metrics{
		component: component,
		Decisions: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "boxe_decisions_total",
			Help: "Enforcement decisions, by the decision event's bounded fields. Counts every decision, including those whose event was suppressed.",
		}, []string{"component", "stage", "decision", "reason", "verdict", "mode"}),
		Suppressed: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "boxe_decision_events_suppressed_total",
			Help: "Decision events not written because their Sandbox's event budget was spent; each is reported in a boxe.decision.suppressed summary.",
		}, []string{"component", "stage", "decision", "reason"}),
		Summaries: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "boxe_decision_event_summaries_total",
			Help:        "boxe.decision.suppressed summary events written.",
			ConstLabels: prometheus.Labels{"component": component},
		}),
		WriteErrors: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "boxe_decision_event_write_errors_total",
			Help:        "Decision events that could not be encoded or written to stdout.",
			ConstLabels: prometheus.Labels{"component": component},
		}),
	}
	reg.MustRegister(m.Decisions, m.Suppressed, m.Summaries, m.WriteErrors)
	return m
}

// ForComponent returns the counters of another component in the same
// process (boxe-node's DNS relay and ingress delivery): the decision and
// suppression counters are shared, since a registry holds each metric once,
// and the summary and write-error counters are registered with reg for
// component.
func (m *Metrics) ForComponent(reg prometheus.Registerer, component string) *Metrics {
	n := &Metrics{
		component:  component,
		Decisions:  m.Decisions,
		Suppressed: m.Suppressed,
		Summaries: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "boxe_decision_event_summaries_total",
			Help:        "boxe.decision.suppressed summary events written.",
			ConstLabels: prometheus.Labels{"component": component},
		}),
		WriteErrors: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "boxe_decision_event_write_errors_total",
			Help:        "Decision events that could not be encoded or written to stdout.",
			ConstLabels: prometheus.Labels{"component": component},
		}),
	}
	reg.MustRegister(n.Summaries, n.WriteErrors)
	return n
}

func (m *Metrics) decision(d Meta) {
	m.Decisions.WithLabelValues(m.component, d.Stage, d.Decision, d.Reason, d.Verdict, d.Mode).Inc()
}

func (m *Metrics) suppressed(d Meta) {
	m.Suppressed.WithLabelValues(m.component, d.Stage, d.Decision, d.Reason).Inc()
}

// NewRegistry is a registry with the Go runtime and process collectors.
func NewRegistry() *prometheus.Registry {
	reg := prometheus.NewRegistry()
	reg.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	return reg
}

// Serve serves reg's /metrics on addr until ctx ends. An empty addr serves
// nothing.
func Serve(ctx context.Context, addr string, reg *prometheus.Registry, log *slog.Logger) {
	if addr == "" {
		return
	}
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{Registry: reg}))
	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
	go func() {
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("metrics server", "addr", addr, "err", err)
		}
	}()
}
