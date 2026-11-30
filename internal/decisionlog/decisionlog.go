// Package decisionlog writes decision events (docs/dev/contracts/decision-event.md)
// for every producer: the egress gateway's boxe-extproc and the DNS relay in
// boxe-node. It owns what the producers share: one JSON line per event, the
// Prometheus counters derived from the same records, and the per-Sandbox
// event budget that keeps a Guest from flooding the log, with the suppressed
// decisions counted and reported in periodic summary events.
package decisionlog

import (
	"context"
	"encoding/json"
	"io"
	"sync"
	"time"
)

// TimeFormat is the contract's time format: RFC 3339 UTC with milliseconds.
const TimeFormat = "2006-01-02T15:04:05.000Z07:00"

// Stamp formats t for an event's time field.
func Stamp(t time.Time) string { return t.UTC().Format(TimeFormat) }

// Meta is what the writer needs to know about an event besides its body:
// the bounded fields it counts by, and whose budget the event spends.
type Meta struct {
	Stage, Decision, Reason, Verdict, Mode string
	// Key names the budget: the Sandbox's pod UID, or "" for events with no
	// authenticated Sandbox (they share one budget).
	Key string
	// Sandbox is the event's sandbox object, repeated in a summary.
	Sandbox any
}

// Writer writes decision events as JSON lines, one Write per event. The zero
// value of everything but W writes every event and counts nothing.
type Writer struct {
	W         io.Writer
	Component string
	Instance  string
	Now       func() time.Time
	// Limiter, if set, bounds the events per budget key; what it suppresses
	// is counted and summarised.
	Limiter *Limiter
	// Metrics, if set, counts every decision and every suppressed event.
	Metrics *Metrics

	mu sync.Mutex
}

func (w *Writer) now() time.Time {
	if w.Now != nil {
		return w.Now()
	}
	return time.Now()
}

// Emit counts the decision and writes ev, unless the decision's budget is
// spent, in which case it is counted as suppressed and reported in the next
// summary. It reports whether ev was written.
func (w *Writer) Emit(m Meta, ev any) bool {
	if w == nil {
		return false
	}
	w.Count(m)
	if w.Limiter != nil && !w.Limiter.Allow(m, w.now()) {
		if w.Metrics != nil {
			w.Metrics.suppressed(m)
		}
		return false
	}
	return w.write(ev)
}

// Count counts a decision without writing an event: for decisions another
// process wrote the event for (Envoy's own access log).
func (w *Writer) Count(m Meta) {
	if w != nil && w.Metrics != nil {
		w.Metrics.decision(m)
	}
}

func (w *Writer) write(ev any) bool {
	if w.W == nil {
		return false
	}
	b, err := json.Marshal(ev)
	if err != nil {
		if w.Metrics != nil {
			w.Metrics.WriteErrors.Inc()
		}
		return false
	}
	b = append(b, '\n')
	w.mu.Lock()
	defer w.mu.Unlock()
	if _, err := w.W.Write(b); err != nil {
		if w.Metrics != nil {
			w.Metrics.WriteErrors.Inc()
		}
		return false
	}
	return true
}

// Summary is the periodic report of a budget's suppressed events
// (msg boxe.decision.suppressed). It is not a decision event: it carries no
// stage, and consumers that read only boxe.decision ignore it.
type Summary struct {
	Time        string         `json:"time"`
	Level       string         `json:"level"`
	Msg         string         `json:"msg"`
	Schema      int            `json:"schema"`
	Component   string         `json:"component"`
	Instance    string         `json:"instance"`
	Sandbox     any            `json:"sandbox,omitempty"`
	WindowStart string         `json:"window_start"`
	WindowEnd   string         `json:"window_end"`
	Suppressed  int            `json:"suppressed"`
	Counts      []SummaryCount `json:"counts"`
}

// SummaryCount is how many events of one kind a summary stands for.
type SummaryCount struct {
	Stage    string `json:"stage"`
	Decision string `json:"decision"`
	Reason   string `json:"reason"`
	Count    int    `json:"count"`
}

// Flush writes a summary for every budget with suppressed events.
func (w *Writer) Flush() {
	if w == nil || w.Limiter == nil {
		return
	}
	for _, s := range w.Limiter.drain(w.now()) {
		s.Time = Stamp(w.now())
		s.Level, s.Msg, s.Schema = "WARN", "boxe.decision.suppressed", 1
		s.Component, s.Instance = w.Component, w.Instance
		if w.write(s) && w.Metrics != nil {
			w.Metrics.Summaries.Inc()
		}
	}
}

// Run flushes summaries every interval until ctx ends, then once more.
func (w *Writer) Run(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			w.Flush()
			return
		case <-t.C:
			w.Flush()
		}
	}
}
