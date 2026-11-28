package decisionlog

import (
	"sort"
	"sync"
	"time"
)

// Limiter is a token bucket per budget key (a Sandbox's pod UID; one shared
// key for events without a Sandbox). Every decision is still made and
// counted; only its event is suppressed once the bucket is empty. Allows and
// denies spend the same budget: a Guest that floods denials cannot hide
// later allows behind them, and the summary says how many of each were not
// written.
type Limiter struct {
	// Rate is the sustained events per second per key; Burst the bucket size.
	Rate  float64
	Burst int
	// MaxKeys bounds the buckets kept; past it, new keys share one bucket.
	MaxKeys int

	mu      sync.Mutex
	buckets map[string]*bucket
}

// overflowKey is the shared bucket for keys past MaxKeys.
const overflowKey = "\x00overflow"

type bucket struct {
	tokens  float64
	last    time.Time
	sandbox any
	// Suppressed since the last summary.
	counts     map[SummaryCount]int
	total      int
	start, end time.Time
}

// Allow spends one token of m's key and reports whether the event may be
// written. A suppressed event is recorded for the next summary.
func (l *Limiter) Allow(m Meta, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.buckets == nil {
		l.buckets = map[string]*bucket{}
	}
	key := m.Key
	b := l.buckets[key]
	if b == nil {
		if l.MaxKeys > 0 && len(l.buckets) >= l.MaxKeys {
			key = overflowKey
			b = l.buckets[key]
		}
		if b == nil {
			b = &bucket{tokens: float64(l.Burst), last: now}
			l.buckets[key] = b
		}
	}
	if el := now.Sub(b.last).Seconds(); el > 0 {
		b.tokens = min(float64(l.Burst), b.tokens+el*l.Rate)
		b.last = now
	}
	if b.tokens >= 1 {
		b.tokens--
		return true
	}
	if b.total == 0 {
		b.start = now
		b.counts = map[SummaryCount]int{}
		if key != overflowKey {
			b.sandbox = m.Sandbox
		}
	}
	b.end = now
	b.total++
	b.counts[SummaryCount{Stage: m.Stage, Decision: m.Decision, Reason: m.Reason}]++
	return false
}

// drain returns a summary per bucket with suppressed events and resets
// them; it forgets buckets that are full again and have nothing to report.
func (l *Limiter) drain(now time.Time) []Summary {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []Summary
	keys := make([]string, 0, len(l.buckets))
	for k := range l.buckets {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		b := l.buckets[k]
		if b.total > 0 {
			s := Summary{Sandbox: b.sandbox, WindowStart: Stamp(b.start), WindowEnd: Stamp(b.end), Suppressed: b.total}
			for c, n := range b.counts {
				c.Count = n
				s.Counts = append(s.Counts, c)
			}
			sort.Slice(s.Counts, func(i, j int) bool {
				a, b := s.Counts[i], s.Counts[j]
				if a.Stage != b.Stage {
					return a.Stage < b.Stage
				}
				if a.Decision != b.Decision {
					return a.Decision < b.Decision
				}
				return a.Reason < b.Reason
			})
			out = append(out, s)
			b.total, b.counts, b.sandbox = 0, nil, nil
			continue
		}
		if b.tokens+now.Sub(b.last).Seconds()*l.Rate >= float64(l.Burst) {
			delete(l.buckets, k)
		}
	}
	return out
}
