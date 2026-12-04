// Package gatewayfresh is a gateway processor's freshness judgement
// (internal/freshness): the same three timings as boxe-node, as flags with
// the same defaults; a gauge, 1 while the view is stale; and a heartbeat
// that GETs the gateway's own policy CRD, which its ClusterRole already
// grants by name. While the view is stale the gateway's watcher refuses
// every decision (internal/egress and internal/ingress, WithFreshness).
package gatewayfresh

import (
	"context"
	"flag"
	"log/slog"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/metadata"
	"k8s.io/utils/clock"

	"github.com/samueltorres/boxe/internal/freshness"
)

// Flags are the timings' flags.
type Flags struct {
	StaleAfter, HeartbeatEvery, HeartbeatTimeout *time.Duration
}

// Register adds -stale-after, -heartbeat-interval and -heartbeat-timeout
// to fs, as boxe-node has them.
func Register(fs *flag.FlagSet) *Flags {
	return &Flags{
		StaleAfter: fs.Duration("stale-after", freshness.StaleAfter,
			"the view of the API is stale once a watch or the heartbeat has not been proven for this long: every decision is refused (shorter only on test clusters)"),
		HeartbeatEvery:   fs.Duration("heartbeat-interval", freshness.HeartbeatEvery, "how often the policy CRD is read to prove the API reachable"),
		HeartbeatTimeout: fs.Duration("heartbeat-timeout", freshness.HeartbeatTimeout, "deadline of each heartbeat read"),
	}
}

// StaleGauge registers subject's gauge on reg, <subject>_api_stale with
// dashes as underscores (boxe_egress_api_stale, boxe_ingress_api_stale): 1
// while its view of the API is stale, from the start until proven fresh.
func StaleGauge(reg prometheus.Registerer, subject string) (prometheus.Gauge, error) {
	g := prometheus.NewGauge(prometheus.GaugeOpts{
		Name: strings.ReplaceAll(subject, "-", "_") + "_api_stale",
		Help: "1 while " + subject + "'s processor cannot prove its view of the API fresh (a watch not established, or no successful heartbeat, for its stale-after); it then refuses every decision.",
	})
	if err := reg.Register(g); err != nil {
		return nil, err
	}
	g.Set(1)
	return g, nil
}

// New returns subject's tracker (clk nil: the real clock) with the flags'
// timings, stale until proven fresh, with its StaleGauge on reg.
func (f *Flags) New(clk clock.WithTicker, subject string, reg prometheus.Registerer, log *slog.Logger) (*freshness.Tracker, error) {
	t := freshness.New(clk, log)
	t.Subject, t.Effect = subject, "every decision is refused until it is fresh"
	if err := t.SetTiming(freshness.Timing{StaleAfter: *f.StaleAfter, HeartbeatEvery: *f.HeartbeatEvery, HeartbeatTimeout: *f.HeartbeatTimeout}); err != nil {
		return nil, err
	}
	g, err := StaleGauge(reg, subject)
	if err != nil {
		return nil, err
	}
	t.OnChange = func(stale bool) {
		if stale {
			g.Set(1)
		} else {
			g.Set(0)
		}
	}
	if tm := t.Timing(); tm != (freshness.Timing{StaleAfter: freshness.StaleAfter, HeartbeatEvery: freshness.HeartbeatEvery, HeartbeatTimeout: freshness.HeartbeatTimeout}) && log != nil {
		log.Warn("freshness timings differ from the defaults (a test cluster)", "staleAfter", tm.StaleAfter.String(),
			"heartbeatInterval", tm.HeartbeatEvery.String(), "heartbeatTimeout", tm.HeartbeatTimeout.String())
	}
	return t, nil
}

var crdGVR = schema.GroupVersionResource{Group: "apiextensions.k8s.io", Version: "v1", Resource: "customresourcedefinitions"}

// CRDHeartbeat GETs the CRD named crd (metadata only), for Tracker.Run.
func CRDHeartbeat(mc metadata.Interface, crd string) func(context.Context) error {
	return func(ctx context.Context) error {
		_, err := mc.Resource(crdGVR).Get(ctx, crd, metav1.GetOptions{})
		return err
	}
}
