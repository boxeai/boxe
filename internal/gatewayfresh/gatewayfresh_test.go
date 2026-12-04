package gatewayfresh

import (
	"context"
	"errors"
	"flag"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"
	metadatafake "k8s.io/client-go/metadata/fake"
	"k8s.io/client-go/tools/cache"
	clocktesting "k8s.io/utils/clock/testing"

	"github.com/samueltorres/boxe/internal/freshness"
)

// listed is a list-watch whose List succeeds: wrapped, it establishes its
// freshness.Watch.
var listed = &cache.ListWatch{
	ListWithContextFunc: func(context.Context, metav1.ListOptions) (runtime.Object, error) {
		return &metav1.List{}, nil
	},
	WatchFuncWithContext: func(context.Context, metav1.ListOptions) (watch.Interface, error) {
		return watch.NewFake(), nil
	},
}

func TestFlagsDefaultToBoxeNodes(t *testing.T) {
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	f := Register(fs)
	if *f.StaleAfter != freshness.StaleAfter || *f.HeartbeatEvery != freshness.HeartbeatEvery || *f.HeartbeatTimeout != freshness.HeartbeatTimeout {
		t.Fatalf("defaults %s %s %s", *f.StaleAfter, *f.HeartbeatEvery, *f.HeartbeatTimeout)
	}
	if err := fs.Parse([]string{"-stale-after=10s", "-heartbeat-interval=3s", "-heartbeat-timeout=2s"}); err != nil {
		t.Fatal(err)
	}
	tr, err := f.New(nil, "boxe-egress", prometheus.NewRegistry(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if tm := tr.Timing(); tm != (freshness.Timing{StaleAfter: 10 * time.Second, HeartbeatEvery: 3 * time.Second, HeartbeatTimeout: 2 * time.Second}) {
		t.Fatalf("timing %+v", tm)
	}
}

func TestBadTimingsRefused(t *testing.T) {
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	f := Register(fs)
	_ = fs.Parse([]string{"-stale-after=5s", "-heartbeat-interval=10s"})
	if _, err := f.New(nil, "boxe-egress", prometheus.NewRegistry(), nil); err == nil {
		t.Fatal("a heartbeat interval above stale-after was accepted")
	}
}

func TestGaugeFollowsTheTracker(t *testing.T) {
	clk := clocktesting.NewFakeClock(time.Unix(1_000_000, 0))
	reg := prometheus.NewRegistry()
	tr, err := Register(flag.NewFlagSet("t", flag.ContinueOnError)).New(clk, "boxe-ingress", reg, nil)
	if err != nil {
		t.Fatal(err)
	}
	pods := tr.Watch("Pod")
	want := func(v float64) {
		t.Helper()
		_ = tr.Err() // re-judges at the clock's time
		got := -1.0
		mfs, err := reg.Gather()
		if err != nil {
			t.Fatal(err)
		}
		for _, mf := range mfs {
			if mf.GetName() == "boxe_ingress_api_stale" {
				got = mf.GetMetric()[0].GetGauge().GetValue()
			}
		}
		if got != v {
			t.Fatalf("boxe_ingress_api_stale = %v, want %v (%v)", got, v, tr.Err())
		}
	}
	// Stale until proven: the gauge starts at 1, the error names the
	// subject.
	if err := tr.Err(); err == nil || !strings.HasPrefix(err.Error(), "boxe-ingress's view of the API is stale") {
		t.Fatalf("new tracker: %v, want stale, named boxe-ingress", err)
	}
	want(1)
	if _, err := pods.Wrap(listed).ListWithContext(context.Background(), metav1.ListOptions{}); err != nil {
		t.Fatal(err)
	}
	want(1) // a watch alone proves nothing
	tr.Heartbeat(nil)
	want(0)
	// No heartbeat for stale-after: stale again, until one succeeds.
	clk.Step(freshness.StaleAfter + time.Second)
	want(1)
	tr.Heartbeat(errors.New("timeout"))
	want(1)
	tr.Heartbeat(nil)
	want(0)
}

func TestCRDHeartbeat(t *testing.T) {
	scheme := metadatafake.NewTestScheme()
	if err := metav1.AddMetaToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	crd := &metav1.PartialObjectMetadata{TypeMeta: metav1.TypeMeta{APIVersion: "apiextensions.k8s.io/v1", Kind: "CustomResourceDefinition"},
		ObjectMeta: metav1.ObjectMeta{Name: "egresspolicies.boxe.samueltorres.github.io"}}
	mc := metadatafake.NewSimpleMetadataClient(scheme, crd)
	if err := CRDHeartbeat(mc, crd.Name)(context.Background()); err != nil {
		t.Fatalf("GET of an existing CRD: %v", err)
	}
	if err := CRDHeartbeat(mc, "missing.example.com")(context.Background()); err == nil {
		t.Fatal("GET of a missing CRD succeeded")
	}
}
