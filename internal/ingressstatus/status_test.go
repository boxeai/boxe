package ingressstatus

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"
	"sigs.k8s.io/yaml"

	"github.com/samueltorres/boxe/api/v1alpha1"
	"github.com/samueltorres/boxe/internal/ingress"
	"github.com/samueltorres/boxe/internal/ingresspolicy"
	"github.com/samueltorres/boxe/internal/policyschema"
)

func obj(t *testing.T, s string) *unstructured.Unstructured {
	t.Helper()
	j, err := yaml.YAMLToJSON([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	u := &unstructured.Unstructured{}
	if err := u.UnmarshalJSON(j); err != nil {
		t.Fatal(err)
	}
	return u
}

const goodPolicy = `
apiVersion: boxe.samueltorres.github.io/v1alpha1
kind: IngressPolicy
metadata: {name: good, namespace: team, generation: 3}
spec:
  sandboxSelector: {matchLabels: {boxe.dev/profile: x}}
  rules:
  - ports: [8080]
    from: [{creator: {}}, {sandboxes: {matchLabels: {boxe.dev/profile: caller}}}]
`

// badValue passes the CRD schema (label values are not patterned there)
// but not the gateway: the selector does not parse.
const badValue = `
apiVersion: boxe.samueltorres.github.io/v1alpha1
kind: IngressPolicy
metadata: {name: bad, namespace: team, generation: 1}
spec:
  sandboxSelector: {matchLabels: {boxe.dev/profile: "not a value!"}}
  rules:
  - ports: [8080]
    from: [{creator: {}}]
`

// unknownField is what a newer CRD could serve.
const unknownField = `
apiVersion: boxe.samueltorres.github.io/v1alpha1
kind: IngressPolicy
metadata: {name: newer, namespace: team, generation: 1}
spec:
  sandboxSelector: {}
  rules:
  - ports: [8080]
    from: [{creator: {}}]
    when: {weekday: true}
`

// TestComputeIsTheGatewaysVerdict: the condition is Accepted exactly when
// the gateway uses the policy (ingress.ConvertPolicy, then Validate), and
// the False message is the gateway's error.
func TestComputeIsTheGatewaysVerdict(t *testing.T) {
	for _, tc := range []struct {
		name, src string
		accepted  bool
		msg       string
	}{
		{"valid", goodPolicy, true, MessageAccepted},
		{"selector does not parse", badValue, false, "spec.sandboxSelector"},
		{"unknown field", unknownField, false, "does not convert to this build's IngressPolicy"},
		{"no rules", `
apiVersion: boxe.samueltorres.github.io/v1alpha1
kind: IngressPolicy
metadata: {name: x, namespace: team}
spec: {sandboxSelector: {}, rules: []}`, false, "spec.rules: no rules"},
		{"two kinds", `
apiVersion: boxe.samueltorres.github.io/v1alpha1
kind: IngressPolicy
metadata: {name: x, namespace: team}
spec: {sandboxSelector: {}, rules: [{ports: [1], from: [{creator: {}, groups: [g]}]}]}`, false, "2 kinds set"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u := obj(t, tc.src)
			st := Compute(u)
			gatewayUses := ingresspolicy.Validate(ingress.ConvertPolicy(u)) == nil
			if st.Accepted != tc.accepted || st.Accepted != gatewayUses {
				t.Fatalf("Accepted %v, want %v (gateway uses it: %v): %+v", st.Accepted, tc.accepted, gatewayUses, st)
			}
			if !strings.Contains(st.Message, tc.msg) {
				t.Errorf("message %q lacks %q", st.Message, tc.msg)
			}
			wantReason := v1alpha1.ReasonAccepted
			if !tc.accepted {
				wantReason = v1alpha1.ReasonInvalid
				if err := ingresspolicy.Check(u.Object); err == nil || !strings.Contains(st.Message, err.Error()) {
					t.Errorf("message %q is not the gateway's error %v", st.Message, err)
				}
			}
			if st.Reason != wantReason {
				t.Errorf("reason %q, want %q", st.Reason, wantReason)
			}
		})
	}
}

type patchCall struct {
	ref   ingresspolicy.PolicyRef
	patch []map[string]any
	raw   []byte
}

type fakePatcher struct {
	mu    sync.Mutex
	calls []patchCall
	err   error
}

func (f *fakePatcher) patch(_ context.Context, ref ingresspolicy.PolicyRef, p []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	var ops []map[string]any
	_ = json.Unmarshal(p, &ops)
	f.calls = append(f.calls, patchCall{ref: ref, patch: ops, raw: p})
	return f.err
}

func newController(t *testing.T, in *Input, p *fakePatcher) (*Controller, *Metrics) {
	t.Helper()
	m := NewMetrics(prometheus.NewRegistry())
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	return &Controller{
		Source:  func() (Input, error) { return *in, nil },
		Patch:   p.patch,
		Metrics: m,
		Log:     slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:     func() time.Time { return now },
	}, m
}

// TestStatusWrites: one guarded patch per policy whose condition changes,
// none for the sentinel, none again once written.
func TestStatusWrites(t *testing.T) {
	good, bad := obj(t, goodPolicy), obj(t, badValue)
	sentinel := policyschema.Ingress.Sentinel()
	in := &Input{Policies: []*unstructured.Unstructured{good, bad, sentinel}}
	p := &fakePatcher{}
	c, m := newController(t, in, p)
	c.Sync(context.Background())
	if len(p.calls) != 2 {
		t.Fatalf("%d patches, want 2", len(p.calls))
	}
	byName := map[string]patchCall{}
	for _, call := range p.calls {
		byName[call.ref.Name] = call
	}
	if _, ok := byName[sentinel.GetName()]; ok && len(byName) != 2 {
		t.Fatal("the sentinel got a status")
	}
	for name, want := range map[string]struct {
		u      *unstructured.Unstructured
		status string
		reason string
	}{"good": {good, "True", "Accepted"}, "bad": {bad, "False", "Invalid"}} {
		call, ok := byName[name]
		if !ok {
			t.Fatalf("no patch for %s", name)
		}
		if call.patch[0]["op"] != "test" || call.patch[0]["path"] != "/spec" {
			t.Fatalf("%s: first op %v, want the /spec test", name, call.patch[0])
		}
		st := call.patch[1]["value"].(map[string]any)
		cond := st["conditions"].([]any)[0].(map[string]any)
		if cond["type"] != "Accepted" || cond["status"] != want.status || cond["reason"] != want.reason ||
			cond["observedGeneration"] != float64(want.u.GetGeneration()) || st["observedGeneration"] != float64(want.u.GetGeneration()) {
			t.Errorf("%s: status %v", name, st)
		}
	}
	if v := testutil.ToFloat64(m.Writes.WithLabelValues("ok")); v != 2 {
		t.Errorf("writes ok %v", v)
	}
	if v := testutil.ToFloat64(m.Policies.WithLabelValues("rejected", "Invalid")); v != 1 {
		t.Errorf("rejected gauge %v", v)
	}
	if c.Ready() != nil {
		t.Error("not ready after a full round")
	}

	// Once the status is as computed, nothing more is written.
	for _, call := range p.calls {
		u := map[string]*unstructured.Unstructured{"good": good, "bad": bad}[call.ref.Name]
		u.Object["status"] = call.patch[1]["value"]
	}
	p.calls = nil
	c.Sync(context.Background())
	if len(p.calls) != 0 {
		t.Fatalf("%d patches for an unchanged status", len(p.calls))
	}

	// A new generation is written again, keeping lastTransitionTime when
	// the condition's status is the same.
	oldLTT := good.Object["status"].(map[string]any)["conditions"].([]any)[0].(map[string]any)["lastTransitionTime"]
	good.SetGeneration(4)
	c.Now = func() time.Time { return time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC) }
	c.Sync(context.Background())
	if len(p.calls) != 1 || p.calls[0].ref.Name != "good" {
		t.Fatalf("patches %+v, want one for good", p.calls)
	}
	cond := p.calls[0].patch[1]["value"].(map[string]any)["conditions"].([]any)[0].(map[string]any)
	if cond["lastTransitionTime"] != oldLTT || cond["observedGeneration"] != float64(4) {
		t.Errorf("condition %v, want lastTransitionTime %v kept and generation 4", cond, oldLTT)
	}
}

// TestStatusPatchGuardsServedSpec (D81): the first op tests /spec against
// the spec exactly as served, fields this build does not know included.
func TestStatusPatchGuardsServedSpec(t *testing.T) {
	u := obj(t, unknownField)
	p := &fakePatcher{}
	c, _ := newController(t, &Input{Policies: []*unstructured.Unstructured{u}}, p)
	c.Sync(context.Background())
	if len(p.calls) != 1 {
		t.Fatalf("%d patches", len(p.calls))
	}
	var ops []struct {
		Op    string          `json:"op"`
		Path  string          `json:"path"`
		Value json.RawMessage `json:"value"`
	}
	if err := json.Unmarshal(p.calls[0].raw, &ops); err != nil {
		t.Fatal(err)
	}
	want, _ := json.Marshal(u.Object["spec"])
	if len(ops) != 2 || ops[0].Op != "test" || ops[0].Path != "/spec" || !bytes.Equal(ops[0].Value, want) {
		t.Fatalf("ops %s, want the test of /spec against %s first", p.calls[0].raw, want)
	}
	if ops[1].Op != "add" || ops[1].Path != "/status" {
		t.Errorf("second op %s %s", ops[1].Op, ops[1].Path)
	}
	if !bytes.Contains(ops[0].Value, []byte(`"when"`)) {
		t.Error("the guard dropped a field this build does not know")
	}
}

// TestNoWritesUntrusted (D81): while the sentinel is missing or pruned the
// controller writes nothing, the gauge says why, and a pending change is
// written once trusted again.
func TestNoWritesUntrusted(t *testing.T) {
	for _, sentinelErr := range []error{
		policyschema.Ingress.CheckSentinel(nil),
		policyschema.Ingress.CheckSentinel(pruned(policyschema.Ingress.Sentinel(), "spec.sandboxSelector.matchLabels")),
	} {
		if !errors.Is(sentinelErr, policyschema.ErrIngressSentinel) {
			t.Fatalf("not a sentinel error: %v", sentinelErr)
		}
		in := &Input{SentinelErr: sentinelErr, Policies: []*unstructured.Unstructured{obj(t, goodPolicy)}}
		p := &fakePatcher{}
		c, m := newController(t, in, p)
		c.Sync(context.Background())
		if len(p.calls) != 0 {
			t.Fatalf("%d patches under %v", len(p.calls), sentinelErr)
		}
		if testutil.ToFloat64(m.SentinelInvalid) != 1 || testutil.ToFloat64(m.Writes.WithLabelValues("ok")) != 0 {
			t.Error("gauge or writes counter wrong while untrusted")
		}
		in.SentinelErr = nil
		c.Sync(context.Background())
		if len(p.calls) != 1 || testutil.ToFloat64(m.SentinelInvalid) != 0 {
			t.Errorf("after trust returned: %d patches, gauge %v", len(p.calls), testutil.ToFloat64(m.SentinelInvalid))
		}
	}
}

// TestPatchErrorsRetried: a refused patch (such as the 422 of a failed
// /spec test) is not counted as written and is made again next round; a
// policy with no served spec is never written.
func TestPatchErrorsRetried(t *testing.T) {
	noSpec := obj(t, `{apiVersion: boxe.samueltorres.github.io/v1alpha1, kind: IngressPolicy, metadata: {name: nospec, namespace: team}}`)
	in := &Input{Policies: []*unstructured.Unstructured{obj(t, goodPolicy), noSpec}}
	p := &fakePatcher{err: errors.New("the server rejected our request due to an error in our request (422)")}
	c, m := newController(t, in, p)
	c.Sync(context.Background())
	c.Sync(context.Background())
	if len(p.calls) != 2 {
		t.Fatalf("%d patches, want the one policy twice", len(p.calls))
	}
	for _, call := range p.calls {
		if call.ref.Name == "nospec" {
			t.Fatal("a policy without a served spec was written")
		}
	}
	if testutil.ToFloat64(m.Writes.WithLabelValues("error")) != 2 || c.Ready() == nil {
		t.Error("errors not counted, or ready after failed writes")
	}
}

// --- Watcher, against fake ListerWatchers.

type fakeLW struct {
	mu       sync.Mutex
	list     func() []unstructured.Unstructured
	lists    []metav1.ListOptions
	watchers []*watch.FakeWatcher
	meta     bool
}

func (f *fakeLW) ListWithContext(_ context.Context, o metav1.ListOptions) (runtime.Object, error) {
	f.mu.Lock()
	f.lists = append(f.lists, o)
	n, list := len(f.lists), f.list
	f.mu.Unlock()
	items := list()
	if f.meta {
		l := &metav1.PartialObjectMetadataList{}
		l.ResourceVersion = strconv.Itoa(n)
		for _, it := range items {
			l.Items = append(l.Items, metav1.PartialObjectMetadata{ObjectMeta: metav1.ObjectMeta{Name: it.GetName(), Generation: it.GetGeneration(), ResourceVersion: "1"}})
		}
		return l, nil
	}
	l := &unstructured.UnstructuredList{Items: items}
	l.SetResourceVersion(strconv.Itoa(n))
	return l, nil
}

func (f *fakeLW) WatchWithContext(_ context.Context, o metav1.ListOptions) (watch.Interface, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if o.SendInitialEvents != nil && *o.SendInitialEvents {
		return nil, errors.New("WatchList not supported")
	}
	fw := watch.NewFakeWithChanSize(16, false)
	f.watchers = append(f.watchers, fw)
	return fw, nil
}

func (f *fakeLW) set(list func() []unstructured.Unstructured) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.list = list
}

func (f *fakeLW) nLists() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.lists)
}

func (f *fakeLW) lastWatcher() *watch.FakeWatcher {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.watchers) == 0 {
		return nil
	}
	return f.watchers[len(f.watchers)-1]
}

func pruned(u *unstructured.Unstructured, fields ...string) *unstructured.Unstructured {
	u = u.DeepCopy()
	for _, f := range fields {
		policyschema.PruneField(u.Object, f)
	}
	return u
}

func crdItem(gen int64) unstructured.Unstructured {
	u := unstructured.Unstructured{Object: map[string]any{}}
	u.SetName(v1alpha1.IngressPolicyCRDName)
	u.SetGeneration(gen)
	return u
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func startWatcher(t *testing.T, crd, pol *fakeLW) *Watcher {
	t.Helper()
	w, err := newWatcher(crd, pol, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	w.Run(ctx)
	return w
}

// TestWatcherListGate: a LIST whose sentinel is pruned (any one field) or
// missing gives SentinelErr and no policies; an intact one gives the
// policies as served, without the sentinel; LISTs are unpaged.
func TestWatcherListGate(t *testing.T) {
	good := obj(t, goodPolicy)
	sentinel := policyschema.Ingress.Sentinel()
	for _, tc := range []struct {
		name  string
		items []unstructured.Unstructured
	}{
		{"missing", []unstructured.Unstructured{*good}},
		{"pruned matchLabels", []unstructured.Unstructured{*pruned(good, "spec.sandboxSelector.matchLabels"), *pruned(sentinel, "spec.sandboxSelector.matchLabels")}},
		{"pruned sandboxes selector", []unstructured.Unstructured{*good, *pruned(sentinel, "spec.rules[].from[].sandboxes.matchExpressions")}},
		{"pruned emails", []unstructured.Unstructured{*good, *pruned(sentinel, "spec.rules[].from[].emails")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			crd := &fakeLW{meta: true, list: func() []unstructured.Unstructured { return []unstructured.Unstructured{crdItem(1)} }}
			pol := &fakeLW{list: func() []unstructured.Unstructured { return tc.items }}
			w := startWatcher(t, crd, pol)
			var in Input
			eventually(t, "a refused LIST", func() bool {
				var err error
				in, err = w.State()
				return err == nil && in.SentinelErr != nil
			})
			if !errors.Is(in.SentinelErr, policyschema.ErrIngressSentinel) || len(in.Policies) != 0 {
				t.Fatalf("state %+v", in)
			}
			// Intact again: the policies, as served.
			pol.set(func() []unstructured.Unstructured { return []unstructured.Unstructured{*good, *sentinel} })
			eventually(t, "a trusted LIST", func() bool {
				var err error
				in, err = w.State()
				return err == nil && in.SentinelErr == nil
			})
			if len(in.Policies) != 1 || in.Policies[0].GetName() != "good" {
				t.Fatalf("policies %v", in.Policies)
			}
			for _, o := range pol.lists {
				if o.Limit != 0 || o.Continue != "" {
					t.Errorf("paged LIST %+v", o)
				}
			}
		})
	}
}

// TestWatcherCachedSentinel: after a trusted LIST, the sentinel deleted or
// pruned by a watch event makes the state untrusted again; and a CRD
// generation change re-opens the watch (a new LIST).
func TestWatcherCachedSentinel(t *testing.T) {
	good := obj(t, goodPolicy)
	sentinel := policyschema.Ingress.Sentinel()
	sentinel.SetResourceVersion("1")
	crd := &fakeLW{meta: true, list: func() []unstructured.Unstructured { return []unstructured.Unstructured{crdItem(1)} }}
	pol := &fakeLW{list: func() []unstructured.Unstructured { return []unstructured.Unstructured{*good, *sentinel} }}
	w := startWatcher(t, crd, pol)
	trusted := func() bool { in, err := w.State(); return err == nil && in.SentinelErr == nil }
	untrusted := func() bool { in, err := w.State(); return err == nil && in.SentinelErr != nil }
	eventually(t, "trusted", trusted)

	p := pruned(sentinel, "spec.rules[].from[].sandboxes.matchLabels")
	p.SetResourceVersion("2")
	eventually(t, "a policy watch", func() bool { return pol.lastWatcher() != nil })
	pol.lastWatcher().Modify(p)
	eventually(t, "untrusted after a pruned watch event", untrusted)
	s3 := sentinel.DeepCopy()
	s3.SetResourceVersion("3")
	pol.lastWatcher().Modify(s3)
	eventually(t, "trusted again", trusted)
	pol.lastWatcher().Delete(s3)
	eventually(t, "untrusted after the sentinel is deleted", untrusted)

	// A CRD change re-opens the watch with a new LIST.
	before := pol.nLists()
	eventually(t, "a CRD watch", func() bool { return crd.lastWatcher() != nil })
	c2 := crdItem(2)
	crd.lastWatcher().Modify(&metav1.PartialObjectMetadata{ObjectMeta: metav1.ObjectMeta{Name: c2.GetName(), Generation: 2, ResourceVersion: "2"}})
	eventually(t, "a new LIST after the CRD change", func() bool { return pol.nLists() > before })
	eventually(t, "trusted under the new generation", trusted)
}
