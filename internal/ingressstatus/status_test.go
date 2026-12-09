package ingressstatus

import (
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

	"github.com/boxeai/boxe/api/v1alpha1"
	"github.com/boxeai/boxe/internal/ingress"
	"github.com/boxeai/boxe/internal/ingresspolicy"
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
apiVersion: boxe.boxeai.github.io/v1alpha1
kind: IngressPolicy
metadata: {name: good, namespace: team, generation: 3, uid: u-good}
spec:
  sandboxSelector: {matchLabels: {boxe.dev/profile: x}}
  rules:
  - ports: [8080]
    from: [{creator: {}}, {sandboxes: {matchLabels: {boxe.dev/profile: caller}}}]
`

// badValue passes the CRD schema (label values are not patterned there)
// but not the gateway: the selector does not parse.
const badValue = `
apiVersion: boxe.boxeai.github.io/v1alpha1
kind: IngressPolicy
metadata: {name: bad, namespace: team, generation: 1, uid: u-bad}
spec:
  sandboxSelector: {matchLabels: {boxe.dev/profile: "not a value!"}}
  rules:
  - ports: [8080]
    from: [{creator: {}}]
`

// unknownField is what a newer CRD could serve.
const unknownField = `
apiVersion: boxe.boxeai.github.io/v1alpha1
kind: IngressPolicy
metadata: {name: newer, namespace: team, generation: 1, uid: u-newer}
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
apiVersion: boxe.boxeai.github.io/v1alpha1
kind: IngressPolicy
metadata: {name: x, namespace: team}
spec: {sandboxSelector: {}, rules: []}`, false, "spec.rules: no rules"},
		{"two kinds", `
apiVersion: boxe.boxeai.github.io/v1alpha1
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

// TestStatusWrites: one patch per policy whose condition changes, none
// again once written.
func TestStatusWrites(t *testing.T) {
	good, bad := obj(t, goodPolicy), obj(t, badValue)
	in := &Input{Policies: []*unstructured.Unstructured{good, bad}}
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
	for name, want := range map[string]struct {
		u      *unstructured.Unstructured
		status string
		reason string
	}{"good": {good, "True", "Accepted"}, "bad": {bad, "False", "Invalid"}} {
		call, ok := byName[name]
		if !ok {
			t.Fatalf("no patch for %s", name)
		}
		if call.patch[0]["op"] != "test" || call.patch[0]["path"] != "/metadata/uid" || call.patch[0]["value"] != string(want.u.GetUID()) {
			t.Fatalf("%s: first op %v, want the /metadata/uid test", name, call.patch[0])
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

// TestStatusPatchTestsUID: the first op tests /metadata/uid, so a policy
// re-created under the same name is not written from the old one's verdict;
// the second adds the status.
func TestStatusPatchTestsUID(t *testing.T) {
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
	if len(ops) != 2 || ops[0].Op != "test" || ops[0].Path != "/metadata/uid" || string(ops[0].Value) != `"u-newer"` {
		t.Fatalf("ops %s, want the test of /metadata/uid first", p.calls[0].raw)
	}
	if ops[1].Op != "add" || ops[1].Path != "/status" {
		t.Errorf("second op %s %s", ops[1].Op, ops[1].Path)
	}
}

// TestPatchErrorsRetried: a refused patch (such as the 422 of a failed
// /metadata/uid test) is not counted as written and is made again next
// round.
func TestPatchErrorsRetried(t *testing.T) {
	in := &Input{Policies: []*unstructured.Unstructured{obj(t, goodPolicy)}}
	p := &fakePatcher{err: errors.New("the server rejected our request due to an error in our request (422)")}
	c, m := newController(t, in, p)
	c.Sync(context.Background())
	c.Sync(context.Background())
	if len(p.calls) != 2 {
		t.Fatalf("%d patches, want the one policy twice", len(p.calls))
	}
	if testutil.ToFloat64(m.Writes.WithLabelValues("error")) != 2 || c.Ready() == nil {
		t.Error("errors not counted, or ready after failed writes")
	}
}

// --- Watcher, against a fake ListerWatcher.

type fakeLW struct {
	mu      sync.Mutex
	list    func() []unstructured.Unstructured
	listErr error
	lists   int
}

func (f *fakeLW) ListWithContext(context.Context, metav1.ListOptions) (runtime.Object, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lists++
	if f.listErr != nil {
		return nil, f.listErr
	}
	l := &unstructured.UnstructuredList{Items: f.list()}
	l.SetResourceVersion(strconv.Itoa(f.lists))
	return l, nil
}

// WatchWithContext refuses a streamed LIST (WatchList), as an API server
// without it does, so the reflector falls back to a LIST.
func (f *fakeLW) WatchWithContext(_ context.Context, o metav1.ListOptions) (watch.Interface, error) {
	if o.SendInitialEvents != nil && *o.SendInitialEvents {
		return nil, errors.New("WatchList not supported")
	}
	return watch.NewFakeWithChanSize(16, false), nil
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestWatcherState: State fails while the LISTs fail (nothing is computed
// or written then), and once one succeeds it is the policies as served.
func TestWatcherState(t *testing.T) {
	good := obj(t, goodPolicy)
	pol := &fakeLW{list: func() []unstructured.Unstructured { return []unstructured.Unstructured{*good} }, listErr: errors.New("connection refused")}
	w, err := newWatcher(pol, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	w.Run(ctx)
	eventually(t, "a failed LIST", func() bool { pol.mu.Lock(); defer pol.mu.Unlock(); return pol.lists > 0 })
	if _, err := w.State(); err == nil {
		t.Fatal("state read while the LISTs fail")
	}
	pol.mu.Lock()
	pol.listErr = nil
	pol.mu.Unlock()
	var in Input
	eventually(t, "a successful LIST", func() bool {
		var err error
		in, err = w.State()
		return err == nil
	})
	if len(in.Policies) != 1 || in.Policies[0].GetName() != "good" {
		t.Fatalf("policies %v", in.Policies)
	}
}
