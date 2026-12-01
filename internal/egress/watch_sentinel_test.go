package egress

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/cache"

	"github.com/samueltorres/boxe/api/v1alpha1"
	"github.com/samueltorres/boxe/internal/policy"
	"github.com/samueltorres/boxe/internal/policyschema"
)

// The LIST gate (D80), against a fake API server: the EgressPolicy
// ListerWatcher serves what each test says, and the CRD is current.

const sentinelTestNS = "team"

var sentinelTestLabels = map[string]string{"boxe.dev/profile": "x"}

// fakePolicyLW serves EgressPolicy LISTs from list (called with the number
// of the LIST, from 1) and records every call.
type fakePolicyLW struct {
	mu        sync.Mutex
	list      func(n int) *unstructured.UnstructuredList
	lists     []metav1.ListOptions
	watches   []metav1.ListOptions
	watchers  []*watch.FakeWatcher
	onWatch   func(*watch.FakeWatcher)
	watchList int // watches that asked for a streamed LIST
}

func (f *fakePolicyLW) ListWithContext(_ context.Context, o metav1.ListOptions) (runtime.Object, error) {
	f.mu.Lock()
	f.lists = append(f.lists, o)
	n, list := len(f.lists), f.list
	f.mu.Unlock()
	l := list(n)
	l.SetResourceVersion(strconv.Itoa(n))
	return l, nil
}

func (f *fakePolicyLW) WatchWithContext(_ context.Context, o metav1.ListOptions) (watch.Interface, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if o.SendInitialEvents != nil && *o.SendInitialEvents {
		// An API server without WatchList: the reflector falls back to a
		// LIST.
		f.watchList++
		return nil, fmt.Errorf("WatchList not supported")
	}
	f.watches = append(f.watches, o)
	fw := watch.NewFakeWithChanSize(16, false)
	f.watchers = append(f.watchers, fw)
	if f.onWatch != nil {
		f.onWatch(fw)
	}
	return fw, nil
}

func (f *fakePolicyLW) nLists() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.lists)
}

func (f *fakePolicyLW) setList(list func(n int) *unstructured.UnstructuredList) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.list = list
}

func (f *fakePolicyLW) lastWatcher() *watch.FakeWatcher {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.watchers) == 0 {
		return nil
	}
	return f.watchers[len(f.watchers)-1]
}

// routesPolicy is one policy with a route on each leg and a credential on
// the https rule, as stored.
func routesPolicy() *unstructured.Unstructured {
	return mustUnstructured(&testing.T{}, `
apiVersion: boxe.samueltorres.github.io/v1alpha1
kind: EgressPolicy
metadata: {name: a, namespace: team, resourceVersion: "1"}
spec:
  sandboxSelector: {matchLabels: {boxe.dev/profile: x}}
  enforcementMode: Enforce
  rules:
  - http: {hosts: [plain.example.com], routes: [{methods: [GET], paths: [/ok]}]}
  - https: {hosts: [api.example.com], routes: [{methods: [GET], paths: [/ok]}]}
`)
}

func sentinel() *unstructured.Unstructured {
	s := policyschema.Sentinel()
	s.SetResourceVersion("1")
	return s
}

// pruned is u without field, as an API server whose schema lacks it serves it.
func pruned(u *unstructured.Unstructured, fields ...string) *unstructured.Unstructured {
	u = u.DeepCopy()
	for _, f := range fields {
		policyschema.PruneField(u.Object, f)
	}
	return u
}

var routeFields = []string{"spec.rules[].http.routes", "spec.rules[].https.routes"}

func listOf(objs ...*unstructured.Unstructured) *unstructured.UnstructuredList {
	l := &unstructured.UnstructuredList{}
	l.SetAPIVersion("boxe.samueltorres.github.io/v1alpha1")
	l.SetKind("EgressPolicyList")
	for _, o := range objs {
		l.Items = append(l.Items, *o)
	}
	return l
}

func intactList(int) *unstructured.UnstructuredList { return listOf(sentinel(), routesPolicy()) }

// newSentinelTestWatcher is a Watcher whose CRD is current and whose
// EgressPolicy watch is served by lw. Its Pod and Sandbox informers never
// run: these tests use only the EgressPolicy side.
func newSentinelTestWatcher(t *testing.T, lw *fakePolicyLW) *Watcher {
	t.Helper()
	w, err := NewWatcher(&rest.Config{Host: "http://127.0.0.1:1"}, "boxe.local", slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)), nil)
	if err != nil {
		t.Fatal(err)
	}
	crd := &metav1.PartialObjectMetadata{ObjectMeta: metav1.ObjectMeta{
		Name: v1alpha1.EgressPolicyCRDName, Generation: 1, ResourceVersion: "1",
		Annotations: map[string]string{v1alpha1.SchemaRevisionAnnotation: strconv.Itoa(v1alpha1.SchemaRevision)},
	}}
	if err := w.watchPolicies(staticCRDLW(crd), lw); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	w.pol.Run(ctx)
	return w
}

// staticCRDLW serves one CRD, metadata only, and a watch that delivers
// nothing.
func staticCRDLW(crd *metav1.PartialObjectMetadata) cache.ListerWatcherWithContext {
	return &cache.ListWatch{
		ListWithContextFunc: func(context.Context, metav1.ListOptions) (runtime.Object, error) {
			return &metav1.PartialObjectMetadataList{ListMeta: metav1.ListMeta{ResourceVersion: "1"}, Items: []metav1.PartialObjectMetadata{*crd.DeepCopy()}}, nil
		},
		WatchFuncWithContext: func(_ context.Context, o metav1.ListOptions) (watch.Interface, error) {
			if o.SendInitialEvents != nil && *o.SendInitialEvents {
				return nil, fmt.Errorf("WatchList not supported")
			}
			return watch.NewFake(), nil
		},
	}
}

// routeMiss decides a request no route allows, on the https host.
func routeMiss(w *Watcher) (policy.Decision, error) {
	p, err := w.Policy(sentinelTestNS, sentinelTestLabels)
	if err != nil {
		return policy.Decision{}, err
	}
	return p.DecideRequest(policy.Request{Input: policy.Input{Leg: policy.LegTLS, Host: "api.example.com", Port: 443}, Method: "GET", Path: "/denied"}), nil
}

// routesEnforced says the compiled policy has its routes: a route miss is
// denied route_not_matched.
func routesEnforced(w *Watcher) (bool, string) {
	d, err := routeMiss(w)
	return err == nil && d.Verdict == policy.Deny && d.Reason == policy.ReasonNoMatchingRoute, fmt_(d, err)
}

func waitUntil(t *testing.T, timeout time.Duration, what string, cond func() (bool, string)) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		ok, last := cond()
		if ok {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s (last: %s)", what, last)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// staysDenied checks, for d, that policies stay unknown.
func staysDenied(t *testing.T, w *Watcher, d time.Duration, what string) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if err := w.PoliciesReady(); err == nil {
			dec, perr := routeMiss(w)
			t.Fatalf("%s: policies ready (route miss: %s)", what, fmt_(dec, perr))
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestPolicyListPrunedFirst is the skew once seen after a CRD change: the
// first LIST is served pruned (the sentinel and the policy without
// routes), later ones intact. Policies stay unknown for as long as the
// pruned LIST is served, the gateway lists again, and once a LIST is intact
// the compiled policy has its routes.
func TestPolicyListPrunedFirst(t *testing.T) {
	prunedList := func(int) *unstructured.UnstructuredList {
		return listOf(pruned(sentinel(), routeFields...), pruned(routesPolicy(), routeFields...))
	}
	lw := &fakePolicyLW{list: prunedList}
	w := newSentinelTestWatcher(t, lw)
	waitUntil(t, 10*time.Second, "the first LIST", func() (bool, string) { return lw.nLists() >= 1, "" })
	// However long the wait: the pruned LIST is never trusted.
	staysDenied(t, w, 3*time.Second, "pruned LIST")
	lw.setList(intactList)
	waitUntil(t, 30*time.Second, "routes enforced after a re-list", func() (bool, string) { return routesEnforced(w) })
	if n := lw.nLists(); n < 2 {
		t.Fatalf("no re-list: %d LISTs", n)
	}
}

// listedThenDenied waits for lw's first LIST and checks policies stay
// unknown after it.
func listedThenDenied(t *testing.T, w *Watcher, lw *fakePolicyLW, what string) {
	t.Helper()
	waitUntil(t, 10*time.Second, "the first LIST", func() (bool, string) { return lw.nLists() >= 1, "" })
	staysDenied(t, w, 1500*time.Millisecond, what)
}

func TestPolicyListWithoutSentinel(t *testing.T) {
	lw := &fakePolicyLW{list: func(int) *unstructured.UnstructuredList { return listOf(routesPolicy()) }}
	w := newSentinelTestWatcher(t, lw)
	listedThenDenied(t, w, lw, "no sentinel")
	if _, err := w.Policy(sentinelTestNS, sentinelTestLabels); !errors.Is(err, ErrPolicyUnknown) || !errors.Is(err, policyschema.ErrSentinel) {
		t.Fatalf("Policy: %v, want ErrPolicyUnknown and ErrSentinel", err)
	}
	lw.setList(intactList)
	waitUntil(t, 30*time.Second, "routes enforced once the sentinel is listed", func() (bool, string) { return routesEnforced(w) })
}

// TestPolicyListSentinelFieldPruned prunes each widening field alone from
// the sentinel (the policy is listed intact), and alters each.
func TestPolicyListSentinelFieldPruned(t *testing.T) {
	for _, f := range v1alpha1.WideningFields {
		for _, alter := range []bool{false, true} {
			name := f + " pruned"
			if alter {
				name = f + " altered"
			}
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				s := pruned(sentinel(), f)
				if alter {
					s = sentinel()
					setAll(t, s.Object, f, "altered")
				}
				if policyschema.CheckSentinel(s) == nil {
					t.Fatalf("CheckSentinel accepts the sentinel with %s", name)
				}
				lw := &fakePolicyLW{list: func(int) *unstructured.UnstructuredList { return listOf(s, routesPolicy()) }}
				w := newSentinelTestWatcher(t, lw)
				listedThenDenied(t, w, lw, name)
			})
		}
	}
}

// setAll sets field (v1alpha1.WideningFields syntax) to v wherever it is.
func setAll(t *testing.T, obj map[string]any, field string, v any) {
	t.Helper()
	parts := strings.Split(field, ".")
	var walk func(cur any, parts []string)
	walk = func(cur any, parts []string) {
		m, ok := cur.(map[string]any)
		if !ok {
			return
		}
		key := strings.TrimSuffix(parts[0], "[]")
		if _, ok := m[key]; !ok {
			return
		}
		if len(parts) == 1 {
			m[key] = v
			return
		}
		if strings.HasSuffix(parts[0], "[]") {
			for _, it := range m[key].([]any) {
				walk(it, parts[1:])
			}
			return
		}
		walk(m[key], parts[1:])
	}
	walk(obj, parts)
}

// TestPolicyListPrunedThenSentinelEvent: the LISTs are pruned and a watch,
// if one were opened, would deliver the sentinel intact. Policies stay
// unknown until a LIST is intact: a re-applied sentinel does not vouch for
// policies from a pruned LIST.
func TestPolicyListPrunedThenSentinelEvent(t *testing.T) {
	lw := &fakePolicyLW{
		list: func(int) *unstructured.UnstructuredList {
			return listOf(pruned(sentinel(), routeFields...), pruned(routesPolicy(), routeFields...))
		},
		onWatch: func(fw *watch.FakeWatcher) {
			s := sentinel()
			s.SetResourceVersion("100")
			fw.Modify(s)
		},
	}
	w := newSentinelTestWatcher(t, lw)
	listedThenDenied(t, w, lw, "pruned LIST, intact sentinel offered by watch")
	lw.mu.Lock()
	watches := len(lw.watches)
	lw.mu.Unlock()
	if watches != 0 {
		t.Fatalf("%d watches opened after only pruned LISTs", watches)
	}
	lw.setList(intactList)
	waitUntil(t, 30*time.Second, "routes enforced after an intact re-list", func() (bool, string) { return routesEnforced(w) })
}

// TestPolicyCacheSentinel: after a trusted LIST, a watch event that deletes
// the sentinel, or delivers it pruned, makes policies unknown; the sentinel
// intact again makes them known.
func TestPolicyCacheSentinel(t *testing.T) {
	lw := &fakePolicyLW{list: intactList}
	w := newSentinelTestWatcher(t, lw)
	waitUntil(t, 10*time.Second, "routes enforced", func() (bool, string) { return routesEnforced(w) })
	waitUntil(t, 10*time.Second, "a watch", func() (bool, string) { return lw.lastWatcher() != nil, "" })
	fw := lw.lastWatcher()
	rv := 10
	next := func(u *unstructured.Unstructured) *unstructured.Unstructured {
		rv++
		u.SetResourceVersion(strconv.Itoa(rv))
		return u
	}
	denied := func(what string) {
		t.Helper()
		waitUntil(t, 10*time.Second, what+": policies unknown", func() (bool, string) {
			_, err := w.Policy(sentinelTestNS, sentinelTestLabels)
			return errors.Is(err, ErrPolicyUnknown) && errors.Is(err, policyschema.ErrSentinel), fmt.Sprint(err)
		})
	}
	fw.Delete(next(sentinel()))
	denied("sentinel deleted")
	fw.Add(next(sentinel()))
	waitUntil(t, 10*time.Second, "sentinel re-added: routes enforced", func() (bool, string) { return routesEnforced(w) })
	for _, f := range []string{"spec.rules[].https.routes", "spec.rules[].http.effects", "spec.rules[].https.effects.replaceHeaders[].sandboxJwt"} {
		fw.Modify(next(pruned(sentinel(), f)))
		denied("pruned watch event of " + f)
		fw.Modify(next(sentinel()))
		waitUntil(t, 10*time.Second, f+" intact again: routes enforced", func() (bool, string) { return routesEnforced(w) })
	}
}

// TestPolicyListUnpaged: every LIST is one request without Limit or
// Continue, and none is streamed (WatchList).
func TestPolicyListUnpaged(t *testing.T) {
	lw := &fakePolicyLW{list: func(n int) *unstructured.UnstructuredList {
		if n == 1 {
			return listOf(routesPolicy())
		}
		return intactList(n)
	}}
	w := newSentinelTestWatcher(t, lw)
	waitUntil(t, 30*time.Second, "routes enforced", func() (bool, string) { return routesEnforced(w) })
	lw.mu.Lock()
	defer lw.mu.Unlock()
	if len(lw.lists) < 2 {
		t.Fatalf("%d LISTs, want a refused one and a trusted one", len(lw.lists))
	}
	for i, o := range lw.lists {
		if o.Limit != 0 || o.Continue != "" {
			t.Errorf("LIST %d: Limit %d Continue %q, want neither", i+1, o.Limit, o.Continue)
		}
	}
	if lw.watchList != 0 {
		t.Errorf("%d streamed LISTs (WatchList), want none", lw.watchList)
	}
	// A paged response is refused even with an intact sentinel.
	l := intactList(0)
	l.SetContinue("more")
	if err := policyschema.CheckList(l); !errors.Is(err, policyschema.ErrSentinel) {
		t.Errorf("CheckList of a paged LIST: %v", err)
	}
}

// TestSentinelNeverAPolicy: the sentinel compiles into no Sandbox's policy,
// in its own namespace and with any labels, its selector's labels included.
func TestSentinelNeverAPolicy(t *testing.T) {
	ns := v1alpha1.SchemaSentinelNamespace
	other := mustUnstructured(t, `
apiVersion: boxe.samueltorres.github.io/v1alpha1
kind: EgressPolicy
metadata: {name: everyone, namespace: boxe-system, resourceVersion: "1"}
spec:
  sandboxSelector: {}
  rules:
  - https: {hosts: [other.example.com]}
`)
	lw := &fakePolicyLW{list: func(int) *unstructured.UnstructuredList { return listOf(sentinel(), other, routesPolicy()) }}
	w := newSentinelTestWatcher(t, lw)
	waitUntil(t, 10*time.Second, "routes enforced", func() (bool, string) { return routesEnforced(w) })
	for _, labels := range []map[string]string{
		nil,
		{v1alpha1.SchemaSentinelLabel: "never"},
		{v1alpha1.SchemaSentinelLabel: ""},
		{v1alpha1.SchemaSentinelLabel: "never", "boxe.dev/profile": "x"},
	} {
		p, err := w.Policy(ns, labels)
		if err != nil {
			t.Fatal(err)
		}
		for _, sl := range p.Slots() {
			if sl.Rule.Policy.Name != "everyone" {
				t.Errorf("labels %v: a slot of %v", labels, sl.Rule.Policy)
			}
		}
		if len(p.Slots()) == 0 {
			t.Errorf("labels %v: everyone not compiled", labels)
		}
		for _, in := range []policy.Input{
			{Leg: policy.LegTLS, Host: v1alpha1.SchemaSentinelHost, Port: 443},
			{Leg: policy.LegCleartext, Host: v1alpha1.SchemaSentinelHost, Port: 80},
		} {
			if d := p.Decide(in); d.Verdict != policy.Deny {
				t.Errorf("labels %v: %v %s decided %s", labels, in.Leg, in.Host, fmt_(d, nil))
			}
		}
	}
	// Nor is it in boxe-controller's state.
	w.podH.synced.Store(true)
	w.sbxH.synced.Store(true)
	st, err := w.PolicyState()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range st.Policies {
		if policyschema.IsSentinel(p.Namespace, p.Name) {
			t.Errorf("the sentinel is in PolicyState")
		}
	}
	if st.SentinelErr != nil || len(st.Policies) != 2 {
		t.Errorf("PolicyState: %v, %d policies", st.SentinelErr, len(st.Policies))
	}
}

// TestPolicyStateRefusedList: while the gate refuses the LISTs,
// boxe-controller still sees the policies, with SentinelErr set.
func TestPolicyStateRefusedList(t *testing.T) {
	lw := &fakePolicyLW{list: func(int) *unstructured.UnstructuredList {
		return listOf(pruned(sentinel(), routeFields...), pruned(routesPolicy(), routeFields...))
	}}
	w := newSentinelTestWatcher(t, lw)
	w.podH.synced.Store(true)
	w.sbxH.synced.Store(true)
	waitUntil(t, 10*time.Second, "a refused LIST in PolicyState", func() (bool, string) {
		st, err := w.PolicyState()
		return err == nil && errors.Is(st.SentinelErr, policyschema.ErrSentinel) && len(st.Policies) == 1 && st.Policies[0].Name == "a",
			fmt.Sprintf("%v %v %d", err, st.SentinelErr, len(st.Policies))
	})
	lw.setList(intactList)
	waitUntil(t, 30*time.Second, "SentinelErr cleared after a trusted LIST", func() (bool, string) {
		st, err := w.PolicyState()
		return err == nil && st.SentinelErr == nil && len(st.Policies) == 1, fmt.Sprintf("%v %v", err, st.SentinelErr)
	})
	if ok, last := routesEnforced(w); !ok {
		t.Fatalf("routes not enforced: %s", last)
	}
}

// Sandboxes that differ only in boxe.dev/sandbox select the same policies
// and share one compiled policy; a policy naming one of them by
// boxe.dev/sandbox gives that one its own.
func TestPolicySharedAcrossSandboxLabels(t *testing.T) {
	one := mustUnstructured(t, `
apiVersion: boxe.samueltorres.github.io/v1alpha1
kind: EgressPolicy
metadata: {name: one, namespace: team, resourceVersion: "1"}
spec:
  sandboxSelector: {matchLabels: {boxe.dev/sandbox: s3}}
  rules:
  - http: {hosts: [one.example.com]}
`)
	lw := &fakePolicyLW{list: func(int) *unstructured.UnstructuredList { return listOf(sentinel(), routesPolicy(), one) }}
	w := newSentinelTestWatcher(t, lw)
	waitUntil(t, 10*time.Second, "routes enforced", func() (bool, string) { return routesEnforced(w) })
	sbx := func(name string) map[string]string {
		return map[string]string{"boxe.dev/profile": "x", "boxe.dev/sandbox": name}
	}
	p1, err1 := w.Policy(sentinelTestNS, sbx("s1"))
	p2, err2 := w.Policy(sentinelTestNS, sbx("s2"))
	p3, err3 := w.Policy(sentinelTestNS, sbx("s3"))
	if err := errors.Join(err1, err2, err3); err != nil {
		t.Fatal(err)
	}
	if p1 != p2 || p1 == p3 || p1.CoversName("one.example.com") || !p3.CoversName("one.example.com") || !p3.CoversName("api.example.com") {
		t.Errorf("shared %v, s3 distinct %v, s3 covers one.example.com %v", p1 == p2, p1 != p3, p3.CoversName("one.example.com"))
	}
}
