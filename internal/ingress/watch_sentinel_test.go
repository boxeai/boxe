package ingress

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

	"google.golang.org/protobuf/proto"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/cache"
	"sigs.k8s.io/yaml"

	"github.com/samueltorres/boxe/api/v1alpha1"
	"github.com/samueltorres/boxe/internal/ingresspolicy"
	"github.com/samueltorres/boxe/internal/policyschema"
)

// The CRD skew guard in boxe-ingress (P5.7; D25 and D80 as boxe-egress
// applies them, internal/egress/watch_sentinel_test.go), against a fake API
// server: the IngressPolicy ListerWatcher serves what each test says, and
// the CRD is served by a ListerWatcher the test can change.

// fakeLW serves LISTs from list (called with the number of the LIST, from
// 1) and records every call.
type fakeLW struct {
	mu        sync.Mutex
	list      func(n int) runtime.Object
	lists     []metav1.ListOptions
	watchers  []*watch.FakeWatcher
	onWatch   func(*watch.FakeWatcher)
	watchList int
}

func (f *fakeLW) ListWithContext(_ context.Context, o metav1.ListOptions) (runtime.Object, error) {
	f.mu.Lock()
	f.lists = append(f.lists, o)
	n, list := len(f.lists), f.list
	f.mu.Unlock()
	return list(n), nil
}

func (f *fakeLW) WatchWithContext(_ context.Context, o metav1.ListOptions) (watch.Interface, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if o.SendInitialEvents != nil && *o.SendInitialEvents {
		f.watchList++
		return nil, errors.New("WatchList not supported")
	}
	fw := watch.NewFakeWithChanSize(16, false)
	f.watchers = append(f.watchers, fw)
	if f.onWatch != nil {
		f.onWatch(fw)
	}
	return fw, nil
}

func (f *fakeLW) setList(list func(n int) runtime.Object) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.list = list
}

func (f *fakeLW) nLists() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.lists)
}

func (f *fakeLW) nWatches() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.watchers)
}

func (f *fakeLW) lastWatcher() *watch.FakeWatcher {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.watchers) == 0 {
		return nil
	}
	return f.watchers[len(f.watchers)-1]
}

func crdList(gen int64) func(int) runtime.Object {
	return func(int) runtime.Object {
		return &metav1.PartialObjectMetadataList{ListMeta: metav1.ListMeta{ResourceVersion: "1"},
			Items: []metav1.PartialObjectMetadata{{ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.IngressPolicyCRDName, Generation: gen, ResourceVersion: "1"}}}}
	}
}

func policyList(objs ...*unstructured.Unstructured) func(int) runtime.Object {
	return func(n int) runtime.Object {
		l := &unstructured.UnstructuredList{}
		l.SetAPIVersion("boxe.samueltorres.github.io/v1alpha1")
		l.SetKind("IngressPolicyList")
		l.SetResourceVersion(strconv.Itoa(n))
		for _, o := range objs {
			l.Items = append(l.Items, *o.DeepCopy())
		}
		return l
	}
}

func mustObj(t *testing.T, manifest string) *unstructured.Unstructured {
	t.Helper()
	u := &unstructured.Unstructured{}
	if err := yaml.Unmarshal([]byte(manifest), &u.Object); err != nil {
		t.Fatal(err)
	}
	return u
}

// narrowPolicy selects only Sandboxes of profile "other" and admits
// runnerID on 8080: it does not select the harness's target alice-1
// (profile coding). With its selector's matchLabels pruned it would select
// every Sandbox in the namespace, and admit runnerID to alice-1.
func narrowPolicy(t *testing.T) *unstructured.Unstructured {
	return mustObj(t, `
apiVersion: boxe.samueltorres.github.io/v1alpha1
kind: IngressPolicy
metadata: {name: narrow, namespace: research, uid: u-narrow, resourceVersion: "5"}
spec:
  sandboxSelector: {matchLabels: {boxe.dev/profile: other}}
  rules:
  - ports: [8080]
    from:
    - spiffeIDs: ["`+runnerID+`"]
`)
}

// fromPolicy selects alice-1's profile and admits Sandboxes of profile
// "other" on 8080: with the from selector pruned it would admit every
// Sandbox Caller in the namespace, bob-1 included.
func fromPolicy(t *testing.T) *unstructured.Unstructured {
	return mustObj(t, `
apiVersion: boxe.samueltorres.github.io/v1alpha1
kind: IngressPolicy
metadata: {name: from, namespace: research, uid: u-from, resourceVersion: "5"}
spec:
  sandboxSelector: {matchLabels: {boxe.dev/profile: coding}}
  rules:
  - ports: [8080]
    from:
    - sandboxes: {matchLabels: {boxe.dev/profile: other}}
`)
}

func ingressSentinel() *unstructured.Unstructured {
	s := policyschema.Ingress.Sentinel()
	s.SetUID("u-sentinel")
	s.SetResourceVersion("1")
	return s
}

func prune(u *unstructured.Unstructured, fields ...string) *unstructured.Unstructured {
	u = u.DeepCopy()
	for _, f := range fields {
		policyschema.PruneField(u.Object, f)
	}
	return u
}

var widening = []string{"spec.sandboxSelector.matchLabels", "spec.rules[].from[].sandboxes.matchLabels"}

// sentinelWatcher is a Watcher whose IngressPolicy CRD (generation 1) and
// IngressPolicies are served by crd and pol. Its Pod, Sandbox and Node
// informers never run: these tests use only the IngressPolicy side.
func sentinelWatcher(t *testing.T, crd, pol *fakeLW) *Watcher {
	t.Helper()
	w, err := NewWatcher(&rest.Config{Host: "http://127.0.0.1:1"}, td, slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if err := w.watchPolicies(crd, pol); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	w.pol.Run(ctx)
	until(t, 10*time.Second, "the IngressPolicy CRD synced", func() (bool, string) {
		crd, err := w.pol.CRD()
		return err == nil && crd != nil, fmt.Sprint(err)
	})
	return w
}

func until(t *testing.T, timeout time.Duration, what string, cond func() (bool, string)) {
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

// decide is what the gateway's engine says about runnerID on alice-1:8080
// and bob-1 (a Sandbox of profile coding) on alice-1:8080, from w.
func decide(w *Watcher) (svc, sbx ingresspolicy.Decision, err error) {
	pols, err := w.Policies(teamNS)
	if err != nil {
		return svc, sbx, err
	}
	target := ingresspolicy.Target{Namespace: teamNS, Name: "coding-x", UID: "sbx-a", Labels: map[string]string{"boxe.dev/profile": "coding"}}
	svc = ingresspolicy.Decide(ingresspolicy.Input{Policies: pols, Target: target, Port: 8080,
		Caller: ingresspolicy.Caller{Service: &ingresspolicy.Service{SPIFFEID: runnerID}}})
	sbx = ingresspolicy.Decide(ingresspolicy.Input{Policies: pols, Target: target, Port: 8080,
		Caller: ingresspolicy.Caller{Sandbox: &ingresspolicy.SandboxCaller{SPIFFEID: "spiffe://boxe.local/ns/research/sandbox/bob-1",
			Namespace: teamNS, SandboxName: "coding-y", SandboxUID: "sbx-b", Labels: map[string]string{"boxe.dev/profile": "coding"}}}})
	return svc, sbx, nil
}

// enforced says the policies are decided as written: runnerID is not
// admitted (narrow does not select alice-1), nor is bob-1 (from admits
// profile other only).
func enforced(w *Watcher) (bool, string) {
	svc, sbx, err := decide(w)
	if err != nil {
		return false, err.Error()
	}
	return w.PoliciesReady() == nil && !svc.Allowed && svc.Reason == ingresspolicy.ReasonNoMatchingRule && !sbx.Allowed, fmt.Sprintf("%+v %+v", svc, sbx)
}

// untrusted says nothing is decided: PoliciesReady and Policies are
// ErrUntrusted.
func untrusted(w *Watcher) (bool, string) {
	_, err := w.Policies(teamNS)
	r := w.PoliciesReady()
	return errors.Is(err, policyschema.ErrUntrusted) && errors.Is(r, policyschema.ErrUntrusted), fmt.Sprint(err, r)
}

// staysUntrusted checks for d that no policy is read, and so nothing
// admitted.
func staysUntrusted(t *testing.T, w *Watcher, d time.Duration, what string) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if ok, last := untrusted(w); !ok {
			svc, sbx, err := decide(w)
			t.Fatalf("%s: policies readable (%s; runner %+v, bob %+v, %v)", what, last, svc, sbx, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func intactPolicies(t *testing.T) func(int) runtime.Object {
	return policyList(ingressSentinel(), narrowPolicy(t), fromPolicy(t))
}

// TestIngressPolicyListPrunedFirst: the first LISTs are served pruned (the
// sentinel and both policies without their widening selectors, which would
// admit runnerID and bob-1); later ones intact. Nothing is decided for as
// long as the pruned LIST is served, the gateway lists again, and once a
// LIST is intact the policies are decided as written.
func TestIngressPolicyListPrunedFirst(t *testing.T) {
	pol := &fakeLW{list: policyList(prune(ingressSentinel(), widening...), prune(narrowPolicy(t), widening...), prune(fromPolicy(t), widening...))}
	w := sentinelWatcher(t, &fakeLW{list: crdList(1)}, pol)
	until(t, 10*time.Second, "the first LIST", func() (bool, string) { return pol.nLists() >= 1, "" })
	staysUntrusted(t, w, 3*time.Second, "pruned LIST")
	if !errors.Is(w.PoliciesReady(), policyschema.ErrIngressSentinel) {
		t.Fatalf("PoliciesReady: %v, want ErrIngressSentinel", w.PoliciesReady())
	}
	pol.setList(intactPolicies(t))
	until(t, 30*time.Second, "policies enforced after a re-list", func() (bool, string) { return enforced(w) })
	if n := pol.nLists(); n < 2 {
		t.Fatalf("no re-list: %d LISTs", n)
	}
}

func TestIngressPolicyListWithoutSentinel(t *testing.T) {
	pol := &fakeLW{list: policyList(narrowPolicy(t), fromPolicy(t))}
	w := sentinelWatcher(t, &fakeLW{list: crdList(1)}, pol)
	until(t, 10*time.Second, "the first LIST", func() (bool, string) { return pol.nLists() >= 1, "" })
	staysUntrusted(t, w, 1500*time.Millisecond, "no sentinel")
	pol.setList(intactPolicies(t))
	until(t, 30*time.Second, "policies enforced once the sentinel is listed", func() (bool, string) { return enforced(w) })
}

// TestIngressPolicyListSentinelFieldPruned prunes each field of the
// IngressPolicy sentinel alone (the policies are listed intact), and alters
// each.
func TestIngressPolicyListSentinelFieldPruned(t *testing.T) {
	for _, f := range v1alpha1.IngressSentinelFields {
		for _, alter := range []bool{false, true} {
			name := f + " pruned"
			if alter {
				name = f + " altered"
			}
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				s := prune(ingressSentinel(), f)
				if alter {
					s = ingressSentinel()
					setField(s.Object, f, "altered")
				}
				if policyschema.Ingress.CheckSentinel(s) == nil {
					t.Fatalf("CheckSentinel accepts the sentinel with %s", name)
				}
				pol := &fakeLW{list: policyList(s, narrowPolicy(t), fromPolicy(t))}
				w := sentinelWatcher(t, &fakeLW{list: crdList(1)}, pol)
				until(t, 10*time.Second, "the first LIST", func() (bool, string) { return pol.nLists() >= 1, "" })
				staysUntrusted(t, w, time.Second, name)
			})
		}
	}
}

// setField sets field (v1alpha1.IngressSentinelFields syntax) to v wherever
// it is.
func setField(obj map[string]any, field string, v any) {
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
			items, _ := m[key].([]any)
			for _, it := range items {
				walk(it, parts[1:])
			}
			return
		}
		walk(m[key], parts[1:])
	}
	walk(obj, strings.Split(field, "."))
}

// TestIngressPolicyListPrunedThenSentinelEvent: the LISTs are pruned, and a
// watch, if one were opened, would deliver the sentinel intact. Nothing is
// decided until a LIST is intact: a re-applied sentinel does not vouch for
// policies from a pruned LIST.
func TestIngressPolicyListPrunedThenSentinelEvent(t *testing.T) {
	pol := &fakeLW{
		list: policyList(prune(ingressSentinel(), widening...), prune(narrowPolicy(t), widening...)),
		onWatch: func(fw *watch.FakeWatcher) {
			s := ingressSentinel()
			s.SetResourceVersion("100")
			fw.Modify(s)
		},
	}
	w := sentinelWatcher(t, &fakeLW{list: crdList(1)}, pol)
	until(t, 10*time.Second, "the first LIST", func() (bool, string) { return pol.nLists() >= 1, "" })
	staysUntrusted(t, w, 1500*time.Millisecond, "pruned LIST, intact sentinel offered by watch")
	if n := pol.nWatches(); n != 0 {
		t.Fatalf("%d watches opened after only pruned LISTs", n)
	}
	pol.setList(intactPolicies(t))
	until(t, 30*time.Second, "policies enforced after an intact re-list", func() (bool, string) { return enforced(w) })
}

// TestIngressPolicyCacheSentinel: after a trusted LIST, a watch event that
// deletes the sentinel, or delivers it pruned, makes the cache untrusted;
// the sentinel intact again makes it trusted.
func TestIngressPolicyCacheSentinel(t *testing.T) {
	pol := &fakeLW{list: intactPolicies(t)}
	w := sentinelWatcher(t, &fakeLW{list: crdList(1)}, pol)
	until(t, 10*time.Second, "policies enforced", func() (bool, string) { return enforced(w) })
	until(t, 10*time.Second, "a watch", func() (bool, string) { return pol.lastWatcher() != nil, "" })
	fw := pol.lastWatcher()
	rv := 10
	next := func(u *unstructured.Unstructured) *unstructured.Unstructured {
		rv++
		u.SetResourceVersion(strconv.Itoa(rv))
		return u
	}
	fw.Delete(next(ingressSentinel()))
	until(t, 10*time.Second, "sentinel deleted: untrusted", func() (bool, string) { return untrusted(w) })
	fw.Add(next(ingressSentinel()))
	until(t, 10*time.Second, "sentinel re-added: enforced", func() (bool, string) { return enforced(w) })
	for _, f := range widening {
		fw.Modify(next(prune(ingressSentinel(), f)))
		until(t, 10*time.Second, "pruned watch event of "+f+": untrusted", func() (bool, string) { return untrusted(w) })
		fw.Modify(next(ingressSentinel()))
		until(t, 10*time.Second, f+" intact again: enforced", func() (bool, string) { return enforced(w) })
	}
}

// TestIngressPolicyListUnpaged: every LIST is one request without Limit or
// Continue, and none is streamed (WatchList).
func TestIngressPolicyListUnpaged(t *testing.T) {
	pol := &fakeLW{list: func(n int) runtime.Object {
		if n == 1 {
			return policyList(narrowPolicy(t))(n)
		}
		return intactPolicies(t)(n)
	}}
	w := sentinelWatcher(t, &fakeLW{list: crdList(1)}, pol)
	until(t, 30*time.Second, "policies enforced", func() (bool, string) { return enforced(w) })
	pol.mu.Lock()
	defer pol.mu.Unlock()
	if len(pol.lists) < 2 {
		t.Fatalf("%d LISTs, want a refused one and a trusted one", len(pol.lists))
	}
	for i, o := range pol.lists {
		if o.Limit != 0 || o.Continue != "" {
			t.Errorf("LIST %d: Limit %d Continue %q, want neither", i+1, o.Limit, o.Continue)
		}
	}
	if pol.watchList != 0 {
		t.Errorf("%d streamed LISTs (WatchList), want none", pol.watchList)
	}
}

// TestIngressSentinelNeverAPolicy: the sentinel is no policy of its
// namespace, even though it names a creator entry; another policy there is.
func TestIngressSentinelNeverAPolicy(t *testing.T) {
	other := mustObj(t, `
apiVersion: boxe.samueltorres.github.io/v1alpha1
kind: IngressPolicy
metadata: {name: everyone, namespace: boxe-system, uid: u-everyone, resourceVersion: "1"}
spec:
  sandboxSelector: {}
  rules:
  - ports: [8080]
    from: [{creator: {}}]
`)
	pol := &fakeLW{list: policyList(ingressSentinel(), other, narrowPolicy(t))}
	w := sentinelWatcher(t, &fakeLW{list: crdList(1)}, pol)
	until(t, 10*time.Second, "trusted", func() (bool, string) { err := w.PoliciesReady(); return err == nil, fmt.Sprint(err) })
	pols, err := w.Policies(v1alpha1.IngressSchemaSentinelNamespace)
	if err != nil {
		t.Fatal(err)
	}
	if len(pols) != 1 || pols[0].Name != "everyone" {
		t.Fatalf("policies of %s: %v", v1alpha1.IngressSchemaSentinelNamespace, pols)
	}
}

// TestIngressPolicyCRDChange: a change of the CRD's generation is untrusted
// until the watch it re-opens has listed (a new LIST), and a policy served
// at the same resourceVersion but decoded differently under the new schema
// is converted again, not taken from the memo of the old watch.
func TestIngressPolicyCRDChange(t *testing.T) {
	crd := &fakeLW{list: crdList(1)}
	unknown := narrowPolicy(t)
	unknown.Object["spec"].(map[string]any)["futureField"] = "x"
	pol := &fakeLW{list: policyList(ingressSentinel(), unknown, fromPolicy(t))}
	w := sentinelWatcher(t, crd, pol)
	// A field this build does not know: the policy is refused (it allows
	// nothing and makes the namespace's refusals ingress_policy_invalid).
	until(t, 10*time.Second, "the policy with an unknown field refused", func() (bool, string) {
		svc, _, err := decide(w)
		return err == nil && !svc.Allowed && svc.Reason == ingresspolicy.ReasonPolicyInvalid, fmt.Sprintf("%+v %v", svc, err)
	})
	// The CRD changes (generation 2): the same objects, at the same
	// resourceVersions, are now served without the unknown field.
	before := pol.nLists()
	pol.setList(intactPolicies(t))
	until(t, 10*time.Second, "a CRD watch", func() (bool, string) { return crd.lastWatcher() != nil, "" })
	crd.lastWatcher().Modify(&metav1.PartialObjectMetadata{ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.IngressPolicyCRDName, Generation: 2, ResourceVersion: "2"}})
	until(t, 10*time.Second, "a new LIST after the CRD change", func() (bool, string) { return pol.nLists() > before, "" })
	until(t, 10*time.Second, "enforced under the new generation, re-converted", func() (bool, string) { return enforced(w) })
	if n := w.pol.Opened(); n != 2 {
		t.Fatalf("IngressPolicy watch opened %d times, want 2", n)
	}
}

// TestGatewayRefusesFromUntrustedPolicies is the guard through the
// gateway's decision path, with the real Watcher: while the IngressPolicy
// LIST is served pruned (narrow's selector would then select alice-1 and
// admit the runner), every request is refused with the one answer before
// admission (403 not_allowed, D66), its event ingress_policy_untrusted, the
// same bytes as a missing target's; never admitted. Once a LIST is intact
// the runner is refused no_ingress_policy, as the policy says.
func TestGatewayRefusesFromUntrustedPolicies(t *testing.T) {
	h := newHarness(t)
	pol := &fakeLW{list: policyList(prune(ingressSentinel(), widening...), prune(narrowPolicy(t), widening...))}
	w := sentinelWatcher(t, &fakeLW{list: crdList(1)}, pol)
	h.s.Policies = w
	svc := func(host string) req { return h.asService(h.request(host), runnerID) }
	until(t, 10*time.Second, "the pruned LIST refused", func() (bool, string) { return untrusted(w) })
	for i := 0; i < 20; i++ {
		_, a := h.refusedResponse(svc(webHost), ReasonIngressPolicyUntrusted)
		_, b := h.refusedResponse(svc("8080-nobody.research.sandboxes.internal"), ReasonSandboxNotFound)
		if a.GetStatus().GetCode() != 403 || !proto.Equal(a, b) {
			t.Fatalf("untrusted %v, missing target %v", a, b)
		}
		time.Sleep(20 * time.Millisecond)
	}
	pol.setList(policyList(ingressSentinel(), narrowPolicy(t)))
	until(t, 30*time.Second, "trusted", func() (bool, string) { err := w.PoliciesReady(); return err == nil, fmt.Sprint(err) })
	h.refused(svc(webHost), ReasonNoIngressPolicy)
}

// splitPolicies is ready at step 6 and untrusted at step 8: the cache
// stopped being trusted in between.
type splitPolicies struct{}

func (splitPolicies) PoliciesReady() error { return nil }
func (splitPolicies) Policies(string) ([]*v1alpha1.IngressPolicy, error) {
	return nil, errors.New("IngressPolicy cache not synced")
}

// TestPolicyUntrustedWire: an untrusted cache is never a 503 that depends
// on the target (D66); a cache that cannot be read at all is still
// policy_unknown before the target is looked up; a cache that fails between
// the two checks is refused as untrusted, not admitted and not a 503; and
// the target's creator is told the precise reason, as for the other
// step-8 reasons.
func TestPolicyUntrustedWire(t *testing.T) {
	h := newHarness(t)
	h.pol.ready = errUntrusted
	h.refused(h.asService(h.request(webHost), runnerID), ReasonIngressPolicyUntrusted)
	h.pol.ready = errFake
	h.refused(h.asService(h.request(webHost), runnerID), ReasonPolicyUnknown)
	h.s.Policies = splitPolicies{}
	h.refused(h.asService(h.request(webHost), runnerID), ReasonIngressPolicyUntrusted)

	ph := newPeopleHarness(t)
	ph.pol.ready = errUntrusted
	// alice created alice-1: the precise reason; bob did not.
	ph.refusedWith(ph.bearer(ph.request(webHost), "alice", "boxe"), 403, string(ReasonIngressPolicyUntrusted), ReasonIngressPolicyUntrusted)
	ph.refusedWith(ph.bearer(ph.request(webHost), "bob", "boxe"), 403, WireNotAllowed, ReasonIngressPolicyUntrusted)
}

var _ cache.ListerWatcherWithContext = (*fakeLW)(nil)
