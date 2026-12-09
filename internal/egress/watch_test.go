package egress

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strconv"
	"sync"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/cache"

	"github.com/boxeai/boxe/internal/policy"
)

const watchTestNS = "team"

var watchTestLabels = map[string]string{"boxe.dev/profile": "x"}

// fakePolicyLW serves EgressPolicy LISTs of items, or fails them with
// listErr.
type fakePolicyLW struct {
	mu      sync.Mutex
	items   []*unstructured.Unstructured
	listErr error
	lists   int
}

func (f *fakePolicyLW) ListWithContext(context.Context, metav1.ListOptions) (runtime.Object, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lists++
	if f.listErr != nil {
		return nil, f.listErr
	}
	l := &unstructured.UnstructuredList{}
	l.SetAPIVersion("boxe.boxeai.github.io/v1alpha1")
	l.SetKind("EgressPolicyList")
	l.SetResourceVersion(strconv.Itoa(f.lists))
	for _, o := range f.items {
		l.Items = append(l.Items, *o.DeepCopy())
	}
	return l, nil
}

// WatchWithContext refuses a streamed LIST (WatchList), as an API server
// without it does, so the reflector falls back to a LIST.
func (f *fakePolicyLW) WatchWithContext(_ context.Context, o metav1.ListOptions) (watch.Interface, error) {
	if o.SendInitialEvents != nil && *o.SendInitialEvents {
		return nil, errors.New("WatchList not supported")
	}
	return watch.NewFakeWithChanSize(16, false), nil
}

// routesPolicy is one policy with a route on its https rule.
func routesPolicy(t *testing.T) *unstructured.Unstructured {
	return mustUnstructured(t, `
apiVersion: boxe.boxeai.github.io/v1alpha1
kind: EgressPolicy
metadata: {name: a, namespace: team, resourceVersion: "1"}
spec:
  sandboxSelector: {matchLabels: {boxe.dev/profile: x}}
  rules:
  - https: {hosts: [api.example.com], routes: [{methods: [GET], paths: [/ok]}]}
`)
}

// policyWatcher is a Watcher whose EgressPolicies are served by lw. Its Pod
// and Sandbox informers never run.
func policyWatcher(t *testing.T, lw *fakePolicyLW) *Watcher {
	t.Helper()
	w, err := NewWatcher(&rest.Config{Host: "http://127.0.0.1:1"}, "boxe.local", slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)), nil)
	if err != nil {
		t.Fatal(err)
	}
	w.watchPolicies(lw)
	if err := w.handle(w.policies, w.polH); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go w.policies.RunWithContext(ctx)
	go func() {
		if cache.WaitForCacheSync(ctx.Done(), w.policies.HasSynced) {
			w.polH.synced.Store(true)
			w.changed()
		}
	}()
	return w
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

// routesEnforced says a request no route allows is denied on the https host.
func routesEnforced(w *Watcher) (bool, string) {
	p, err := w.Policy(watchTestNS, watchTestLabels)
	if err != nil {
		return false, err.Error()
	}
	d := p.DecideRequest(policy.Request{Input: policy.Input{Leg: policy.LegTLS, Host: "api.example.com", Port: 443}, Method: "GET", Path: "/other"})
	return d.Verdict == policy.Deny && d.Reason == policy.ReasonNoMatchingRoute, fmt_(d, nil)
}

// Policies are unknown before the first LIST and while the LISTs fail; once
// one succeeds they are decided as written.
func TestPolicyWatchFailClosed(t *testing.T) {
	lw := &fakePolicyLW{items: []*unstructured.Unstructured{routesPolicy(t)}, listErr: errors.New("connection refused")}
	w := policyWatcher(t, lw)
	// Mark pod and sandbox caches synced so PolicyState exercises w.polH.
	w.podH.synced.Store(true)
	w.sbxH.synced.Store(true)
	waitUntil(t, 10*time.Second, "a failed LIST", func() (bool, string) {
		lw.mu.Lock()
		defer lw.mu.Unlock()
		return lw.lists > 0, ""
	})
	if _, err := w.Policy(watchTestNS, watchTestLabels); !errors.Is(err, ErrPolicyUnknown) {
		t.Fatalf("policy while the LISTs fail: %v", err)
	}
	if _, err := w.PolicyState(); err == nil {
		t.Fatal("policy state read while the LISTs fail")
	}
	lw.mu.Lock()
	lw.listErr = nil
	lw.mu.Unlock()
	waitUntil(t, 30*time.Second, "routes enforced", func() (bool, string) { return routesEnforced(w) })
}

// Sandboxes that differ only in boxe.dev/sandbox select the same policies
// and share one compiled policy; a policy naming one of them by
// boxe.dev/sandbox gives that one its own.
func TestPolicySharedAcrossSandboxLabels(t *testing.T) {
	one := mustUnstructured(t, `
apiVersion: boxe.boxeai.github.io/v1alpha1
kind: EgressPolicy
metadata: {name: one, namespace: team, resourceVersion: "1"}
spec:
  sandboxSelector: {matchLabels: {boxe.dev/sandbox: s3}}
  rules:
  - http: {hosts: [one.example.com]}
`)
	w := policyWatcher(t, &fakePolicyLW{items: []*unstructured.Unstructured{routesPolicy(t), one}})
	waitUntil(t, 10*time.Second, "routes enforced", func() (bool, string) { return routesEnforced(w) })
	sbx := func(name string) map[string]string {
		return map[string]string{"boxe.dev/profile": "x", "boxe.dev/sandbox": name}
	}
	p1, err1 := w.Policy(watchTestNS, sbx("s1"))
	p2, err2 := w.Policy(watchTestNS, sbx("s2"))
	p3, err3 := w.Policy(watchTestNS, sbx("s3"))
	if err := errors.Join(err1, err2, err3); err != nil {
		t.Fatal(err)
	}
	if p1 != p2 || p1 == p3 || p1.CoversName("one.example.com") || !p3.CoversName("one.example.com") || !p3.CoversName("api.example.com") {
		t.Errorf("shared %v, s3 distinct %v, s3 covers one.example.com %v", p1 == p2, p1 != p3, p3.CoversName("one.example.com"))
	}
}
