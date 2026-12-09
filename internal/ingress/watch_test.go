package ingress

import (
	"bytes"
	"context"
	"errors"
	"fmt"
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
	"sigs.k8s.io/yaml"

	"github.com/boxeai/boxe/internal/ingresspolicy"
)

// fakeLW serves LISTs from list (called with the number of the LIST, from
// 1), or fails them with listErr.
type fakeLW struct {
	mu      sync.Mutex
	list    func(n int) runtime.Object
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
	return f.list(f.lists), nil
}

// WatchWithContext refuses a streamed LIST (WatchList), as an API server
// without it does, so the reflector falls back to a LIST.
func (f *fakeLW) WatchWithContext(_ context.Context, o metav1.ListOptions) (watch.Interface, error) {
	if o.SendInitialEvents != nil && *o.SendInitialEvents {
		return nil, errors.New("WatchList not supported")
	}
	return watch.NewFakeWithChanSize(16, false), nil
}

func policyList(objs ...*unstructured.Unstructured) func(int) runtime.Object {
	return func(n int) runtime.Object {
		l := &unstructured.UnstructuredList{}
		l.SetAPIVersion("boxe.boxeai.github.io/v1alpha1")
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
// (profile coding).
func narrowPolicy(t *testing.T) *unstructured.Unstructured {
	return mustObj(t, `
apiVersion: boxe.boxeai.github.io/v1alpha1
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
// "other" on 8080.
func fromPolicy(t *testing.T) *unstructured.Unstructured {
	return mustObj(t, `
apiVersion: boxe.boxeai.github.io/v1alpha1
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

// runPolicies runs w's IngressPolicy informer alone.
func runPolicies(ctx context.Context, w *Watcher) {
	go w.policies.RunWithContext(ctx)
	go func() {
		if cache.WaitForCacheSync(ctx.Done(), w.policies.HasSynced) {
			w.polH.synced.Store(true)
		}
	}()
}

// policyWatcher is a Watcher whose IngressPolicies are served by lw. Its
// other informers never run.
func policyWatcher(t *testing.T, lw *fakeLW) *Watcher {
	t.Helper()
	w, err := NewWatcher(&rest.Config{Host: "http://127.0.0.1:1"}, td, slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)))
	if err != nil {
		t.Fatal(err)
	}
	w.watchPolicies(reporting(lw.ListWithContext, lw.WatchWithContext, w.polH))
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	runPolicies(ctx, w)
	return w
}

// Nothing is read from the IngressPolicy cache before its first LIST, or
// while its LISTs fail; once one succeeds the policies are decided as
// written.
func TestWatcherPoliciesFailClosed(t *testing.T) {
	lw := &fakeLW{list: policyList(narrowPolicy(t), fromPolicy(t)), listErr: errors.New("connection refused")}
	w := policyWatcher(t, lw)
	until(t, 10*time.Second, "a failed LIST", func() (bool, string) {
		lw.mu.Lock()
		n := lw.lists
		lw.mu.Unlock()
		return n > 0, ""
	})
	if err := w.PoliciesReady(); err == nil {
		t.Fatal("ready while the LISTs fail")
	}
	if _, err := w.Policies(teamNS); err == nil {
		t.Fatal("policies read while the LISTs fail")
	}
	lw.mu.Lock()
	lw.listErr = nil
	lw.mu.Unlock()
	until(t, 30*time.Second, "policies enforced", func() (bool, string) { return enforced(w) })
}
