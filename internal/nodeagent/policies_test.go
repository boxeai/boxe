package nodeagent

import (
	"errors"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"

	"github.com/samueltorres/boxe/api/v1alpha1"
	"github.com/samueltorres/boxe/internal/policy"
	"github.com/samueltorres/boxe/internal/policyschema"
)

// served is p as the API server serves it.
func served(t *testing.T, p *v1alpha1.EgressPolicy) *unstructured.Unstructured {
	t.Helper()
	m, err := runtime.DefaultUnstructuredConverter.ToUnstructured(p)
	if err != nil {
		t.Fatal(err)
	}
	return &unstructured.Unstructured{Object: m}
}

// listOf is a PolicyCache.List over store.
func listOf(store *[]*unstructured.Unstructured) func(string) ([]*unstructured.Unstructured, error) {
	return func(ns string) ([]*unstructured.Unstructured, error) {
		var out []*unstructured.Unstructured
		for _, u := range *store {
			if u.GetNamespace() == ns {
				out = append(out, u)
			}
		}
		return out, nil
	}
}

func TestPolicyCache(t *testing.T) {
	mk := func(name string, profile string, host string) *v1alpha1.EgressPolicy {
		return &v1alpha1.EgressPolicy{
			ObjectMeta: metav1.ObjectMeta{Namespace: "team", Name: name},
			Spec: v1alpha1.EgressPolicySpec{
				SandboxSelector: metav1.LabelSelector{MatchLabels: map[string]string{"boxe.dev/profile": profile}},
				Rules:           []v1alpha1.EgressRule{{HTTPS: &v1alpha1.HTTPSRule{Hosts: []v1alpha1.HostPattern{v1alpha1.HostPattern(host)}}}},
			},
		}
	}
	store := []*unstructured.Unstructured{served(t, mk("a", "coding", "a.example.com")), served(t, mk("b", "other", "b.example.com"))}
	var listErr error
	lists := 0
	list := listOf(&store)
	c := &PolicyCache{List: func(ns string) ([]*unstructured.Unstructured, error) {
		lists++
		out, _ := list(ns)
		return out, listErr
	}}
	coding := map[string]string{"boxe.dev/profile": "coding"}

	if _, err := c.Policy("team", coding); !errors.Is(err, ErrPolicyUnknown) {
		t.Fatalf("before sync: %v", err)
	}
	c.Synced()
	p, err := c.Policy("team", coding)
	if err != nil || !p.CoversName("a.example.com") || p.CoversName("b.example.com") {
		t.Fatalf("policy %v %v", p, err)
	}
	if _, _ = c.Policy("team", coding); lists != 1 {
		t.Errorf("not memoized: %d lists", lists)
	}
	// Sandboxes that differ only in boxe.dev/sandbox share the namespace's
	// decode and one compiled policy; one a policy names by boxe.dev/sandbox
	// gets its own.
	store = append(store, served(t, &v1alpha1.EgressPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: "team", Name: "one"},
		Spec: v1alpha1.EgressPolicySpec{
			SandboxSelector: metav1.LabelSelector{MatchLabels: map[string]string{"boxe.dev/sandbox": "s3"}},
			Rules:           []v1alpha1.EgressRule{{HTTPS: &v1alpha1.HTTPSRule{Hosts: []v1alpha1.HostPattern{"one.example.com"}}}},
		},
	}))
	c.Changed()
	lists = 0
	sbx := func(name string) map[string]string {
		return map[string]string{"boxe.dev/profile": "coding", "boxe.dev/sandbox": name}
	}
	p1, _ := c.Policy("team", sbx("s1"))
	p2, _ := c.Policy("team", sbx("s2"))
	p3, _ := c.Policy("team", sbx("s3"))
	if lists != 1 || p1 != p2 || p1 == p3 || p1.CoversName("one.example.com") || !p3.CoversName("one.example.com") || !p3.CoversName("a.example.com") {
		t.Errorf("per-Sandbox labels: %d lists, shared %v, s3 distinct %v", lists, p1 == p2, p1 != p3)
	}
	store = store[:2]
	c.Changed()

	// An edit is reflected on the next call.
	store[0] = served(t, mk("a", "coding", "c.example.com"))
	c.Changed()
	if p, _ := c.Policy("team", coding); p.CoversName("a.example.com") || !p.CoversName("c.example.com") {
		t.Error("edit not reflected")
	}

	// Other namespaces and labels select nothing.
	if p, _ := c.Policy("other", coding); p.Selected() {
		t.Error("policy from another namespace")
	}
	if p, _ := c.Policy("team", map[string]string{"boxe.dev/profile": "none"}); p.Selected() {
		t.Error("unselected labels got a policy")
	}

	// A failing watch makes every policy unknown until it recovers.
	c.WatchFailed(errors.New("connection refused"))
	if _, err := c.Policy("team", coding); !errors.Is(err, ErrPolicyUnknown) {
		t.Fatalf("watch failing: %v", err)
	}
	c.WatchOK()
	if _, err := c.Policy("team", coding); err != nil {
		t.Fatalf("after recovery: %v", err)
	}

	// A failing list is unknown too.
	c.Changed()
	listErr = errors.New("index")
	if _, err := c.Policy("team", coding); !errors.Is(err, ErrPolicyUnknown) {
		t.Fatalf("list failing: %v", err)
	}
}

// OnChange (D97's comparison) is called for every change of the cache, on
// sync and when a failing watch recovers, never with the lock held.
func TestPolicyCacheOnChange(t *testing.T) {
	c := &PolicyCache{List: func(string) ([]*unstructured.Unstructured, error) { return nil, nil }}
	calls := 0
	c.OnChange = func() {
		calls++
		_, _ = c.Policy("team", nil) // takes the lock
	}
	c.Synced()
	c.Changed()
	c.WatchOK() // not failing: no call
	c.WatchFailed(errors.New("down"))
	c.WatchOK()
	if calls != 3 {
		t.Fatalf("OnChange called %d times, want 3", calls)
	}
}

// D98: while boxe-node is stale no policy can be determined, so the relay
// answers SERVFAIL for every name; the memo is not consulted.
func TestPolicyCacheStale(t *testing.T) {
	stale := errors.New("stale")
	c := &PolicyCache{List: func(string) ([]*unstructured.Unstructured, error) { return nil, nil }}
	c.Synced()
	if _, err := c.Policy("team", nil); err != nil {
		t.Fatal(err) // memoized now
	}
	c.Stale = func() error { return stale }
	if _, err := c.Policy("team", nil); !errors.Is(err, ErrPolicyUnknown) || !errors.Is(err, stale) {
		t.Fatalf("Policy while stale = %v", err)
	}
}

// typoPolicy is a policy allowing api.example.com (passthrough on 443) to
// Sandboxes of profile coding, served with matchLabels misspelled
// matchLabel: the API server keeps the unknown field since D82, and a typed
// client would read an empty selector, selecting every Sandbox of the
// namespace.
func typoPolicy(t *testing.T) *unstructured.Unstructured {
	t.Helper()
	u := served(t, &v1alpha1.EgressPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: "team", Name: "typo"},
		Spec: v1alpha1.EgressPolicySpec{
			Rules: []v1alpha1.EgressRule{{TLSPassthrough: &v1alpha1.TLSPassthroughRule{Hosts: []v1alpha1.HostPattern{"api.example.com"}, Ports: []v1alpha1.Port{443}}}},
		},
	})
	u.Object["spec"].(map[string]any)["sandboxSelector"] = map[string]any{"matchLabel": map[string]any{"boxe.dev/profile": "coding"}}
	return u
}

// Q218: boxe-node decodes as the Egress Gateway does. A policy with a field
// this build does not know is Invalid: the relay answers none of its hosts,
// for the Sandboxes it was meant for or any other (its selector, as
// decoded, is empty), and it adds no allowing slot, only the deny the
// gateway decides for its hosts. The schema sentinel is no policy.
func TestPolicyCacheUnknownFieldInvalid(t *testing.T) {
	store := []*unstructured.Unstructured{typoPolicy(t), policyschema.Sentinel()}
	store[1].SetNamespace("team") // in the queried namespace, still dropped by name
	c := &PolicyCache{List: listOf(&store)}
	c.Synced()
	for _, labels := range []map[string]string{{"boxe.dev/profile": "coding"}, {"boxe.dev/profile": "other"}, {}} {
		p, err := c.Policy("team", labels)
		if err != nil {
			t.Fatal(err)
		}
		if d := p.DecideName("api.example.com"); d.Reason == policy.ReasonAllowed {
			t.Errorf("%v: api.example.com answered (%+v): the Invalid policy allows it", labels, d)
		}
		for _, s := range p.Slots() {
			if s.Verdict != policy.Deny {
				t.Errorf("%v: slot %+v from the Invalid policy", labels, s)
			}
		}
		rej := p.Rejections()
		if len(rej) != 1 || rej[0].Policy.Name != "typo" || rej[0].Reason != v1alpha1.ReasonInvalid {
			t.Errorf("%v: rejections %+v, want typo Invalid", labels, rej)
		}
	}

	// Spelled right, it is valid, and selects only its profile.
	fixed := typoPolicy(t)
	fixed.Object["spec"].(map[string]any)["sandboxSelector"] = map[string]any{"matchLabels": map[string]any{"boxe.dev/profile": "coding"}}
	store[0] = fixed
	c.Changed()
	if p, _ := c.Policy("team", map[string]string{"boxe.dev/profile": "coding"}); p.DecideName("api.example.com").Reason != policy.ReasonAllowed {
		t.Error("the valid policy does not allow its host")
	}
	if p, _ := c.Policy("team", map[string]string{"boxe.dev/profile": "other"}); p.Selected() {
		t.Error("the valid policy selects another profile")
	}
}

// Q218, D97: a policy turning Invalid (here, matchLabels misspelled in an
// edit) narrows the policy of every Sandbox it allowed something to, so
// their tunnels are reset.
func TestNarrowingOnPolicyTurningInvalid(t *testing.T) {
	fixed := typoPolicy(t)
	fixed.Object["spec"].(map[string]any)["sandboxSelector"] = map[string]any{"matchLabels": map[string]any{"boxe.dev/profile": "coding"}}
	store := []*unstructured.Unstructured{fixed}
	c := &PolicyCache{List: listOf(&store)}
	h := newNarrowHarness(t)
	h.n.Slots = func(ns string, labels map[string]string) ([]policy.Slot, error) {
		p, err := c.Policy(ns, labels)
		if err != nil {
			return nil, err
		}
		return p.Slots(), nil
	}
	c.OnChange = h.n.Changed
	c.Synced()
	reg := narrowReg("uid-a", "")
	reg.Binding.SelectionLabels = map[string]string{"boxe.dev/profile": "coding"}
	h.n.Add(reg)
	h.settle()
	h.step(2 * time.Second)
	h.wantResets()

	store[0] = typoPolicy(t)
	c.Changed()
	h.step(time.Second)
	h.wantResets(resetCall{"uid-a", time.Time{}, ReasonPolicyNarrowed})
}
