package nodeagent

import (
	"errors"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/samueltorres/boxe/api/v1alpha1"
)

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
	store := []*v1alpha1.EgressPolicy{mk("a", "coding", "a.example.com"), mk("b", "other", "b.example.com")}
	var listErr error
	lists := 0
	c := &PolicyCache{List: func(ns string) ([]*v1alpha1.EgressPolicy, error) {
		lists++
		var out []*v1alpha1.EgressPolicy
		for _, p := range store {
			if p.Namespace == ns {
				out = append(out, p)
			}
		}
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

	// An edit is reflected on the next call.
	store[0] = mk("a", "coding", "c.example.com")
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
	c := &PolicyCache{List: func(string) ([]*v1alpha1.EgressPolicy, error) { return nil, nil }}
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
	c := &PolicyCache{List: func(string) ([]*v1alpha1.EgressPolicy, error) { return nil, nil }}
	c.Synced()
	if _, err := c.Policy("team", nil); err != nil {
		t.Fatal(err) // memoized now
	}
	c.Stale = func() error { return stale }
	if _, err := c.Policy("team", nil); !errors.Is(err, ErrPolicyUnknown) || !errors.Is(err, stale) {
		t.Fatalf("Policy while stale = %v", err)
	}
}
