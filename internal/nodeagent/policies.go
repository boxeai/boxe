package nodeagent

import (
	"errors"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"

	"github.com/samueltorres/boxe/api/v1alpha1"
	"github.com/samueltorres/boxe/internal/policy"
)

// ErrPolicyUnknown: the EgressPolicy cache cannot be trusted (not synced
// yet, or its list or watch is failing), so no Sandbox's policy can be
// determined.
var ErrPolicyUnknown = errors.New("egress policies unknown")

// PolicyCache computes Sandboxes' effective policies from an EgressPolicy
// informer cache, for the DNS relay. It memoizes each compiled policy until
// the next change to any EgressPolicy, so a policy edit is reflected from
// the first query after the informer delivers it. Safe for concurrent use.
type PolicyCache struct {
	// List returns the cached EgressPolicies in a namespace.
	List func(namespace string) ([]*v1alpha1.EgressPolicy, error)
	Log  *slog.Logger
	// Install is the install the policies are compiled for (P4.6): the
	// DNS relay must answer an ingress hostname exactly when the Egress
	// Gateway would allow it. The zero value is policy.DefaultInstall.
	Install policy.Install
	// OnChange, if set, is called after every change of the cache's
	// contents (Changed, Synced) and when a failing watch recovers, outside
	// the lock: boxe-node's D97 comparison (Narrowing.Changed).
	OnChange func()
	// Stale, if set, is boxe-node's freshness (D98): while it returns an
	// error no policy can be determined, and the DNS relay answers
	// SERVFAIL for every name.
	Stale func() error

	mu       sync.Mutex
	synced   bool
	watchErr error
	memo     map[string]*policy.Policy
}

// Changed is called for every EgressPolicy add, update and delete.
func (c *PolicyCache) Changed() {
	c.mu.Lock()
	c.memo = nil
	c.mu.Unlock()
	c.changed()
}

func (c *PolicyCache) changed() {
	if c.OnChange != nil {
		c.OnChange()
	}
}

// Synced is called once the informer has synced.
func (c *PolicyCache) Synced() {
	c.mu.Lock()
	c.synced, c.memo = true, nil
	c.mu.Unlock()
	c.changed()
}

// WatchFailed is called when a list or watch fails: policies are unknown
// until the next one succeeds.
func (c *PolicyCache) WatchFailed(err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.watchErr == nil && c.Log != nil {
		c.Log.Warn("EgressPolicy watch failing; the DNS relay denies until it recovers", "err", err)
	}
	c.watchErr, c.memo = err, nil
}

// WatchOK is called when a list or watch call succeeds.
func (c *PolicyCache) WatchOK() {
	c.mu.Lock()
	recovered := c.watchErr != nil
	if recovered && c.Log != nil {
		c.Log.Info("EgressPolicy watch recovered")
	}
	c.watchErr = nil
	c.mu.Unlock()
	if recovered {
		c.changed()
	}
}

// Policy returns the effective policy of a Sandbox in namespace with the
// given selection labels: policy.CompileInstall of policy.Select over the
// cache.
func (c *PolicyCache) Policy(namespace string, labels map[string]string) (*policy.Policy, error) {
	if c.Stale != nil {
		if err := c.Stale(); err != nil {
			return nil, errors.Join(ErrPolicyUnknown, err)
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.synced {
		return nil, ErrPolicyUnknown
	}
	if c.watchErr != nil {
		return nil, errors.Join(ErrPolicyUnknown, c.watchErr)
	}
	key := memoKey(namespace, labels)
	if p, ok := c.memo[key]; ok {
		return p, nil
	}
	all, err := c.List(namespace)
	if err != nil {
		return nil, errors.Join(ErrPolicyUnknown, err)
	}
	selected, errs := policy.Select(all, namespace, labels)
	for _, e := range errs {
		if c.Log != nil {
			c.Log.Warn("EgressPolicy selects nothing", "err", e)
		}
	}
	p := policy.CompileInstall(c.Install.OrDefault(), selected, nil)
	if c.memo == nil {
		c.memo = map[string]*policy.Policy{}
	}
	c.memo[key] = p
	return p, nil
}

func memoKey(namespace string, labels map[string]string) string {
	var b strings.Builder
	b.WriteString(namespace)
	for _, k := range slices.Sorted(maps.Keys(labels)) {
		b.WriteByte(0)
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(labels[k])
	}
	return b.String()
}
