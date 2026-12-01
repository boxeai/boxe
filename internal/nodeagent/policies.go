package nodeagent

import (
	"errors"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/samueltorres/boxe/api/v1alpha1"
	"github.com/samueltorres/boxe/internal/policy"
	"github.com/samueltorres/boxe/internal/policyschema"
)

// ErrPolicyUnknown: the EgressPolicy cache cannot be trusted (not synced
// yet, or its list or watch is failing), so no Sandbox's policy can be
// determined.
var ErrPolicyUnknown = errors.New("egress policies unknown")

// PolicyCache computes Sandboxes' effective policies from an EgressPolicy
// informer cache, for the DNS relay and D97's comparison. It memoizes each
// compiled policy until the next change to any EgressPolicy, so a policy
// edit is reflected from the first query after the informer delivers it.
// Safe for concurrent use.
//
// The policies are decoded as the Egress Gateway decodes them (Q218):
// strictly, with policy.Decode, so a policy holding a field this build does
// not know (a misspelling the API server keeps since D82) is rejected as
// Invalid here as there. It allows nothing, so the relay answers none of
// its hosts and it adds no allowing slot, and the hosts it names stay
// denied for every Sandbox its selector, as decoded, selects. The schema
// sentinel is dropped, as by the gateway.
type PolicyCache struct {
	// List returns the cached EgressPolicies in a namespace, as served.
	List func(namespace string) ([]*unstructured.Unstructured, error)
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
	// decoded holds each namespace's decoded policies, and compiled each
	// distinct selection's compiled policy (policy.SelectionKey), so
	// Sandboxes that differ only in boxe.dev/sandbox share one compile.
	// Cleared with memo.
	decoded  map[string]decodedPolicies
	compiled map[string]*policy.Policy
}

type decodedPolicies struct {
	all     []*v1alpha1.EgressPolicy
	invalid map[policy.PolicyRef][]string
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
	if c.memo == nil {
		c.memo, c.decoded, c.compiled = map[string]*policy.Policy{}, map[string]decodedPolicies{}, map[string]*policy.Policy{}
	}
	dec, ok := c.decoded[namespace]
	if !ok {
		objs, err := c.List(namespace)
		if err != nil {
			return nil, errors.Join(ErrPolicyUnknown, err)
		}
		served := make([]*unstructured.Unstructured, 0, len(objs))
		for _, u := range objs {
			if !policyschema.IsSentinel(u.GetNamespace(), u.GetName()) {
				served = append(served, u)
			}
		}
		dec.all, dec.invalid = policy.DecodeAll(served)
		if c.Log != nil {
			for ref, problems := range dec.invalid {
				c.Log.Warn("EgressPolicy rejected: it holds what this build cannot decode", "namespace", ref.Namespace, "name", ref.Name, "problems", problems)
			}
		}
		c.decoded[namespace] = dec
	}
	selected, errs := policy.Select(dec.all, namespace, labels)
	for _, e := range errs {
		if c.Log != nil {
			c.Log.Warn("EgressPolicy selects nothing", "err", e)
		}
	}
	skey := policy.SelectionKey(namespace, selected)
	p, ok := c.compiled[skey]
	if !ok {
		p = policy.CompileInstall(c.Install.OrDefault(), selected, dec.invalid)
		c.compiled[skey] = p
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
