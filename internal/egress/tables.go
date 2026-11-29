package egress

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strconv"
	"sync"
	"time"

	listenerv3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/samueltorres/boxe/internal/policy"
)

// Tables is the set of server-name tables the gateway's Envoy holds, and
// the bridge between the CONNECT leg and the LDS server: a policy key is
// handed to a tunnel only once Envoy has acknowledged a listener holding its
// table, so chain selection never sees a key it does not know.
//
// The set is the union of the tables of every live Sandbox (SetLive, kept
// current from the watch caches so most CONNECTs find their key ready) and
// of every table handed out in the last Recent (a tunnel authorised just
// before a policy change keeps its table until it has certainly started).
// Compiled policies are kept by key for Retain, so the connection log
// can name the rule behind a connection Envoy decided alone.
type Tables struct {
	Log *slog.Logger
	// Recent is how long a handed-out table stays without a live Sandbox
	// using it. Retain is how long a compiled policy stays known by key.
	Recent, Retain time.Duration
	Now            func() time.Time
	// BodyLimit, when set, replaces the template's
	// per_connection_buffer_limit_bytes: the cap on a body Envoy buffers
	// for SigV4 signing (Server.SigV4BodyLimit must equal it). Fixed for
	// the process's life, so it never changes a pushed listener.
	BodyLimit uint32

	mu       sync.Mutex
	live     map[string]Table
	recent   map[string]recentTable
	policies map[string]keptPolicy
	version  uint64
	current  *Snapshot
	acked    uint64
	ackedSet map[string]bool
	changed  chan struct{} // closed and replaced on every new snapshot
	ackCh    chan struct{} // closed and replaced on every acknowledgement
}

type recentTable struct {
	table    Table
	lastUsed time.Time
}

type keptPolicy struct {
	policy   *policy.Policy
	lastUsed time.Time
}

// Snapshot is one version of mitm_listener.
type Snapshot struct {
	Version  string
	Listener *listenerv3.Listener
	Keys     map[string]bool
}

func (t *Tables) now() time.Time {
	if t.Now != nil {
		return t.Now()
	}
	return time.Now()
}

func (t *Tables) initLocked() {
	if t.changed == nil {
		t.changed = make(chan struct{})
		t.ackCh = make(chan struct{})
		t.live = map[string]Table{}
		t.recent = map[string]recentTable{}
		t.policies = map[string]keptPolicy{}
		t.ackedSet = map[string]bool{}
	}
}

// Current returns the newest snapshot and a channel closed when a newer one
// exists. The snapshot is nil until the first rebuild.
func (t *Tables) Current() (*Snapshot, <-chan struct{}) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.initLocked()
	if t.current == nil {
		t.rebuildLocked()
	}
	return t.current, t.changed
}

// Acked records that Envoy acknowledged version.
func (t *Tables) Acked(version string) {
	n, err := strconv.ParseUint(version, 10, 64)
	if err != nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.initLocked()
	if t.current == nil || n != t.version || n == t.acked {
		// Only the newest version's keys are known; an older ACK says
		// nothing new about them.
		return
	}
	t.acked = n
	t.ackedSet = t.current.Keys
	close(t.ackCh)
	t.ackCh = make(chan struct{})
}

// SetLive replaces the live Sandboxes' tables and policies.
func (t *Tables) SetLive(tables map[string]Table, policies map[string]*policy.Policy) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.initLocked()
	now := t.now()
	for k, p := range policies {
		t.policies[k] = keptPolicy{policy: p, lastUsed: now}
	}
	if maps.EqualFunc(t.live, tables, func(a, b Table) bool { return a.Key == b.Key }) {
		return
	}
	t.live = maps.Clone(tables)
	t.rebuildLocked()
}

// Policy returns the compiled policy with key, if it is still known.
func (t *Tables) Policy(key string) (*policy.Policy, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.initLocked()
	kp, ok := t.policies[key]
	return kp.policy, ok
}

// Ensure makes table part of Envoy's listener and waits until Envoy has
// acknowledged a version holding it, or ctx ends.
func (t *Tables) Ensure(ctx context.Context, table Table, p *policy.Policy) error {
	t.mu.Lock()
	t.initLocked()
	now := t.now()
	t.policies[table.Key] = keptPolicy{policy: p, lastUsed: now}
	t.recent[table.Key] = recentTable{table: table, lastUsed: now}
	if t.current == nil || !t.current.Keys[table.Key] {
		t.rebuildLocked()
	}
	for !t.ackedSet[table.Key] {
		ch := t.ackCh
		t.mu.Unlock()
		select {
		case <-ch:
		case <-ctx.Done():
			return fmt.Errorf("envoy has not acknowledged a server-name table for policy %s: %w", table.Key, ctx.Err())
		}
		t.mu.Lock()
	}
	t.mu.Unlock()
	return nil
}

// Expire drops handed-out tables and kept policies past their time,
// rebuilding the listener if the set of tables shrank.
func (t *Tables) Expire() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.initLocked()
	now := t.now()
	dropped := false
	for k, r := range t.recent {
		if now.Sub(r.lastUsed) > t.Recent {
			delete(t.recent, k)
			if _, live := t.live[k]; !live {
				dropped = true
			}
		}
	}
	for k, kp := range t.policies {
		_, live := t.live[k]
		_, recent := t.recent[k]
		if !live && !recent && now.Sub(kp.lastUsed) > t.Retain {
			delete(t.policies, k)
		}
	}
	if dropped {
		t.rebuildLocked()
	}
}

// Run expires entries every interval until ctx ends.
func (t *Tables) Run(ctx context.Context, interval time.Duration) {
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			t.Expire()
		}
	}
}

// rebuildLocked makes a new snapshot from live and recent tables.
func (t *Tables) rebuildLocked() {
	all := maps.Clone(t.live)
	for k, r := range t.recent {
		all[k] = r.table
	}
	keys := slices.Sorted(maps.Keys(all))
	tables := make([]Table, 0, len(keys))
	for _, k := range keys {
		tables = append(tables, all[k])
	}
	l, err := BuildListener(tables)
	if err == nil && t.BodyLimit > 0 {
		l.PerConnectionBufferLimitBytes = wrapperspb.UInt32(t.BodyLimit)
	}
	if err != nil {
		// The template is checked at startup and the tables are generated,
		// so this is a bug; keep the last good snapshot (new keys then
		// never get acknowledged and their tunnels are refused).
		if t.Log != nil {
			t.Log.Error("building mitm_listener failed; keeping the previous version", "err", err)
		}
		return
	}
	t.version++
	set := make(map[string]bool, len(keys))
	for _, k := range keys {
		set[k] = true
	}
	t.current = &Snapshot{Version: strconv.FormatUint(t.version, 10), Listener: l, Keys: set}
	close(t.changed)
	t.changed = make(chan struct{})
	if t.Log != nil {
		t.Log.Info("mitm_listener rebuilt", "version", t.current.Version, "tables", keys)
	}
}
