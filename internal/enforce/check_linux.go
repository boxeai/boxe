//go:build linux

package enforce

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"reflect"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
)

// mismatch says why a table read from the kernel is not the one boxe
// builds. An empty string means it is.
type mismatch string

// tableMismatch compares everything in the table but the set elements with
// what build creates: the table's flags and owner, every chain with its
// type, hook, priority and policy, every rule expression by expression with
// its comment, every set's definition, and no other chain, set, flowtable
// or named object. Counter values are the only thing ignored.
func (t *Table) tableMismatch(c *nftables.Conn, have *nftables.Table) (mismatch, error) {
	if m := t.flagsMismatch(have); m != "" {
		return m, nil
	}
	tb := table()
	ss := sets(tb)

	allChains, err := c.ListChainsOfTableFamily(nftables.TableFamilyINet)
	if err != nil {
		return "", fmt.Errorf("listing chains: %w", err)
	}
	gotChains := map[string]*nftables.Chain{}
	for _, ch := range allChains {
		if ch.Table != nil && ch.Table.Name == TableName {
			gotChains[ch.Name] = ch
		}
	}
	wantChains := chains(tb)
	if len(gotChains) != len(wantChains) {
		return mismatch(fmt.Sprintf("%d chains, want %d", len(gotChains), len(wantChains))), nil
	}
	want := t.rules(tb, ss)
	raw, err := rawExprCounts()
	if err != nil {
		return "", err
	}
	for _, w := range wantChains {
		g := gotChains[w.Name]
		if g == nil {
			return mismatch("chain " + w.Name + " missing"), nil
		}
		if m := chainMismatch(w, g); m != "" {
			return m, nil
		}
		rs, err := c.GetRules(tb, w)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ENOENT) {
				return mismatch("chain " + w.Name + " missing"), nil
			}
			return "", fmt.Errorf("reading chain %s: %w", w.Name, err)
		}
		if len(rs) != len(want[w.Name]) {
			return mismatch(fmt.Sprintf("chain %s has %d rules, want %d", w.Name, len(rs), len(want[w.Name]))), nil
		}
		if len(raw[w.Name]) != len(rs) {
			return mismatch(fmt.Sprintf("chain %s: %d rules dumped, %d decoded", w.Name, len(raw[w.Name]), len(rs))), nil
		}
		for i, r := range rs {
			if raw[w.Name][i] != len(r.Exprs) {
				return mismatch(fmt.Sprintf("chain %s rule %d: %d expressions, %d decodable", w.Name, i, raw[w.Name][i], len(r.Exprs))), nil
			}
			if m := ruleMismatch(want[w.Name][i], r); m != "" {
				return mismatch(fmt.Sprintf("chain %s rule %d: %s", w.Name, i, m)), nil
			}
		}
	}

	gotSets, err := c.GetSets(tb)
	if err != nil {
		return "", fmt.Errorf("listing sets: %w", err)
	}
	if len(gotSets) != len(ss) {
		return mismatch(fmt.Sprintf("%d sets, want %d", len(gotSets), len(ss))), nil
	}
	for _, g := range gotSets {
		w := ss[g.Name]
		if w == nil {
			return mismatch("unexpected set " + g.Name), nil
		}
		if m := setMismatch(w, g); m != "" {
			return mismatch("set " + g.Name + ": " + string(m)), nil
		}
	}

	fts, err := c.ListFlowtables(tb)
	if err != nil && !errors.Is(err, unix.ENOENT) {
		return "", fmt.Errorf("listing flowtables: %w", err)
	}
	if len(fts) > 0 {
		return mismatch(fmt.Sprintf("%d flowtables, want none", len(fts))), nil
	}
	objs, err := c.GetNamedObjects(tb)
	if err != nil && !errors.Is(err, unix.ENOENT) {
		return "", fmt.Errorf("listing objects: %w", err)
	}
	if len(objs) > 0 {
		return mismatch(fmt.Sprintf("%d named objects, want none", len(objs))), nil
	}
	return "", nil
}

func chainMismatch(w, g *nftables.Chain) mismatch {
	bad := func(what string, want, got any) mismatch {
		return mismatch(fmt.Sprintf("chain %s: %s %v, want %v", w.Name, what, got, want))
	}
	if g.Type != w.Type {
		return bad("type", w.Type, g.Type)
	}
	if g.Device != "" {
		return bad("device", "", g.Device)
	}
	if (w.Hooknum == nil) != (g.Hooknum == nil) {
		return bad("base chain", w.Hooknum != nil, g.Hooknum != nil)
	}
	if w.Hooknum == nil {
		return ""
	}
	if g.Priority == nil || g.Policy == nil {
		return bad("priority or policy", "set", "missing")
	}
	if *g.Hooknum != *w.Hooknum {
		return bad("hook", *w.Hooknum, *g.Hooknum)
	}
	if *g.Priority != *w.Priority {
		return bad("priority", *w.Priority, *g.Priority)
	}
	if *g.Policy != *w.Policy {
		return bad("policy", *w.Policy, *g.Policy)
	}
	return ""
}

func ruleMismatch(w, g *nftables.Rule) mismatch {
	if !bytes.Equal(w.UserData, g.UserData) {
		return "comment differs"
	}
	if len(w.Exprs) != len(g.Exprs) {
		return mismatch(fmt.Sprintf("%d expressions, want %d", len(g.Exprs), len(w.Exprs)))
	}
	for i := range w.Exprs {
		we, ge := normalize(w.Exprs[i]), normalize(g.Exprs[i])
		if !reflect.DeepEqual(we, ge) {
			return mismatch(fmt.Sprintf("expression %d is %T%+v, want %T%+v", i, ge, ge, we, we))
		}
	}
	return ""
}

// normalize returns a copy of e without what the kernel fills in or never
// reports: counter values, and the transaction-local set ID of a lookup
// (the kernel reports the set by name).
func normalize(e expr.Any) expr.Any {
	switch v := e.(type) {
	case *expr.Counter:
		return &expr.Counter{}
	case *expr.Lookup:
		c := *v
		c.SetID = 0
		return &c
	}
	return e
}

func setMismatch(w, g *nftables.Set) mismatch {
	type def struct {
		Anonymous, Constant, Interval, DataInterval, AutoMerge, IsMap, HasTimeout, Counter, Dynamic, Concatenation bool
		Timeout                                                                                                    int64
		KeyBytes, KeyMagic, DataBytes, DataMagic, Size                                                             uint32
		Comment                                                                                                    string
	}
	d := func(s *nftables.Set) def {
		return def{s.Anonymous, s.Constant, s.Interval, s.DataInterval, s.AutoMerge, s.IsMap, s.HasTimeout,
			s.Counter, s.Dynamic, s.Concatenation, int64(s.Timeout),
			s.KeyType.Bytes, s.KeyType.GetNFTMagic(), s.DataType.Bytes, s.DataType.GetNFTMagic(), s.Size, s.Comment}
	}
	if !w.IsMap {
		// The kernel reports no data type for a plain set.
		g = cloneSet(g)
		g.DataType = w.DataType
	}
	if dw, dg := d(w), d(g); dw != dg {
		return mismatch(fmt.Sprintf("definition %+v, want %+v", dg, dw))
	}
	return ""
}

func cloneSet(s *nftables.Set) *nftables.Set {
	c := *s
	return &c
}
