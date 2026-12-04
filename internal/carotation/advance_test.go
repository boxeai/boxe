package carotation

import (
	"testing"
	"time"

	"github.com/samueltorres/boxe/internal/localca"
)

const (
	ageIn  = 10 * time.Minute
	ageOut = time.Hour
)

func newCA(t *testing.T, id string, validity time.Duration) *localca.CA {
	t.Helper()
	ca, err := localca.GenerateCA(id, localca.KeyTypeECDSAP256, validity)
	if err != nil {
		t.Fatal(err)
	}
	return ca
}

func ids(p *localca.Pool) []string {
	var out []string
	for _, ca := range p.CAs {
		out = append(out, ca.ID)
	}
	return out
}

func actions(cs []Change) []Action {
	var out []Action
	for _, c := range cs {
		out = append(out, c.Action)
	}
	return out
}

func equal[T comparable](a, b []T) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// A full rotation: seed, add, age in, activate, age out, remove; the
// active CA is always in the pool and the new root is trusted before it
// signs.
func TestAdvanceFullRotation(t *testing.T) {
	t0 := time.Now()
	a, b := newCA(t, "a", 24*time.Hour), newCA(t, "b", 24*time.Hour)

	p, ch := Advance(nil, a, ageIn, ageOut, t0)
	if !equal(actions(ch), []Action{Seeded}) || p.ActiveForSigning != "a" || !equal(ids(p), []string{"a"}) {
		t.Fatalf("seed: %v, pool %v active %s", ch, ids(p), p.ActiveForSigning)
	}
	if p2, ch := Advance(p, a, ageIn, ageOut, t0.Add(time.Hour)); p2 != p || ch != nil {
		t.Fatalf("same source changed the pool: %v", ch)
	}

	t1 := t0.Add(time.Hour)
	p, ch = Advance(p, b, ageIn, ageOut, t1)
	if !equal(actions(ch), []Action{Added}) || !ch[0].At.Equal(t1.Add(ageIn)) {
		t.Fatalf("add: %v", ch)
	}
	if p.ActiveForSigning != "a" || !equal(ids(p), []string{"a", "b"}) {
		t.Fatalf("after add: pool %v active %s; want both trusted, a signing", ids(p), p.ActiveForSigning)
	}

	if p2, ch := Advance(p, b, ageIn, ageOut, t1.Add(ageIn-time.Second)); p2 != p || ch != nil {
		t.Fatalf("activated before age-in ended: %v", ch)
	}
	t2 := t1.Add(ageIn)
	p, ch = Advance(p, b, ageIn, ageOut, t2)
	if !equal(actions(ch), []Action{Activated}) || p.ActiveForSigning != "b" || !equal(ids(p), []string{"a", "b"}) {
		t.Fatalf("activate: %v, pool %v active %s", ch, ids(p), p.ActiveForSigning)
	}
	if !find(p, "a").RetiredAt.Equal(t2) {
		t.Fatalf("a retired at %s, want %s", find(p, "a").RetiredAt, t2)
	}

	if p2, ch := Advance(p, b, ageIn, ageOut, t2.Add(ageOut-time.Second)); p2 != p || ch != nil {
		t.Fatalf("removed before age-out ended: %v", ch)
	}
	p, ch = Advance(p, b, ageIn, ageOut, t2.Add(ageOut))
	if !equal(actions(ch), []Action{Removed}) || ch[0].CA != "a" || !equal(ids(p), []string{"b"}) || p.ActiveForSigning != "b" {
		t.Fatalf("age out: %v, pool %v", ch, ids(p))
	}
}

func TestAdvanceDoesNotModifyItsInput(t *testing.T) {
	t0 := time.Now()
	a, b := newCA(t, "a", 24*time.Hour), newCA(t, "b", 24*time.Hour)
	p, _ := Advance(nil, a, ageIn, ageOut, t0)
	p, _ = Advance(p, b, ageIn, ageOut, t0)
	before, _ := localca.Marshal(p)
	_, _ = Advance(p, b, ageIn, ageOut, t0.Add(ageIn))
	after, _ := localca.Marshal(p)
	if string(before) != string(after) {
		t.Fatal("Advance modified the pool it was given")
	}
}

// A CA that joined but never signed is dropped when a newer source
// arrives; one that signed is kept for a full age-out.
func TestAdvanceSupersedesAPendingCA(t *testing.T) {
	t0 := time.Now()
	a, b, c := newCA(t, "a", 24*time.Hour), newCA(t, "b", 24*time.Hour), newCA(t, "c", 24*time.Hour)
	p, _ := Advance(nil, a, ageIn, ageOut, t0)
	p, _ = Advance(p, b, ageIn, ageOut, t0)
	p, ch := Advance(p, c, ageIn, ageOut, t0.Add(time.Minute))
	if !equal(actions(ch), []Action{Superseded, Added}) || ch[0].CA != "b" {
		t.Fatalf("got %v", ch)
	}
	if p.ActiveForSigning != "a" || !equal(ids(p), []string{"a", "c"}) {
		t.Fatalf("pool %v active %s", ids(p), p.ActiveForSigning)
	}
}

// A pool written before rotation kept timestamps: its extra CAs may have
// signed, so they stay for a full age-out.
func TestAdvanceLegacyPool(t *testing.T) {
	t0 := time.Now()
	old, other, src := newCA(t, "old", 24*time.Hour), newCA(t, "other", 24*time.Hour), newCA(t, "src", 24*time.Hour)
	legacy := &localca.Pool{CAs: []*localca.CA{old, other}, ActiveForSigning: "old"}
	p, ch := Advance(legacy, src, ageIn, ageOut, t0)
	if !equal(actions(ch), []Action{Added}) || !equal(ids(p), []string{"old", "other", "src"}) {
		t.Fatalf("got %v, pool %v", ch, ids(p))
	}
	if !find(p, "other").RetiredAt.Equal(t0) {
		t.Fatalf("legacy inactive CA not retired now: %v", find(p, "other").RetiredAt)
	}
	p, _ = Advance(p, src, ageIn, ageOut, t0.Add(ageIn))
	if p.ActiveForSigning != "src" {
		t.Fatalf("active %s", p.ActiveForSigning)
	}
	p, ch = Advance(p, src, ageIn, ageOut, t0.Add(ageIn+ageOut))
	if !equal(ids(p), []string{"src"}) {
		t.Fatalf("after age-out: %v (%v)", ids(p), ch)
	}
}

func TestAdvanceRemovesExpiredRetiredRoot(t *testing.T) {
	t0 := time.Now()
	short, b := newCA(t, "short", 30*time.Minute), newCA(t, "b", 24*time.Hour)
	p, _ := Advance(nil, short, ageIn, 24*time.Hour, t0)
	p, _ = Advance(p, b, ageIn, 24*time.Hour, t0)
	p, _ = Advance(p, b, ageIn, 24*time.Hour, t0.Add(ageIn))
	p, ch := Advance(p, b, ageIn, 24*time.Hour, t0.Add(time.Hour))
	if !equal(actions(ch), []Action{Removed}) || !equal(ids(p), []string{"b"}) {
		t.Fatalf("expired root kept: %v, pool %v", ch, ids(p))
	}
}

func TestAdvanceZeroAgeInActivatesAtOnce(t *testing.T) {
	t0 := time.Now()
	a, b := newCA(t, "a", 24*time.Hour), newCA(t, "b", 24*time.Hour)
	p, _ := Advance(nil, a, 0, ageOut, t0)
	p, ch := Advance(p, b, 0, ageOut, t0)
	if !equal(actions(ch), []Action{Added, Activated}) || p.ActiveForSigning != "b" || !equal(ids(p), []string{"a", "b"}) {
		t.Fatalf("got %v, pool %v active %s", ch, ids(p), p.ActiveForSigning)
	}
}

// The active CA is never removed, even with an expired root.
func TestAdvanceNeverRemovesTheActiveCA(t *testing.T) {
	t0 := time.Now()
	a := newCA(t, "a", 30*time.Minute)
	p, _ := Advance(nil, a, ageIn, ageOut, t0)
	if p2, ch := Advance(p, a, ageIn, ageOut, t0.Add(48*time.Hour)); p2 != p || ch != nil {
		t.Fatalf("got %v", ch)
	}
}
