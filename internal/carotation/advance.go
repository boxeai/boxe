// Package carotation keeps each boxe CA pool (internal/localca) in step with
// the CA root cert-manager issues into a source Secret, without an outage.
//
// cert-manager creates and renews each CA root, replacing the key in place.
// Signers never read that Secret: they read the pool. A rotation run walks
// the pool through the steps localca describes:
//
//  1. A source root the pool does not hold joins it inactive, and its root
//     is published in the trust bundle next to the active one.
//  2. After the age-in period (long enough for every verifier to load the
//     new bundle) it becomes active, and the previous CA retires.
//  3. After the age-out period (longer than any certificate it signed) a
//     retired CA leaves the pool and the bundle.
//
// Advance is the decision, with no I/O; Step reads and writes the Secrets
// and the ClusterTrustBundle.
package carotation

import (
	"fmt"
	"time"

	"github.com/samueltorres/boxe/internal/localca"
)

// Action names what a run changed in a pool.
type Action string

const (
	// Seeded: there was no pool; it was created with the source CA active.
	Seeded Action = "seeded"
	// Added: a new source CA joined the pool, inactive; its root is now
	// trusted.
	Added Action = "added"
	// Superseded: a CA that had joined but never signed was replaced by a
	// newer source CA before its age-in ended.
	Superseded Action = "superseded"
	// Activated: a CA past its age-in became the signing CA; the previous
	// one retired.
	Activated Action = "activated"
	// Removed: a retired CA past its age-out, or whose root expired, left
	// the pool and the trust bundle.
	Removed Action = "removed"
)

// Change is one step a run took on a pool.
type Change struct {
	Action Action
	CA     string
	// At is, for Added, when the CA becomes active at the earliest.
	At time.Time
}

func (c Change) String() string {
	if c.At.IsZero() {
		return fmt.Sprintf("%s %s", c.Action, c.CA)
	}
	return fmt.Sprintf("%s %s (active from %s)", c.Action, c.CA, c.At.UTC().Format(time.RFC3339))
}

// Advance returns the pool after every step now allows, given the CA in the
// source Secret, and the steps taken. cur may be nil (no pool yet); it is
// not modified. With no change it returns cur and no steps.
//
// A CA that never signed is never kept past its replacement; a CA that
// signed is kept until ageOut after it retired; the active CA is never
// removed. A CA in a pool written before rotation recorded timestamps, that
// is neither active nor the source, counts as retired now, so it stays
// trusted for a full age-out.
func Advance(cur *localca.Pool, src *localca.CA, ageIn, ageOut time.Duration, now time.Time) (*localca.Pool, []Change) {
	if cur == nil {
		ca := *src
		ca.AddedAt, ca.RetiredAt = now, time.Time{}
		return &localca.Pool{CAs: []*localca.CA{&ca}, ActiveForSigning: ca.ID}, []Change{{Action: Seeded, CA: ca.ID}}
	}
	next := &localca.Pool{ActiveForSigning: cur.ActiveForSigning}
	for _, ca := range cur.CAs {
		c := *ca
		next.CAs = append(next.CAs, &c)
	}
	var changes []Change

	// 1. A new source root joins, inactive.
	if find(next, src.ID) == nil {
		kept := next.CAs[:0]
		for _, ca := range next.CAs {
			switch {
			case ca.ID == next.ActiveForSigning || !ca.RetiredAt.IsZero():
				kept = append(kept, ca)
			case !ca.AddedAt.IsZero():
				// Joined, never signed: drop it, its root guarded nothing.
				changes = append(changes, Change{Action: Superseded, CA: ca.ID})
				continue
			default:
				// From before rotation kept timestamps: it may have signed.
				ca.RetiredAt = now
				kept = append(kept, ca)
			}
		}
		next.CAs = kept
		ca := *src
		ca.AddedAt, ca.RetiredAt = now, time.Time{}
		next.CAs = append(next.CAs, &ca)
		changes = append(changes, Change{Action: Added, CA: ca.ID, At: now.Add(ageIn)})
	}

	// 2. The source CA, once aged in, signs.
	if pending := find(next, src.ID); pending != nil && pending.ID != next.ActiveForSigning && pending.RetiredAt.IsZero() &&
		!now.Before(pending.AddedAt.Add(ageIn)) {
		if old := find(next, next.ActiveForSigning); old != nil {
			old.RetiredAt = now
		}
		next.ActiveForSigning = pending.ID
		changes = append(changes, Change{Action: Activated, CA: pending.ID})
	}

	// 3. Retired CAs leave once aged out, or once their root has expired.
	kept := next.CAs[:0]
	for _, ca := range next.CAs {
		if ca.ID != next.ActiveForSigning && ca.ID != src.ID {
			if aged := !ca.RetiredAt.IsZero() && !now.Before(ca.RetiredAt.Add(ageOut)); aged || !now.Before(ca.RootCertificate.NotAfter) {
				changes = append(changes, Change{Action: Removed, CA: ca.ID})
				continue
			}
		}
		kept = append(kept, ca)
	}
	next.CAs = kept

	if len(changes) == 0 {
		return cur, nil
	}
	return next, changes
}

func find(p *localca.Pool, id string) *localca.CA {
	for _, ca := range p.CAs {
		if ca.ID == id {
			return ca
		}
	}
	return nil
}
