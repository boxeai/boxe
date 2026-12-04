package personauth

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// The session key Secret's data keys. KeyActive seals and opens; KeyNext
// (a key being rotated in) and KeyPrevious (one being rotated out) only
// open.
const (
	KeyActive   = "key"
	KeyNext     = "next"
	KeyPrevious = "previous"
)

// Annotations on the session key Secret recording when the last rotation
// steps happened, so a step taken too early can be refused.
const (
	AnnotationAddedAt     = "boxe.dev/session-key-added-at"
	AnnotationActivatedAt = "boxe.dev/session-key-activated-at"
)

// Ring is the session key Secret's keys.
type Ring struct {
	Active, Next, Previous []byte
}

// Opening is every key values are opened with besides the active one.
func (r Ring) Opening() [][]byte {
	var out [][]byte
	for _, k := range [][]byte{r.Next, r.Previous} {
		if len(k) > 0 {
			out = append(out, k)
		}
	}
	return out
}

// RingFromData reads a Ring from the Secret's data. The active key is
// required; every key present must be KeySize bytes.
func RingFromData(data map[string][]byte) (Ring, error) {
	r := Ring{Active: data[KeyActive], Next: data[KeyNext], Previous: data[KeyPrevious]}
	if len(r.Active) != KeySize {
		return r, fmt.Errorf("%q must be %d bytes, got %d", KeyActive, KeySize, len(r.Active))
	}
	for name, k := range map[string][]byte{KeyNext: r.Next, KeyPrevious: r.Previous} {
		if k != nil && len(k) != KeySize {
			return r, fmt.Errorf("%q must be %d bytes, got %d", name, KeySize, len(k))
		}
	}
	return r, nil
}

// RingFromDir reads a Ring from the Secret mounted at dir.
func RingFromDir(dir string) (Ring, error) {
	data := map[string][]byte{}
	for _, name := range []string{KeyActive, KeyNext, KeyPrevious} {
		b, err := os.ReadFile(filepath.Join(dir, name))
		switch {
		case err == nil:
			data[name] = b
		case errors.Is(err, os.ErrNotExist) && name != KeyActive:
		default:
			return Ring{}, err
		}
	}
	return RingFromData(data)
}

// Rotation steps, each on the Secret's data and annotations, returning the
// new ones. Each refuses a step out of order, or taken before the previous
// one can have reached every replica (propagation) or before every value
// the retiring key sealed has expired (lifetime), unless force.

// Add puts a new random key in next: opened with, not yet sealing.
func Add(data map[string][]byte, ann map[string]string, now time.Time) (map[string][]byte, map[string]string, error) {
	if _, err := RingFromData(data); err != nil {
		return nil, nil, err
	}
	if len(data[KeyNext]) > 0 {
		return nil, nil, errors.New("a next key is already waiting: activate it first")
	}
	k := make([]byte, KeySize)
	if _, err := rand.Read(k); err != nil {
		return nil, nil, err
	}
	d, a := clone(data, ann)
	d[KeyNext] = k
	a[AnnotationAddedAt] = now.UTC().Format(time.RFC3339)
	return d, a, nil
}

// Activate makes next the sealing key and keeps the active one as
// previous. A previous key still in place must be retired first.
func Activate(data map[string][]byte, ann map[string]string, now time.Time, propagation time.Duration, force bool) (map[string][]byte, map[string]string, error) {
	if _, err := RingFromData(data); err != nil {
		return nil, nil, err
	}
	if len(data[KeyNext]) == 0 {
		return nil, nil, errors.New("no next key: add one first")
	}
	if len(data[KeyPrevious]) > 0 {
		return nil, nil, errors.New("a previous key is still in place: retire it first")
	}
	if err := waited(ann[AnnotationAddedAt], now, propagation, "the next key was added", force); err != nil {
		return nil, nil, err
	}
	d, a := clone(data, ann)
	d[KeyPrevious], d[KeyActive] = d[KeyActive], d[KeyNext]
	delete(d, KeyNext)
	a[AnnotationActivatedAt] = now.UTC().Format(time.RFC3339)
	return d, a, nil
}

// Retire drops the previous key: values it sealed stop opening.
func Retire(data map[string][]byte, ann map[string]string, now time.Time, lifetime time.Duration, force bool) (map[string][]byte, map[string]string, error) {
	if _, err := RingFromData(data); err != nil {
		return nil, nil, err
	}
	if len(data[KeyPrevious]) == 0 {
		return nil, nil, errors.New("no previous key to retire")
	}
	if err := waited(ann[AnnotationActivatedAt], now, lifetime, "the current key was activated", force); err != nil {
		return nil, nil, err
	}
	d, a := clone(data, ann)
	delete(d, KeyPrevious)
	return d, a, nil
}

func waited(at string, now time.Time, d time.Duration, what string, force bool) error {
	if force {
		return nil
	}
	t, err := time.Parse(time.RFC3339, at)
	if err != nil {
		return fmt.Errorf("cannot tell when %s; --force to go on anyway", what)
	}
	if wait := t.Add(d).Sub(now); wait > 0 {
		return fmt.Errorf("%s at %s: wait %s more (until %s), or --force", what, at, wait.Round(time.Second), t.Add(d).UTC().Format(time.RFC3339))
	}
	return nil
}

func clone(data map[string][]byte, ann map[string]string) (map[string][]byte, map[string]string) {
	d := make(map[string][]byte, len(data))
	for k, v := range data {
		d[k] = v
	}
	a := make(map[string]string, len(ann)+1)
	for k, v := range ann {
		a[k] = v
	}
	return d, a
}
