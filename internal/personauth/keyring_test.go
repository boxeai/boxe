package personauth

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A full rotation: add, activate after propagation, retire after the
// lifetime; each step out of order or too early is refused.
func TestRingRotation(t *testing.T) {
	t0 := time.Now()
	start := map[string][]byte{KeyActive: bytes.Repeat([]byte{1}, KeySize)}
	if _, _, err := Activate(start, nil, t0, time.Minute, false); err == nil {
		t.Fatal("activated with no next key")
	}
	d, a, err := Add(start, nil, t0)
	if err != nil {
		t.Fatal(err)
	}
	if len(d[KeyNext]) != KeySize || bytes.Equal(d[KeyNext], start[KeyActive]) {
		t.Fatal("no fresh next key")
	}
	if _, _, err := Add(d, a, t0); err == nil {
		t.Fatal("added a second next key")
	}
	if _, _, err := Activate(d, a, t0.Add(30*time.Second), 2*time.Minute, false); err == nil {
		t.Fatal("activated before the propagation wait")
	}
	next := d[KeyNext]
	d, a, err = Activate(d, a, t0.Add(2*time.Minute), 2*time.Minute, false)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(d[KeyActive], next) || !bytes.Equal(d[KeyPrevious], start[KeyActive]) || d[KeyNext] != nil {
		t.Fatalf("after activate: %v", d)
	}
	r, err := RingFromData(d)
	if err != nil || len(r.Opening()) != 1 {
		t.Fatalf("ring after activate: %v %v", r, err)
	}
	if _, _, err := Retire(d, a, t0.Add(10*time.Minute), 30*time.Minute, false); err == nil {
		t.Fatal("retired before the session lifetime")
	}
	if _, _, err := Retire(d, a, t0.Add(10*time.Minute), 30*time.Minute, true); err != nil {
		t.Fatalf("forced retire: %v", err)
	}
	d, _, err = Retire(d, a, t0.Add(33*time.Minute), 30*time.Minute, false)
	if err != nil || d[KeyPrevious] != nil {
		t.Fatalf("retire: %v %v", d, err)
	}
	if _, _, err := Retire(d, a, t0.Add(time.Hour), 0, false); err == nil {
		t.Fatal("retired with no previous key")
	}
}

func TestRingFromDir(t *testing.T) {
	dir := t.TempDir()
	if _, err := RingFromDir(dir); err == nil {
		t.Fatal("no key file: accepted")
	}
	_ = os.WriteFile(filepath.Join(dir, KeyActive), bytes.Repeat([]byte{1}, KeySize), 0o600)
	r, err := RingFromDir(dir)
	if err != nil || len(r.Opening()) != 0 {
		t.Fatalf("active only: %v %v", r, err)
	}
	_ = os.WriteFile(filepath.Join(dir, KeyPrevious), []byte("short"), 0o600)
	if _, err := RingFromDir(dir); err == nil {
		t.Fatal("a short previous key: accepted")
	}
}
