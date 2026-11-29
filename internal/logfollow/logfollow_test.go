package logfollow

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestFollowResumesAndSkipsPartialLines(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log")
	var mu sync.Mutex
	var got []string
	run := func() (stop func()) {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		f := &Follower{Path: path, Poll: 5 * time.Millisecond, Line: func(b []byte) {
			mu.Lock()
			got = append(got, string(b))
			mu.Unlock()
		}}
		go func() { _ = f.Run(ctx); close(done) }()
		return func() { cancel(); <-done }
	}
	waitFor := func(n int) {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			mu.Lock()
			l := len(got)
			mu.Unlock()
			if l >= n {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatalf("got %v, want %d lines", got, n)
	}
	stop := run()
	w, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	_, _ = w.WriteString("{\"a\":1}\n{\"b\":")
	waitFor(1)
	_, _ = w.WriteString("2}\n\n")
	waitFor(2)
	stop()
	_, _ = w.WriteString("{\"c\":3}\n")
	stop = run()
	waitFor(3)
	stop()
	mu.Lock()
	defer mu.Unlock()
	want := []string{`{"a":1}`, `{"b":2}`, `{"c":3}`}
	if len(got) != len(want) {
		t.Fatalf("got %q", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %q, want %q", got, want)
		}
	}
}
