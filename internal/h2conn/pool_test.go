package h2conn

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// poolServer serves every dialed connection and counts the dials.
func poolServer(t *testing.T) (*Pool, *atomic.Int32) {
	t.Helper()
	srv := NewServer(ServerConfig{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})})
	t.Cleanup(srv.Close)
	var dials atomic.Int32
	client := NewClient(http.HTTP2Config{})
	p := &Pool{Dial: func(context.Context) (*http.ClientConn, error) {
		dials.Add(1)
		c, s := pair(t)
		go srv.ServeConn(s)
		return client.NewClientConn(c)
	}}
	t.Cleanup(p.Close)
	return p, &dials
}

func TestPoolReusesAConnection(t *testing.T) {
	p, dials := poolServer(t)
	first, err := p.Reserve(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	second, err := p.Reserve(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if first != second || dials.Load() != 1 {
		t.Errorf("two reservations used %d dials, same connection %v; want one connection", dials.Load(), first == second)
	}
}

func TestPoolDialsOnceForConcurrentCallers(t *testing.T) {
	p, dials := poolServer(t)
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			if _, err := p.Reserve(context.Background()); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if n := dials.Load(); n != 1 {
		t.Errorf("%d dials for 20 concurrent reservations, want 1", n)
	}
}

func TestPoolReplacesAClosedConnection(t *testing.T) {
	p, dials := poolServer(t)
	first, err := p.Reserve(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	_ = first.Close()
	waitClosed(t, first, 2*time.Second)
	second, err := p.Reserve(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if second == first || dials.Load() != 2 {
		t.Errorf("after a close: %d dials, same connection %v; want a new one", dials.Load(), second == first)
	}
}

func TestPoolReturnsTheDialError(t *testing.T) {
	boom := errors.New("refused")
	p := &Pool{Dial: func(context.Context) (*http.ClientConn, error) { return nil, boom }}
	if _, err := p.Reserve(context.Background()); !errors.Is(err, boom) {
		t.Errorf("err %v, want the dial's", err)
	}
	// The failed dial is not remembered: the next call dials again.
	if _, err := p.Reserve(context.Background()); !errors.Is(err, boom) {
		t.Errorf("second err %v, want the dial's", err)
	}
}
