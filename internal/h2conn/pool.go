package h2conn

import (
	"context"
	"errors"
	"net/http"
	"sync"
)

// Pool keeps HTTP/2 client connections to one server and hands out a
// connection with a stream reserved on it. It dials when no connection has
// room, one dial at a time: callers that arrive during a dial wait for it
// and share its error. The zero value with Dial set is ready to use.
type Pool struct {
	// Dial opens a new connection to the server.
	Dial func(ctx context.Context) (*http.ClientConn, error)

	mu      sync.Mutex
	conns   []*http.ClientConn
	dialing *dialCall
}

type dialCall struct {
	done chan struct{}
	err  error
}

// ErrNoRoom is returned by Reserve when even freshly dialed connections had
// no room for a stream.
var ErrNoRoom = errors.New("no connection with room for a stream")

// Reserve returns a connection with a stream reserved on it (the caller
// uses it with one RoundTrip, or releases it). Connections that have failed
// are dropped from the pool.
func (p *Pool) Reserve(ctx context.Context) (*http.ClientConn, error) {
	for range 3 {
		p.mu.Lock()
		kept := p.conns[:0]
		var got *http.ClientConn
		for _, cc := range p.conns {
			if cc.Err() != nil {
				continue
			}
			kept = append(kept, cc)
			if got == nil && cc.Reserve() == nil {
				got = cc
			}
		}
		p.conns = kept
		if got != nil {
			p.mu.Unlock()
			return got, nil
		}
		if d := p.dialing; d != nil {
			p.mu.Unlock()
			select {
			case <-d.done:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			if d.err != nil {
				return nil, d.err
			}
			continue
		}
		d := &dialCall{done: make(chan struct{})}
		p.dialing = d
		p.mu.Unlock()

		// Dial with a detached context so a single caller's cancellation does
		// not poison concurrent waiters sharing this dial attempt.
		dialCtx := context.WithoutCancel(ctx)
		cc, err := p.Dial(dialCtx)
		p.mu.Lock()
		p.dialing = nil
		if err == nil {
			p.conns = append(p.conns, cc)
		}
		d.err = err
		close(d.done)
		p.mu.Unlock()
		if err != nil {
			return nil, err
		}
	}
	return nil, ErrNoRoom
}

// Close closes every connection in the pool. The pool can be used again.
func (p *Pool) Close() {
	p.mu.Lock()
	conns := p.conns
	p.conns = nil
	p.mu.Unlock()
	for _, cc := range conns {
		_ = cc.Close()
	}
}
