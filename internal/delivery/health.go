package delivery

import (
	"context"
	"errors"
	"sync"
	"time"

	"k8s.io/client-go/tools/cache"
)

// WatchFailWindow is how long a failed watch counts as failing when no
// informer event follows it. client-go's reflector retries well within it.
const WatchFailWindow = 60 * time.Second

// WatchHealth tracks the pod and Sandbox informers for Source.Healthy: not
// healthy until Synced reports both caches synced, nor while a watch is
// failing. A watch that failed counts as failing until an event arrives from
// an informer (a successful re-list delivers one per object) or
// WatchFailWindow passes without another failure.
type WatchHealth struct {
	Synced func() bool
	// Stale, if set, is boxe-node's freshness (D98): while it returns an
	// error, every new delivery is refused.
	Stale func() error
	Now   func() time.Time

	mu      sync.Mutex
	lastErr time.Time
	lastOK  time.Time
}

func (h *WatchHealth) now() time.Time {
	if h.Now != nil {
		return h.Now()
	}
	return time.Now()
}

// Failed is the informers' watch error handler.
func (h *WatchHealth) Failed(ctx context.Context, r *cache.Reflector, err error) {
	h.mu.Lock()
	h.lastErr = h.now()
	h.mu.Unlock()
	if r != nil {
		cache.DefaultWatchErrorHandler(ctx, r, err)
	}
}

// Event records an informer event.
func (h *WatchHealth) Event() {
	h.mu.Lock()
	h.lastOK = h.now()
	h.mu.Unlock()
}

// Healthy implements Source.Healthy.
func (h *WatchHealth) Healthy() error {
	if h.Synced == nil || !h.Synced() {
		return errors.New("pod and Sandbox caches not synced")
	}
	if h.Stale != nil {
		if err := h.Stale(); err != nil {
			return err
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.lastErr.IsZero() && !h.lastOK.After(h.lastErr) && h.now().Sub(h.lastErr) < WatchFailWindow {
		return errors.New("a pod or Sandbox watch is failing")
	}
	return nil
}
