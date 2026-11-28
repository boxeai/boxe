package nodeagent

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"
)

// APIHealth checks that the node reaches its API server: a TCP connection
// from the node's network namespace to each API server endpoint (the path
// the kubelet uses), and a request through the client (the kubernetes
// Service, through kube-proxy). Each attempt must pass all; a check passes if
// any of Attempts attempts does.
type APIHealth struct {
	// Endpoints returns host:port of the API server endpoints.
	Endpoints func() []string
	// Ready sends one request to the API server, e.g. GET /readyz.
	Ready    func(ctx context.Context) error
	Timeout  time.Duration
	Attempts int
	Pause    time.Duration
}

// Check implements Health.
func (h *APIHealth) Check(ctx context.Context) error {
	attempts := max(h.Attempts, 1)
	var err error
	for i := range attempts {
		if i > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(h.Pause):
			}
		}
		if err = h.once(ctx); err == nil {
			return nil
		}
	}
	return err
}

func (h *APIHealth) once(ctx context.Context) error {
	eps := h.Endpoints()
	if len(eps) == 0 && h.Ready == nil {
		return errors.New("no API server endpoint to check")
	}
	d := net.Dialer{Timeout: h.Timeout}
	for _, ep := range eps {
		c, err := d.DialContext(ctx, "tcp", ep)
		if err != nil {
			return fmt.Errorf("API server endpoint %s: %w", ep, err)
		}
		_ = c.Close()
	}
	if h.Ready != nil {
		rctx, cancel := context.WithTimeout(ctx, h.Timeout)
		defer cancel()
		if err := h.Ready(rctx); err != nil {
			return fmt.Errorf("API server request: %w", err)
		}
	}
	return nil
}
