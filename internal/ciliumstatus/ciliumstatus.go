// Package ciliumstatus asks the cilium-agent on a node how it routes
// between the node and its pods, over the agent's API socket.
package ciliumstatus

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"time"
)

// Legacy is the host-routing mode in which Cilium hands a pod's packets to
// the kernel's routing, and delivers to a pod's veth through its transmit
// queue, never by bpf_redirect_peer.
const Legacy = "Legacy"

// DefaultSocket is where cilium-agent serves its API on the node.
const DefaultSocket = "/var/run/cilium/cilium.sock"

// HostRouting returns the running agent's host-routing mode ("Legacy" or
// "BPF", what `cilium-dbg status` prints as "Routing: ... Host:"), from
// GET /v1/healthz on its socket. An agent that does not
// answer, or answers without a mode, is an error: the caller fails closed.
func HostRouting(ctx context.Context, socket string) (string, error) {
	c := &http.Client{Transport: &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		},
	}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://cilium/v1/healthz", nil)
	if err != nil {
		return "", err
	}
	resp, err := c.Do(req)
	if err != nil {
		return "", fmt.Errorf("asking cilium-agent for its status: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return "", fmt.Errorf("reading cilium-agent's status: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("cilium-agent's status: HTTP %d", resp.StatusCode)
	}
	// The mode is routing.intra-host-routing-mode; agents before that field
	// report host-routing.mode.
	var st struct {
		Routing struct {
			IntraHost string `json:"intra-host-routing-mode"`
		} `json:"routing"`
		HostRouting struct {
			Mode string `json:"mode"`
		} `json:"host-routing"`
	}
	if err := json.Unmarshal(body, &st); err != nil {
		return "", fmt.Errorf("decoding cilium-agent's status: %w", err)
	}
	switch {
	case st.Routing.IntraHost != "":
		return st.Routing.IntraHost, nil
	case st.HostRouting.Mode != "":
		return st.HostRouting.Mode, nil
	}
	return "", fmt.Errorf("cilium-agent's status names no host-routing mode")
}

// Cached returns a function that asks HostRouting at most once per ttl,
// with a timeout per call, and repeats the last answer, or error, in
// between.
func Cached(socket string, ttl, timeout time.Duration) func() (string, error) {
	var (
		mu   sync.Mutex
		at   time.Time
		mode string
		err  error
	)
	return func() (string, error) {
		mu.Lock()
		defer mu.Unlock()
		if !at.IsZero() && time.Since(at) < ttl {
			return mode, err
		}
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		mode, err = HostRouting(ctx, socket)
		at = time.Now()
		return mode, err
	}
}
