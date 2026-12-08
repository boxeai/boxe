// Package tunnel is the Tunnel in boxe-node: for each Sandbox
// registration (docs/dev/contracts/node-listeners.md) it listens on the
// registration's Tunnel port, to which nftables redirects every TCP
// connection the Sandbox opens, and carries each accepted connection to the
// Egress Gateway as one HTTP/2 CONNECT stream over mTLS, authenticated by the
// Sandbox's own Sandbox Certificate (docs/dev/contracts/tunnel-to-gateway.md).
//
// Per registration it:
//
//   - generates an ECDSA P-256 key, requests a Sandbox Certificate from the
//     identity service for the registration's pod UID, checks it
//     (docs/dev/contracts/identity-service.md, "What the client does with the
//     result"), renews it with a new key from refresh_after (90% of its
//     lifetime), and on a final refusal stops the Sandbox's egress: no new
//     tunnels, open ones reset, key and certificate discarded. Keys and
//     certificates live only in memory, in the registration's own state, and
//     are discarded with it: a listener can only ever present the
//     certificate issued for its own pod UID;
//   - closes connections whose peer is not the registration's pod IP or that
//     have no original destination (SO_ORIGINAL_DST), and resets
//     connections while it has no valid certificate;
//   - opens one CONNECT stream per Guest connection, with :authority the
//     original destination, on HTTP/2 connections that carry only this
//     registration's streams under one certificate, and maps stream ends to
//     TCP: END_STREAM to a half-close and back, RST_STREAM to a reset and
//     back. A refusal, an unreachable gateway or a failed handshake resets
//     the Guest connection.
//
// The Tunnel emits no decision events (the gateway decides); it logs each
// refused or failed tunnel with the Sandbox's identity.
package tunnel

import (
	"context"
	"crypto/x509"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/boxeai/boxe/internal/h2conn"
	"github.com/boxeai/boxe/internal/nodeagent"
	"github.com/boxeai/boxe/internal/origdst"
	"github.com/boxeai/boxe/internal/spiffeid"
)

// Defaults from the contracts.
const (
	DefaultGateway         = "boxe-egress.boxe-system.svc:8443"
	DefaultResponseTimeout = 10 * time.Second
	DefaultMintTimeout     = 10 * time.Second
	DefaultDialTimeout     = 10 * time.Second
	minBackoff             = time.Second
	maxBackoff             = 30 * time.Second
	rebindInterval         = 2 * time.Second
	// wallCheckInterval bounds each wait for a certificate's refresh time.
	// Timers count monotonic time, which stops while the node is suspended
	// (a laptop asleep, a paused VM) though the wall clock that certificate
	// validity is measured on keeps going; re-reading the wall clock this
	// often renews within this long of waking.
	wallCheckInterval = 30 * time.Second
)

// Config is the node-wide Tunnel configuration.
type Config struct {
	TrustDomain string
	// Gateway is the egress gateway's host:port.
	Gateway string
	// GatewayID is the SPIFFE ID the gateway's certificate must carry
	// (spiffe://<td>/ns/<install-ns>/sa/boxe-egress).
	GatewayID spiffeid.ID
	// GatewayRoots returns the component trust bundle the gateway's
	// certificate must chain to.
	GatewayRoots func() *x509.CertPool
	// SandboxRoots returns the Sandbox identity trust bundle, against which
	// every issued certificate is verified before use.
	SandboxRoots func() *x509.CertPool
	// Issuer is the identity service.
	Issuer Issuer
	Log    *slog.Logger
	// ListenAddr is the address listeners bind (default 0.0.0.0).
	ListenAddr netip.Addr
	// ResponseTimeout bounds the wait for the CONNECT response.
	ResponseTimeout time.Duration
	// MintTimeout is the deadline of each identity service call.
	MintTimeout time.Duration
	// DialTimeout bounds dialing the gateway and the TLS handshake.
	DialTimeout time.Duration
	// OriginalDst reads a connection's pre-redirect destination (default
	// origdst.Of). Tests replace it.
	OriginalDst func(*net.TCPConn) (netip.AddrPort, error)
	// Dial dials the gateway (default net.Dialer). Tests replace it.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// Now is the clock (default time.Now).
	Now func() time.Time
	// OnIssued, if set, is called after each certificate is checked and
	// installed for new tunnels (first issue and every renewal), from the
	// registration's own goroutine. It must not block; boxe-node records it
	// for boxectl (internal/certrecord). It is a report only: nothing in the
	// Tunnel depends on it.
	OnIssued func(Issued)
}

// Issued describes one installed Sandbox Certificate, without its key or
// any certificate bytes.
type Issued struct {
	Namespace, PodName, PodUID, NodeName string
	SPIFFEID                             string
	Serial                               string
	NotAfter                             time.Time
}

// Tunnel runs one Sandbox tunnel per registration. It implements
// nodeagent.Listeners for the Tunnel port.
type Tunnel struct {
	cfg Config
	h2  *h2conn.Client
	// wallCheck is wallCheckInterval; tests shorten it before adding a
	// registration.
	wallCheck time.Duration

	mu        sync.Mutex
	sandboxes map[string]*sandbox // pod UID
}

// New returns a Tunnel with no registrations.
func New(cfg Config) *Tunnel {
	if !cfg.ListenAddr.IsValid() {
		cfg.ListenAddr = netip.IPv4Unspecified()
	}
	if cfg.Gateway == "" {
		cfg.Gateway = DefaultGateway
	}
	if cfg.ResponseTimeout <= 0 {
		cfg.ResponseTimeout = DefaultResponseTimeout
	}
	if cfg.MintTimeout <= 0 {
		cfg.MintTimeout = DefaultMintTimeout
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = DefaultDialTimeout
	}
	if cfg.OriginalDst == nil {
		cfg.OriginalDst = origdst.Of
	}
	if cfg.Dial == nil {
		d := &net.Dialer{}
		cfg.Dial = d.DialContext
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return &Tunnel{
		cfg: cfg,
		// Every connection is made by the Tunnel itself and handed to
		// NewClientConn, so nothing is pooled by authority (which would mix
		// Sandboxes). A connection with no frame for 30s is pinged, and
		// closed if the ping goes unanswered for 15s.
		h2: h2conn.NewClient(http.HTTP2Config{
			SendPingTimeout: 30 * time.Second,
			PingTimeout:     15 * time.Second,
		}),
		sandboxes: map[string]*sandbox{},
		wallCheck: wallCheckInterval,
	}
}

func (t *Tunnel) now() time.Time { return t.cfg.Now() }

// Add starts the registration's tunnel. A registration already running on
// the same interface, address and port with the same identity takes the new
// binding (a label change, say) without disturbing its tunnels, and a
// certificate request waiting for a change is retried. Any other difference
// for the same pod UID replaces it whole: listener closed, tunnels reset,
// key and certificate discarded.
func (t *Tunnel) Add(reg nodeagent.Registration) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if s, ok := t.sandboxes[reg.PodUID()]; ok {
		if s.sameIdentityAndSlot(reg) {
			s.update(reg)
			return
		}
		s.stop("registration changed")
		delete(t.sandboxes, reg.PodUID())
	}
	s := t.newSandbox(reg)
	t.sandboxes[reg.PodUID()] = s
	s.start()
}

// Remove closes the registration's listener, resets its tunnels and
// discards its key and certificate.
func (t *Tunnel) Remove(reg nodeagent.Registration) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if s, ok := t.sandboxes[reg.PodUID()]; ok {
		s.stop("registration removed")
		delete(t.sandboxes, reg.PodUID())
	}
}

// ResetStreams resets, with a TCP RST, every open tunnel of the
// registration with pod UID podUID that was accepted at or after since
// (every one, for the zero time), and returns how many (its policy
// narrowed). The Sandbox keeps its certificate and new tunnels are made as
// before: the gateway decides each of them.
func (t *Tunnel) ResetStreams(podUID string, since time.Time, why string) int {
	t.mu.Lock()
	s := t.sandboxes[podUID]
	t.mu.Unlock()
	if s == nil {
		return 0
	}
	n := s.resetSince(since)
	if n > 0 {
		s.log.Warn("open tunnels reset", "count", n, "why", why)
	}
	return n
}

// Close stops every registration.
func (t *Tunnel) Close() {
	t.mu.Lock()
	defer t.mu.Unlock()
	for uid, s := range t.sandboxes {
		s.stop("tunnel closing")
		delete(t.sandboxes, uid)
	}
}
