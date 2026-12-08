// Package delivery is ingress delivery in boxe-node: an mTLS HTTP/2
// listener on the node's address that accepts only the Ingress Gateway's
// component identity and, for each CONNECT stream naming a Sandbox and a
// port, checks the Sandbox against this node's live objects and its
// registration, dials the Sandbox's pod IP and port from a socket carrying
// the ingress-delivery mark (the only way the node's output chain lets a new
// connection reach a Sandbox interface), and splices the stream to it
// (docs/dev/contracts/ingress-delivery.md).
//
// It implements nodeagent.Listeners: a Sandbox is deliverable only while its
// registration exists, and the connections delivered to it are reset when the
// registration goes or changes its pod IP or identity.
//
// Every CONNECT is one decision and writes one decision event of stage
// delivery (docs/dev/contracts/decision-event.md).
package delivery

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/boxeai/boxe/internal/h2conn"
	"github.com/boxeai/boxe/internal/nodeagent"
	"github.com/boxeai/boxe/internal/sandboxbinding"
	"github.com/boxeai/boxe/internal/sandboxport"
	"github.com/boxeai/boxe/internal/tlsconfig"
)

// Defaults from the contract.
const (
	DefaultPort             = 9444
	DefaultDialTimeout      = 10 * time.Second
	DefaultHandshakeTimeout = 10 * time.Second
	DefaultIdleTimeout      = 5 * time.Minute
	DefaultMaxStreams       = 1000
)

// Source is the node agent's informer caches: the pods on this node and
// their Sandboxes.
type Source interface {
	// Healthy is nil when the caches are synced and their watches are not
	// failing.
	Healthy() error
	// Pod returns a pod on this node, or nil.
	Pod(namespace, name string) *corev1.Pod
	// Sandbox returns a Sandbox's metadata, or nil if it does not exist.
	Sandbox(namespace, name string) *metav1.ObjectMeta
}

// Config is ingress delivery's configuration.
type Config struct {
	NodeName    string
	TrustDomain string
	// ServerTLS returns the listener's TLS configuration: boxe-node's
	// component certificate, a client certificate required, verified against
	// the component trust bundle and authorised as exactly the Ingress
	// Gateway's SPIFFE ID (tlsconfig.Source.ServerConfig with
	// tlsconfig.AuthorizeIDs). nil while it is not loaded: every handshake
	// then fails. ALPN h2 is added and required here.
	ServerTLS func() *tls.Config
	Source    Source
	Events    *Events
	Log       *slog.Logger
	// DialTimeout bounds dialing the Sandbox's port.
	DialTimeout time.Duration
	// HandshakeTimeout bounds the TLS handshake.
	HandshakeTimeout time.Duration
	// IdleTimeout closes an HTTP/2 connection with no open streams.
	IdleTimeout time.Duration
	// MaxStreams per HTTP/2 connection.
	MaxStreams uint32
	// Dial dials the Sandbox at addr through its host-side interface iface
	// (default: a TCP dialer whose sockets carry the ingress-delivery mark
	// and are bound to iface). Tests replace it.
	Dial func(ctx context.Context, iface string, addr netip.AddrPort) (net.Conn, error)
	// HandshakeFailed, if set, counts TLS handshakes that failed.
	HandshakeFailed func()
	// OpenStreams, if set, is the number of delivered streams open now
	// (the gateway owns the only idle limit, so this gauge is how an
	// operator sees streams the gateway left open).
	OpenStreams prometheus.Gauge
}

// Delivery is the listener's state: the registrations and the connections
// delivered under each.
type Delivery struct {
	cfg Config

	mu    sync.Mutex
	regs  map[string]nodeagent.Registration // pod UID
	conns map[string]map[*delivered]struct{}

	lastWarn atomic.Int64
}

// delivered is one open connection to a Sandbox's port.
type delivered struct {
	conn net.Conn
	once sync.Once
}

// reset closes the connection with a TCP reset towards the Guest.
func (d *delivered) reset() {
	d.once.Do(func() {
		if tc, ok := d.conn.(*net.TCPConn); ok {
			_ = tc.SetLinger(0)
		}
		_ = d.conn.Close()
	})
}

// close closes it normally (FIN).
func (d *delivered) close() { d.once.Do(func() { _ = d.conn.Close() }) }

// New returns ingress delivery with no registrations.
func New(cfg Config) *Delivery {
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = DefaultDialTimeout
	}
	if cfg.HandshakeTimeout <= 0 {
		cfg.HandshakeTimeout = DefaultHandshakeTimeout
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = DefaultIdleTimeout
	}
	if cfg.MaxStreams == 0 {
		cfg.MaxStreams = DefaultMaxStreams
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	if cfg.Dial == nil {
		timeout := cfg.DialTimeout
		cfg.Dial = func(ctx context.Context, iface string, addr netip.AddrPort) (net.Conn, error) {
			d := &net.Dialer{Timeout: timeout, Control: deliveryControl(iface)}
			return d.DialContext(ctx, "tcp4", addr.String())
		}
	}
	return &Delivery{
		cfg:   cfg,
		regs:  map[string]nodeagent.Registration{},
		conns: map[string]map[*delivered]struct{}{},
	}
}

// Add implements nodeagent.Listeners. A registration whose pod IP or
// identity differs from the one it replaces resets the connections delivered
// under the old one.
func (d *Delivery) Add(r nodeagent.Registration) {
	d.mu.Lock()
	old, had := d.regs[r.PodUID()]
	d.regs[r.PodUID()] = r
	var reset []*delivered
	if had && !sameTarget(old, r) {
		reset = d.takeConnsLocked(r.PodUID())
	}
	d.mu.Unlock()
	for _, c := range reset {
		c.reset()
	}
}

// Remove implements nodeagent.Listeners: the Sandbox is no longer
// deliverable and its delivered connections are reset.
func (d *Delivery) Remove(r nodeagent.Registration) {
	d.mu.Lock()
	delete(d.regs, r.PodUID())
	reset := d.takeConnsLocked(r.PodUID())
	d.mu.Unlock()
	for _, c := range reset {
		c.reset()
	}
}

func (d *Delivery) takeConnsLocked(podUID string) []*delivered {
	var out []*delivered
	for c := range d.conns[podUID] {
		out = append(out, c)
	}
	delete(d.conns, podUID)
	return out
}

// sameTarget: same pod IP and the same identity.
func sameTarget(a, b nodeagent.Registration) bool {
	return a.PodIP == b.PodIP && a.Binding.SPIFFEID == b.Binding.SPIFFEID &&
		a.Binding.SandboxUID == b.Binding.SandboxUID && a.Binding.ClaimUID == b.Binding.ClaimUID &&
		a.Binding.Namespace == b.Binding.Namespace && a.Binding.SandboxName == b.Binding.SandboxName
}

// track records c under the registration it was checked against, unless that
// registration has gone or changed meanwhile.
func (d *Delivery) track(reg nodeagent.Registration, c *delivered) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	cur, ok := d.regs[reg.PodUID()]
	if !ok || !sameTarget(cur, reg) {
		return false
	}
	m := d.conns[reg.PodUID()]
	if m == nil {
		m = map[*delivered]struct{}{}
		d.conns[reg.PodUID()] = m
	}
	m[c] = struct{}{}
	if d.cfg.OpenStreams != nil {
		d.cfg.OpenStreams.Inc()
	}
	return true
}

func (d *Delivery) untrack(podUID string, c *delivered) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.cfg.OpenStreams != nil {
		d.cfg.OpenStreams.Dec()
	}
	if m := d.conns[podUID]; m != nil {
		delete(m, c)
		if len(m) == 0 {
			delete(d.conns, podUID)
		}
	}
}

// Close resets every delivered connection.
func (d *Delivery) Close() {
	d.mu.Lock()
	var all []*delivered
	for uid := range d.conns {
		all = append(all, d.takeConnsLocked(uid)...)
	}
	d.mu.Unlock()
	for _, c := range all {
		c.reset()
	}
}

// TLSConfig is the listener's configuration: ServerTLS with ALPN h2 added
// and required. A handshake while ServerTLS is not loaded fails.
func (d *Delivery) TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			var base *tls.Config
			if d.cfg.ServerTLS != nil {
				base = d.cfg.ServerTLS()
			}
			if base == nil {
				return nil, errors.New("component certificate not loaded")
			}
			c := base.Clone()
			c.MinVersion = tls.VersionTLS13
			c.NextProtos = []string{h2conn.ALPN}
			verify := c.VerifyConnection
			if verify == nil {
				return nil, errors.New("ServerTLS has no peer verification")
			}
			c.VerifyConnection = func(cs tls.ConnectionState) error {
				if cs.NegotiatedProtocol != h2conn.ALPN {
					return fmt.Errorf("ALPN %q, want h2", cs.NegotiatedProtocol)
				}
				return verify(cs)
			}
			return c, nil
		},
	}
}

// Serve accepts connections on ln (plain TCP; TLS is added here) until it
// fails or ctx ends.
func (d *Delivery) Serve(ctx context.Context, ln net.Listener) error {
	h2 := h2conn.NewServer(h2conn.ServerConfig{
		Context:     ctx,
		Handler:     d,
		HTTP2:       http.HTTP2Config{MaxConcurrentStreams: int(d.cfg.MaxStreams)},
		IdleTimeout: d.cfg.IdleTimeout,
		ErrorLog:    slog.NewLogLogger(d.cfg.Log.Handler(), slog.LevelWarn),
	})
	defer h2.Close()
	go func() { <-ctx.Done(); _ = ln.Close() }()
	tl := tls.NewListener(ln, d.TLSConfig())
	for {
		c, err := tl.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				time.Sleep(10 * time.Millisecond)
				continue
			}
			return err
		}
		go d.serveConn(ctx, h2, c.(*tls.Conn))
	}
}

func (d *Delivery) serveConn(ctx context.Context, h2 *h2conn.Server, tc *tls.Conn) {
	hctx, cancel := context.WithTimeout(ctx, d.cfg.HandshakeTimeout)
	err := tc.HandshakeContext(hctx)
	cancel()
	if err != nil {
		if d.cfg.HandshakeFailed != nil {
			d.cfg.HandshakeFailed()
		}
		d.warn("ingress delivery handshake failed", "remote", tc.RemoteAddr().String(), "err", err)
		_ = tc.Close()
		return
	}
	h2.ServeConn(tc)
}

// warn logs at most once a second: anything that reaches the node's address
// can cause these.
func (d *Delivery) warn(msg string, args ...any) {
	now := time.Now().UnixNano()
	last := d.lastWarn.Load()
	if now-last < int64(time.Second) || !d.lastWarn.CompareAndSwap(last, now) {
		return
	}
	d.cfg.Log.Warn(msg, args...)
}

func newID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return "d-" + hex.EncodeToString(b)
}

// check runs contract steps 3–11 for a well-formed request and returns the
// registration to deliver to, or the refusal.
func (d *Delivery) check(t Target) (reg nodeagent.Registration, b sandboxbinding.Binding, status int, reason Reason) {
	src := d.cfg.Source
	if src == nil || src.Healthy() != nil {
		return reg, b, http.StatusServiceUnavailable, ReasonIdentityStateUnknown
	}
	pod := src.Pod(t.Namespace, t.SandboxName)
	if pod == nil || pod.Spec.NodeName != d.cfg.NodeName || d.cfg.NodeName == "" {
		return reg, b, http.StatusForbidden, ReasonPodNotOnNode
	}
	if pod.UID != t.PodUID {
		return reg, b, http.StatusForbidden, ReasonPodUIDMismatch
	}
	sbx := src.Sandbox(t.Namespace, t.SandboxName)
	if sbx == nil {
		return reg, b, http.StatusForbidden, ReasonSandboxNotFound
	}
	if sbx.UID != t.SandboxUID {
		return reg, b, http.StatusForbidden, ReasonSandboxUIDMismatch
	}
	b = sandboxbinding.Compute(pod, sbx, d.cfg.TrustDomain)
	if !b.Active {
		return reg, b, http.StatusForbidden, ReasonPodNotActive
	}
	switch b.State {
	case sandboxbinding.Claimed, sandboxbinding.Direct:
	case sandboxbinding.Unclaimed:
		return reg, b, http.StatusForbidden, ReasonSandboxNotClaimed
	case sandboxbinding.Ambiguous:
		return reg, b, http.StatusForbidden, ReasonBindingAmbiguous
	default:
		return reg, b, http.StatusForbidden, ReasonSandboxNotFound
	}
	d.mu.Lock()
	reg, ok := d.regs[string(t.PodUID)]
	d.mu.Unlock()
	if !ok || b.PodIP == "" || reg.PodIP.String() != b.PodIP || !reg.PodIP.Is4() ||
		reg.Binding.SPIFFEID != b.SPIFFEID || reg.Binding.SandboxUID != b.SandboxUID ||
		reg.Binding.ClaimUID != b.ClaimUID {
		return reg, b, http.StatusServiceUnavailable, ReasonSandboxNotRegistered
	}
	if !sandboxport.Exposes(pod, t.Port) {
		return reg, b, http.StatusForbidden, ReasonPortNotExposed
	}
	return reg, b, http.StatusOK, ReasonAccepted
}

// ServeHTTP handles one CONNECT stream.
func (d *Delivery) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ev := &Event{Node: d.cfg.NodeName, DeliveryID: newID(), Decision: "deny"}
	if r.TLS != nil {
		if id, err := tlsconfig.PeerID(r.TLS); err == nil {
			ev.Peer.SPIFFEID = id.String()
		}
	}
	w.Header().Set(HeaderDeliveryID, ev.DeliveryID)
	t, ok := parseRequest(r)
	ev.Destination = &EventDestination{Authority: truncate(r.Host, 253), Port: int(t.Port)}
	ev.Target = &EventTarget{Namespace: t.Namespace, SandboxName: t.SandboxName,
		SandboxUID: string(t.SandboxUID), PodUID: string(t.PodUID)}
	refuse := func(status int, reason Reason, b *sandboxbinding.Binding) {
		ev.Reason = reason
		if b != nil {
			ev.Sandbox, ev.Target = eventSandbox(*b), nil
		}
		d.cfg.Events.emit(ev)
		d.cfg.Log.Info("ingress delivery refused", "status", status, "reason", reason, "deliveryID", ev.DeliveryID,
			"namespace", t.Namespace, "sandbox", t.SandboxName, "sandboxUID", t.SandboxUID, "podUID", t.PodUID, "port", t.Port)
		w.Header().Set(HeaderDenyReason, string(reason))
		w.WriteHeader(status)
	}
	if !ok {
		refuse(http.StatusBadRequest, ReasonMalformed, nil)
		return
	}
	reg, b, status, reason := d.check(t)
	if status != http.StatusOK {
		var vb *sandboxbinding.Binding
		if reason == ReasonSandboxNotRegistered || reason == ReasonPortNotExposed {
			vb = &b
		}
		refuse(status, reason, vb)
		return
	}

	addr := netip.AddrPortFrom(reg.PodIP, t.Port)
	dctx, cancel := context.WithTimeout(r.Context(), d.cfg.DialTimeout)
	conn, err := d.cfg.Dial(dctx, reg.Interface, addr)
	cancel()
	if err != nil {
		d.cfg.Log.Info("ingress delivery: dialing the Sandbox failed", "deliveryID", ev.DeliveryID,
			"spiffeID", b.SPIFFEID, "podUID", b.PodUID, "addr", addr.String(), "interface", reg.Interface, "err", err)
		refuse(http.StatusBadGateway, ReasonSandboxUnreachable, &b)
		return
	}
	dc := &delivered{conn: conn}
	if !d.track(reg, dc) {
		dc.reset()
		refuse(http.StatusServiceUnavailable, ReasonSandboxNotRegistered, &b)
		return
	}
	defer d.untrack(reg.PodUID(), dc)

	ev.Decision, ev.Reason, ev.Sandbox, ev.Target = "allow", ReasonAccepted, eventSandbox(b), nil
	d.cfg.Events.emit(ev)
	w.WriteHeader(http.StatusOK)
	fl, _ := w.(http.Flusher)
	if fl != nil {
		fl.Flush()
	}
	d.splice(w, fl, r.Body, dc)
}

// splice copies both ways. The Caller's END_STREAM becomes a half-close
// (FIN) towards the Guest; a Caller reset (RST_STREAM) resets the Guest
// connection. The Guest's FIN ends the stream (END_STREAM, then the server's
// RST_STREAM NO_ERROR if the Caller is still sending); a Guest reset becomes
// RST_STREAM.
func (d *Delivery) splice(w http.ResponseWriter, fl http.Flusher, body io.Reader, dc *delivered) {
	go func() {
		_, err := io.Copy(dc.conn, body)
		if err != nil {
			dc.reset()
			return
		}
		if cw, ok := dc.conn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	buf := make([]byte, 32<<10)
	for {
		n, err := dc.conn.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				dc.reset()
				return
			}
			if fl != nil {
				fl.Flush()
			}
		}
		if err == io.EOF {
			dc.close()
			return
		}
		if err != nil {
			dc.reset()
			panic(http.ErrAbortHandler) // RST_STREAM towards the Caller
		}
	}
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
