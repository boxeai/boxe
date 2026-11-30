// Package dnsrelay is the per-Sandbox DNS relay in boxe-node (P1.8). Each
// Sandbox registration (docs/dev/contracts/node-listeners.md) gets a UDP and a
// TCP listener on its DNS port; nftables redirects every port-53 packet the
// Sandbox sends there, whatever address it was sent to.
//
// For each query the relay:
//
//   - drops it unless it came from the registration's pod IP and (UDP) on
//     the registration's interface, or (TCP) was redirected from port 53;
//   - answers FORMERR for a malformed query (not exactly one question,
//     answer or authority records, anything but one OPT in additional) and
//     REFUSED for an opcode other than QUERY, a class other than IN, and
//     zone transfers (AXFR, IXFR) and the other meta types;
//   - asks the PolicySource for the Sandbox's effective policy, and answers
//     SERVFAIL when it cannot be determined;
//   - answers NXDOMAIN, with a root SOA of TTL 0, unless the policy covers
//     the name (policy.DecideName);
//   - otherwise rebuilds the query (its question, flags and an OPT if the
//     Guest sent one; nothing else) with a random transaction ID, sends it
//     to the node's upstream resolvers in order from a fresh socket, accepts
//     only a well-formed response with that ID and question, restores the
//     Guest's ID and answers; SERVFAIL if no upstream gives such a response.
//     Over UDP, an answer bigger than the Guest accepts becomes a TC answer,
//     and the Guest retries over TCP.
//
// Every query read from a listener produces exactly one decision event
// (docs/dev/contracts/decision-event.md, stage dns), allowed or denied.
//
// The design follows Agent Substrate's internal/atunnel/dns (NXDOMAIN with
// a TTL-0 root SOA, transaction ID rewriting, response validation); the code
// is boxe's own.
package dnsrelay

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/ipv4"

	"github.com/samueltorres/boxe/internal/nodeagent"
	"github.com/samueltorres/boxe/internal/origdst"
	"github.com/samueltorres/boxe/internal/policy"
)

// PolicySource gives a Sandbox's current effective policy.
type PolicySource interface {
	// Policy compiles the effective policy of a Sandbox in namespace with
	// the given selection labels. An error means the policy cannot be
	// determined, and the relay denies.
	Policy(namespace string, selectionLabels map[string]string) (*policy.Policy, error)
}

// Defaults.
const (
	DefaultAttemptTimeout = 2 * time.Second
	DefaultMaxInFlight    = 64
	DefaultMaxTCPConns    = 16
	DefaultTCPIdleTimeout = 10 * time.Second
	rebindInterval        = 2 * time.Second
)

// Config is the node-wide relay configuration.
type Config struct {
	// Upstreams are the node's resolvers, tried in order.
	Upstreams []netip.AddrPort
	Policies  PolicySource
	Events    *Events
	Log       *slog.Logger
	// ListenAddr is the address listeners bind (default 0.0.0.0, as the
	// contract says).
	ListenAddr netip.Addr
	// AttemptTimeout bounds each upstream attempt.
	AttemptTimeout time.Duration
	// MaxInFlight bounds a Sandbox's concurrent UDP queries; further
	// datagrams wait in the socket buffer.
	MaxInFlight int
	// MaxTCPConns bounds a Sandbox's concurrent TCP connections; further
	// connections wait in the accept queue.
	MaxTCPConns int
	// TCPIdleTimeout closes a TCP connection with no query for this long.
	TCPIdleTimeout time.Duration
	// OriginalDst reads a TCP connection's pre-redirect destination
	// (default origdst.Of). Tests replace it.
	OriginalDst func(*net.TCPConn) (netip.AddrPort, error)
	// InterfaceIndex resolves the registration's interface (default
	// net.InterfaceByName). Tests replace it.
	InterfaceIndex func(name string) (int, error)
}

// Relay runs one server per registration. It implements
// nodeagent.Listeners for the DNS port.
type Relay struct {
	cfg     Config
	mu      sync.Mutex
	servers map[string]*server // pod UID
}

// New returns a relay with no servers.
func New(cfg Config) *Relay {
	if !cfg.ListenAddr.IsValid() {
		cfg.ListenAddr = netip.IPv4Unspecified()
	}
	if cfg.AttemptTimeout <= 0 {
		cfg.AttemptTimeout = DefaultAttemptTimeout
	}
	if cfg.MaxInFlight <= 0 {
		cfg.MaxInFlight = DefaultMaxInFlight
	}
	if cfg.MaxTCPConns <= 0 {
		cfg.MaxTCPConns = DefaultMaxTCPConns
	}
	if cfg.TCPIdleTimeout <= 0 {
		cfg.TCPIdleTimeout = DefaultTCPIdleTimeout
	}
	if cfg.OriginalDst == nil {
		cfg.OriginalDst = origdst.Of
	}
	if cfg.InterfaceIndex == nil {
		cfg.InterfaceIndex = func(name string) (int, error) {
			i, err := net.InterfaceByName(name)
			if err != nil {
				return 0, err
			}
			return i.Index, nil
		}
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return &Relay{cfg: cfg, servers: map[string]*server{}}
}

// Add opens the registration's listeners, or, for a registration already
// served on the same interface, address and port, takes its new binding
// (labels) without reopening them.
func (r *Relay) Add(reg nodeagent.Registration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if s, ok := r.servers[reg.PodUID()]; ok {
		if old := s.reg.Load(); old.DNSPort == reg.DNSPort && old.PodIP == reg.PodIP && old.Interface == reg.Interface {
			s.reg.Store(&reg)
			return
		}
		s.stop()
		delete(r.servers, reg.PodUID())
	}
	s := r.newServer(reg)
	r.servers[reg.PodUID()] = s
	go s.run()
}

// Remove closes the registration's listeners and connections.
func (r *Relay) Remove(reg nodeagent.Registration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if s, ok := r.servers[reg.PodUID()]; ok {
		s.stop()
		delete(r.servers, reg.PodUID())
	}
}

// Close stops every server.
func (r *Relay) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for uid, s := range r.servers {
		s.stop()
		delete(r.servers, uid)
	}
}

// server is one registration's listeners.
type server struct {
	cfg *Config
	reg atomic.Pointer[nodeagent.Registration]
	log *slog.Logger

	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}

	mu    sync.Mutex
	conns map[net.Conn]struct{}
	// lastDrop rate-limits the warning for traffic that is not the
	// Sandbox's, which anyone who can reach the node's port can send.
	lastDrop atomic.Int64
}

// dropped logs a datagram or connection that is not the Sandbox's, at most
// once a second.
func (s *server) dropped(msg string, args ...any) {
	now := time.Now().UnixNano()
	last := s.lastDrop.Load()
	if now-last < int64(time.Second) || !s.lastDrop.CompareAndSwap(last, now) {
		return
	}
	s.log.Warn(msg, args...)
}

func (r *Relay) newServer(reg nodeagent.Registration) *server {
	ctx, cancel := context.WithCancel(context.Background())
	s := &server{cfg: &r.cfg, ctx: ctx, cancel: cancel, done: make(chan struct{}), conns: map[net.Conn]struct{}{},
		log: r.cfg.Log.With("pod", reg.Binding.Namespace+"/"+reg.Binding.PodName, "interface", reg.Interface, "dnsPort", reg.DNSPort)}
	s.reg.Store(&reg)
	return s
}

func (s *server) stop() {
	s.cancel()
	s.mu.Lock()
	for c := range s.conns {
		_ = c.Close()
	}
	s.mu.Unlock()
	<-s.done
}

// run binds the listeners, retrying until they bind or the server stops,
// then serves until it stops.
func (s *server) run() {
	defer close(s.done)
	for {
		udp, tcp, err := s.listen()
		if err == nil {
			s.log.Info("dns relay listening")
			var wg sync.WaitGroup
			wg.Add(2)
			go func() { defer wg.Done(); s.serveUDP(udp) }()
			go func() { defer wg.Done(); s.serveTCP(tcp) }()
			<-s.ctx.Done()
			_ = udp.Close()
			_ = tcp.Close()
			wg.Wait()
			s.log.Info("dns relay closed")
			return
		}
		s.log.Error("dns relay cannot listen; retrying", "err", err)
		select {
		case <-s.ctx.Done():
			return
		case <-time.After(rebindInterval):
		}
	}
}

func (s *server) listen() (net.PacketConn, net.Listener, error) {
	addr := netip.AddrPortFrom(s.cfg.ListenAddr, s.reg.Load().DNSPort).String()
	udp, err := net.ListenPacket("udp4", addr)
	if err != nil {
		return nil, nil, err
	}
	tcp, err := net.Listen("tcp4", addr)
	if err != nil {
		_ = udp.Close()
		return nil, nil, err
	}
	return udp, tcp, nil
}

func (s *server) track(c net.Conn, on bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if on {
		if s.ctx.Err() != nil {
			return false
		}
		s.conns[c] = struct{}{}
	} else {
		delete(s.conns, c)
	}
	return true
}

func (s *server) serveUDP(conn net.PacketConn) {
	pc := ipv4.NewPacketConn(conn)
	if err := pc.SetControlMessage(ipv4.FlagInterface|ipv4.FlagDst, true); err != nil {
		// Without the arrival interface the relay cannot do its second-layer
		// check; it serves nothing.
		s.log.Error("dns relay: no packet info; UDP not served", "err", err)
		<-s.ctx.Done()
		return
	}
	reg := s.reg.Load()
	ifindex, err := s.cfg.InterfaceIndex(reg.Interface)
	if err != nil {
		s.log.Error("dns relay: interface not found; UDP queries will be dropped", "err", err)
		ifindex = -1
	}
	sem := make(chan struct{}, s.cfg.MaxInFlight)
	buf := make([]byte, MaxQuerySize+1)
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		select {
		case sem <- struct{}{}:
		case <-s.ctx.Done():
			return
		}
		n, cm, from, err := pc.ReadFrom(buf)
		if err != nil {
			<-sem
			if errors.Is(err, net.ErrClosed) || s.ctx.Err() != nil {
				return
			}
			continue
		}
		reg := s.reg.Load()
		src, ok := from.(*net.UDPAddr)
		if !ok || cm == nil || cm.IfIndex != ifindex || src.AddrPort().Addr().Unmap() != reg.PodIP {
			<-sem
			s.dropped("dns relay: datagram not from the Sandbox; dropped", "from", from, "ifindex", ifIndexOf(cm))
			continue
		}
		msg := append([]byte(nil), buf[:n]...)
		var replySrc net.IP
		if cm.Dst != nil {
			replySrc = cm.Dst
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			if out := s.handle(msg, "udp"); out != nil {
				// Answer from the address the redirect delivered to, so
				// conntrack maps it back to the address the Guest dialed.
				var wcm *ipv4.ControlMessage
				if replySrc != nil {
					wcm = &ipv4.ControlMessage{Src: replySrc}
				}
				if _, err := pc.WriteTo(out, wcm, from); err != nil && s.ctx.Err() == nil {
					s.log.Warn("dns relay: answer not sent", "err", err)
				}
			}
		}()
	}
}

func ifIndexOf(cm *ipv4.ControlMessage) int {
	if cm == nil {
		return 0
	}
	return cm.IfIndex
}

func (s *server) serveTCP(ln net.Listener) {
	sem := make(chan struct{}, s.cfg.MaxTCPConns)
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		select {
		case sem <- struct{}{}:
		case <-s.ctx.Done():
			return
		}
		c, err := ln.Accept()
		if err != nil {
			<-sem
			if errors.Is(err, net.ErrClosed) || s.ctx.Err() != nil {
				return
			}
			continue
		}
		if !s.track(c, true) {
			<-sem
			_ = c.Close()
			return
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			defer s.track(c, false)
			defer c.Close()
			s.serveConn(c.(*net.TCPConn))
		}()
	}
}

func (s *server) serveConn(c *net.TCPConn) {
	reg := s.reg.Load()
	peer := c.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().Unmap()
	if peer != reg.PodIP {
		s.dropped("dns relay: connection not from the Sandbox; closed", "from", c.RemoteAddr())
		return
	}
	if dst, err := s.cfg.OriginalDst(c); err != nil || dst.Port() != 53 {
		s.dropped("dns relay: connection not redirected from port 53; closed", "from", c.RemoteAddr(), "origdst", dst, "err", err)
		return
	}
	var l [2]byte
	for {
		_ = c.SetReadDeadline(time.Now().Add(s.cfg.TCPIdleTimeout))
		if _, err := io.ReadFull(c, l[:]); err != nil {
			return
		}
		n := int(binary.BigEndian.Uint16(l[:]))
		if n == 0 {
			return
		}
		msg := make([]byte, n)
		_ = c.SetReadDeadline(time.Now().Add(s.cfg.TCPIdleTimeout))
		if _, err := io.ReadFull(c, msg); err != nil {
			return
		}
		out := s.handle(msg, "tcp")
		if out == nil {
			// Nothing can be answered without a header; the stream is
			// unusable.
			return
		}
		frame := make([]byte, 2+len(out))
		binary.BigEndian.PutUint16(frame, uint16(len(out)))
		copy(frame[2:], out)
		_ = c.SetWriteDeadline(time.Now().Add(s.cfg.TCPIdleTimeout))
		if _, err := c.Write(frame); err != nil {
			return
		}
	}
}

// handle decides one query and returns the answer for the Guest, or nil to
// send nothing. It emits the query's decision event.
func (s *server) handle(raw []byte, transport string) []byte {
	reg := s.reg.Load()
	ev := s.cfg.Events.newEvent(reg.Binding, transport)
	defer s.cfg.Events.emit(ev)

	qr, hasQ, qerr := parseQuery(raw)
	if hasQ {
		ev.DNS.QName = logName(qr.q.Name)
		ev.DNS.QType = typeName(qr.q.Type)
		ev.DNS.QClass = className(qr.q.Class)
		if ev.DNS.QName != "" {
			ev.Destination = &EventDestination{Host: ev.DNS.QName}
		}
	}
	answer := func(reason Reason, rcode dnsmessage.RCode) []byte {
		ev.Reason, ev.DNS.RCode = reason, rcodeName(rcode)
		return reply(qr, hasQ, rcode)
	}
	if qerr != nil {
		if len(raw) < headerLen || qr.hdr.Response {
			// Not a query: nothing to answer.
			ev.Reason = ReasonQueryMalformed
			return nil
		}
		return answer(qerr.reason, qerr.rcode)
	}

	pol, err := s.cfg.Policies.Policy(reg.Binding.Namespace, reg.Binding.SelectionLabels)
	if err != nil {
		return answer(ReasonPolicyUnknown, dnsmessage.RCodeServerFailure)
	}
	d := pol.DecideName(qr.q.Name.String())
	switch d.Reason {
	case policy.ReasonAllowed:
	case policy.ReasonNoPolicy:
		return answer(ReasonNoEgressPolicy, dnsmessage.RCodeNameError)
	case policy.ReasonPolicyRejected:
		ev.setRule(d.Rule, true)
		return answer(ReasonPolicyRejected, dnsmessage.RCodeNameError)
	default:
		return answer(ReasonNameNotCovered, dnsmessage.RCodeNameError)
	}
	if d.Verdict == policy.Deny {
		// DecideName allows only with ReasonAllowed; anything else denies.
		return answer(ReasonNameNotCovered, dnsmessage.RCodeNameError)
	}

	ev.Decision, ev.Reason = "allow", ReasonNameCovered
	ev.setRule(d.Rule, false)
	if d.Audit {
		ev.Mode = "Audit"
	}
	resp, rcode, err := s.forward(qr, transport)
	if err != nil {
		s.log.Warn("dns relay: no valid upstream answer", "qname", ev.DNS.QName, "err", err)
		ev.DNS.RCode = rcodeName(dnsmessage.RCodeServerFailure)
		return reply(qr, true, dnsmessage.RCodeServerFailure)
	}
	ev.DNS.RCode = rcodeName(rcode)
	return resp
}

// forward asks the upstreams in order and returns the first valid answer,
// with the Guest's transaction ID. An upstream answering SERVFAIL, NOTIMP
// or REFUSED is passed over while others remain; the last such answer is
// returned if none does better.
func (s *server) forward(qr query, transport string) ([]byte, dnsmessage.RCode, error) {
	if len(s.cfg.Upstreams) == 0 {
		return nil, 0, errors.New("no upstream resolvers configured")
	}
	var (
		last      []byte
		lastRCode dnsmessage.RCode
		errs      []error
	)
	for i, up := range s.cfg.Upstreams {
		id := randomID()
		q, err := qr.upstreamQuery(id)
		if err != nil {
			return nil, 0, err
		}
		var resp []byte
		if transport == "tcp" {
			resp, err = exchangeTCP(s.ctx, up, q, id, qr.q, s.cfg.AttemptTimeout)
		} else {
			resp, err = exchangeUDP(s.ctx, up, q, id, qr.q, s.cfg.AttemptTimeout)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", up, err))
			continue
		}
		hdr, _ := checkResponse(resp, id, qr.q) // already checked by the exchange
		setID(resp, qr.hdr.ID)
		if transport == "udp" && len(resp) > qr.udpLimit() {
			resp = truncated(qr, hdr.RCode)
		}
		last, lastRCode = resp, hdr.RCode
		switch hdr.RCode {
		case dnsmessage.RCodeServerFailure, dnsmessage.RCodeNotImplemented, dnsmessage.RCodeRefused:
			if i+1 < len(s.cfg.Upstreams) {
				continue
			}
		}
		return resp, hdr.RCode, nil
	}
	if last != nil {
		return last, lastRCode, nil
	}
	return nil, 0, errors.Join(errs...)
}

// exchangeUDP sends q from a fresh connected socket (so a fresh random
// source port, and only datagrams from up reach it) and waits for a valid
// response until the timeout. Datagrams that do not match the query are
// discarded, not answered.
func exchangeUDP(ctx context.Context, up netip.AddrPort, q []byte, id uint16, question dnsmessage.Question, timeout time.Duration) ([]byte, error) {
	d := net.Dialer{}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	c, err := d.DialContext(ctx, "udp", up.String())
	if err != nil {
		return nil, err
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Now()) })
	defer stop()
	deadline, _ := ctx.Deadline()
	_ = c.SetDeadline(deadline)
	if _, err := c.Write(q); err != nil {
		return nil, err
	}
	buf := make([]byte, maxMessage)
	var mismatch error
	for {
		n, err := c.Read(buf)
		if err != nil {
			if mismatch != nil {
				return nil, fmt.Errorf("%w (and: %v)", err, mismatch)
			}
			return nil, err
		}
		if _, err := checkResponse(buf[:n], id, question); err != nil {
			mismatch = err
			continue
		}
		return append([]byte(nil), buf[:n]...), nil
	}
}

// exchangeTCP sends q on a fresh TCP connection and reads one response,
// which must match the query.
func exchangeTCP(ctx context.Context, up netip.AddrPort, q []byte, id uint16, question dnsmessage.Question, timeout time.Duration) ([]byte, error) {
	d := net.Dialer{}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	c, err := d.DialContext(ctx, "tcp", up.String())
	if err != nil {
		return nil, err
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Now()) })
	defer stop()
	deadline, _ := ctx.Deadline()
	_ = c.SetDeadline(deadline)
	frame := make([]byte, 2+len(q))
	binary.BigEndian.PutUint16(frame, uint16(len(q)))
	copy(frame[2:], q)
	if _, err := c.Write(frame); err != nil {
		return nil, err
	}
	var l [2]byte
	if _, err := io.ReadFull(c, l[:]); err != nil {
		return nil, err
	}
	resp := make([]byte, binary.BigEndian.Uint16(l[:]))
	if _, err := io.ReadFull(c, resp); err != nil {
		return nil, err
	}
	if _, err := checkResponse(resp, id, question); err != nil {
		return nil, err
	}
	return resp, nil
}
