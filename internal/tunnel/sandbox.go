package tunnel

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/samueltorres/boxe/internal/nodeagent"
	"github.com/samueltorres/boxe/internal/sandboxcert"
)

// sandbox is one registration's tunnel: its listener, its credential and the
// gateway connections and streams made with it. Nothing in it is shared with
// another registration.
type sandbox struct {
	t   *Tunnel
	reg atomic.Pointer[nodeagent.Registration]
	// want is the identity a certificate for this registration must carry;
	// fixed for the sandbox's life.
	want    sandboxcert.Identity
	wantErr error
	log     *slog.Logger

	ctx     context.Context
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	changed chan struct{}
	// expired wakes a wait for the refresh time early: a Guest connection
	// found the certificate no longer valid.
	expired chan struct{}

	mu      sync.Mutex
	cred    *credential
	stopped string // non-empty: egress stopped for this pod UID, and why
	conns   []*gwConn
	dialing *dialCall
	streams map[*stream]struct{}
	ln      net.Listener
	// lastDrop rate-limits warnings about connections that are not the
	// Sandbox's.
	lastDrop atomic.Int64
}

func (t *Tunnel) newSandbox(reg nodeagent.Registration) *sandbox {
	ctx, cancel := context.WithCancel(context.Background())
	s := &sandbox{
		t: t, ctx: ctx, cancel: cancel, changed: make(chan struct{}, 1), expired: make(chan struct{}, 1), streams: map[*stream]struct{}{},
		log: t.cfg.Log.With("pod", reg.Binding.Namespace+"/"+reg.Binding.PodName, "podUID", reg.PodUID(),
			"spiffeID", reg.Binding.SPIFFEID, "interface", reg.Interface, "tunnelPort", reg.TunnelPort),
	}
	s.want, s.wantErr = sandboxcert.FromBinding(reg.Binding)
	s.reg.Store(&reg)
	return s
}

func (s *sandbox) sameIdentityAndSlot(reg nodeagent.Registration) bool {
	old := s.reg.Load()
	if old.Interface != reg.Interface || old.PodIP != reg.PodIP || old.TunnelPort != reg.TunnelPort ||
		old.Binding.SPIFFEID != reg.Binding.SPIFFEID {
		return false
	}
	want, err := sandboxcert.FromBinding(reg.Binding)
	return err == nil && s.wantErr == nil && want == s.want
}

// update takes a registration with the same identity and slot, and wakes a
// certificate request that waits for a change.
func (s *sandbox) update(reg nodeagent.Registration) {
	s.reg.Store(&reg)
	select {
	case s.changed <- struct{}{}:
	default:
	}
}

func (s *sandbox) start() {
	s.wg.Add(2)
	go func() { defer s.wg.Done(); s.serve() }()
	go func() { defer s.wg.Done(); s.certificates() }()
}

// stop closes the listener, resets every tunnel and discards the credential.
func (s *sandbox) stop(why string) {
	s.cancel()
	s.mu.Lock()
	if s.ln != nil {
		_ = s.ln.Close()
	}
	s.mu.Unlock()
	s.revoke(why)
	s.wg.Wait()
	s.log.Info("tunnel closed", "why", why)
}

// revoke stops new tunnels, resets the open ones, closes the gateway
// connections and discards the key and certificate.
func (s *sandbox) revoke(why string) {
	s.mu.Lock()
	s.stopped = why
	s.cred = nil
	conns, streams := s.conns, s.streams
	s.conns, s.streams = nil, map[*stream]struct{}{}
	s.mu.Unlock()
	for st := range streams {
		st.reset()
	}
	for _, g := range conns {
		_ = g.cc.Close()
	}
	if len(streams) > 0 {
		s.log.Warn("open tunnels reset", "count", len(streams), "why", why)
	}
}

// resetSince resets, with a TCP RST, every open tunnel accepted at or after
// since (every one, for the zero time), and returns how many. Egress is not
// stopped: the certificate and gateway connections are kept.
func (s *sandbox) resetSince(since time.Time) int {
	s.mu.Lock()
	var hit []*stream
	for st := range s.streams {
		if !st.opened.Before(since) {
			hit = append(hit, st)
			delete(s.streams, st)
		}
	}
	s.mu.Unlock()
	for _, st := range hit {
		st.reset()
	}
	return len(hit)
}

// current returns the credential new tunnels use, or nil when there is none
// or egress is stopped.
func (s *sandbox) current() *credential {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopped != "" || !s.cred.valid(s.t.now()) {
		return nil
	}
	return s.cred
}

// install makes cred the credential for new tunnels. Connections made with
// the previous one take no new streams and close when their last stream
// ends.
func (s *sandbox) install(cred *credential) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopped != "" {
		return false
	}
	s.cred = cred
	kept := s.conns[:0]
	for _, g := range s.conns {
		if g.cred != cred && g.active == 0 {
			_ = g.cc.Close()
			continue
		}
		kept = append(kept, g)
	}
	s.conns = kept
	return true
}

// certificates obtains and renews the registration's certificate until the
// registration goes or a final refusal stops it.
func (s *sandbox) certificates() {
	if s.wantErr != nil {
		s.log.Error("registration has no identity; tunnel resets every connection", "err", s.wantErr)
		return
	}
	backoff := minBackoff
	for {
		reg := *s.reg.Load()
		cred, err := s.t.mint(s.ctx, reg, s.want)
		if s.ctx.Err() != nil {
			return
		}
		if err == nil {
			if !s.install(cred) {
				return
			}
			backoff = minBackoff
			s.log.Info("sandbox certificate installed", "serial", cred.serial,
				"notAfter", cred.notAfter.UTC().Format(time.RFC3339), "refreshAfter", cred.refreshAfter.UTC().Format(time.RFC3339))
			if f := s.t.cfg.OnIssued; f != nil {
				f(Issued{Namespace: reg.Binding.Namespace, PodName: reg.Binding.PodName, PodUID: string(reg.Binding.PodUID),
					NodeName: reg.Binding.NodeName, SPIFFEID: cred.spiffeID, Serial: cred.serial, NotAfter: cred.notAfter})
			}
			if !s.sleepUntil(cred.refreshAfter) {
				return
			}
			if now := s.t.now(); !cred.valid(now) {
				s.log.Warn("sandbox certificate expired before its renewal; the node's clock jumped (suspended?), renewing now",
					"serial", cred.serial, "notAfter", cred.notAfter.UTC().Format(time.RFC3339),
					"late", now.Sub(cred.refreshAfter).Round(time.Second).String())
			}
			continue
		}
		out, code, reason := classify(err)
		renewing := s.hasCredential()
		log := s.log.With("code", code.String(), "reason", reason, "renewing", renewing, "err", err)
		switch out {
		case final:
			log.Error("sandbox certificate refused, final for this pod; egress stopped")
			s.revoke("certificate refused: " + reason)
			return
		case waitChange:
			if renewing {
				log.Error("sandbox certificate renewal refused; egress stopped until the pod or Sandbox changes")
				s.revoke("certificate refused: " + reason)
				s.mu.Lock()
				s.stopped = ""
				s.mu.Unlock()
			} else {
				log.Warn("sandbox certificate refused; waiting for the pod or Sandbox to change")
			}
			if !s.waitChange() {
				return
			}
			backoff = minBackoff
		case clientBug:
			log.Error("sandbox certificate request rejected as invalid; not repeating it until the pod or Sandbox changes")
			if !s.waitChange() {
				return
			}
			backoff = minBackoff
		default:
			log.Warn("sandbox certificate request failed; retrying", "in", backoff)
			if !s.sleepFor(jitter(backoff)) {
				return
			}
			backoff = min(2*backoff, maxBackoff)
		}
	}
}

func (s *sandbox) hasCredential() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cred != nil
}

func jitter(d time.Duration) time.Duration {
	return d/2 + rand.N(d/2+1)
}

func (s *sandbox) sleepFor(d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-s.ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// sleepUntil waits until the wall clock reaches at. It re-reads the clock
// every wallCheck, because a timer does not count time the node spends
// suspended, and returns early when a Guest connection finds the
// certificate expired. It returns false when the sandbox stops.
func (s *sandbox) sleepUntil(at time.Time) bool {
	for {
		d := at.Sub(s.t.now())
		if d <= 0 {
			return true
		}
		t := time.NewTimer(min(d, s.t.wallCheck))
		select {
		case <-s.ctx.Done():
			t.Stop()
			return false
		case <-t.C:
		case <-s.expired:
			t.Stop()
			// A wake from before the current certificate was installed is
			// stale; only one that still finds no valid certificate counts.
			if s.current() == nil && !s.isStopped() {
				return true
			}
		}
	}
}

func (s *sandbox) isStopped() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stopped != ""
}

func (s *sandbox) waitChange() bool {
	select {
	case <-s.ctx.Done():
		return false
	case <-s.changed:
		return true
	}
}

// serve binds the listener, retrying until it binds or the sandbox stops,
// and accepts until it stops.
func (s *sandbox) serve() {
	reg := s.reg.Load()
	addr := netip.AddrPortFrom(s.t.cfg.ListenAddr, reg.TunnelPort).String()
	var ln net.Listener
	for {
		var err error
		if ln, err = net.Listen("tcp4", addr); err == nil {
			break
		}
		s.log.Error("tunnel cannot listen; retrying", "err", err)
		if !s.sleepFor(rebindInterval) {
			return
		}
	}
	s.mu.Lock()
	if s.ctx.Err() != nil {
		s.mu.Unlock()
		_ = ln.Close()
		return
	}
	s.ln = ln
	s.mu.Unlock()
	s.log.Info("tunnel listening")
	for {
		c, err := ln.Accept()
		if err != nil {
			if s.ctx.Err() != nil {
				return
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			s.log.Error("tunnel accept", "err", err)
			if !s.sleepFor(100 * time.Millisecond) {
				return
			}
			continue
		}
		go s.handle(c.(*net.TCPConn))
	}
}

// dropped logs, at most once a second, a connection that is not the
// Sandbox's.
func (s *sandbox) dropped(msg string, args ...any) {
	now := time.Now().UnixNano()
	last := s.lastDrop.Load()
	if now-last < int64(time.Second) || !s.lastDrop.CompareAndSwap(last, now) {
		return
	}
	s.log.Warn(msg, args...)
}

// handle is one Guest connection.
func (s *sandbox) handle(c *net.TCPConn) {
	reg := s.reg.Load()
	peer, err := netip.ParseAddrPort(c.RemoteAddr().String())
	if err != nil || peer.Addr().Unmap() != reg.PodIP {
		s.dropped("tunnel: peer is not the pod; closed", "from", c.RemoteAddr().String())
		_ = c.Close()
		return
	}
	dst, err := s.t.cfg.OriginalDst(c)
	if err != nil || !dst.Addr().Is4() || dst.Port() == 0 {
		s.dropped("tunnel: no original destination; closed", "from", c.RemoteAddr().String(), "err", err)
		_ = c.Close()
		return
	}
	authority := dst.String()
	cred := s.current()
	if cred == nil {
		s.mu.Lock()
		why := s.stopped
		s.mu.Unlock()
		if why == "" {
			why = "no valid sandbox certificate"
			// Wake a renewal that waits on a timer the node's suspension
			// held back. A request already failing is in its backoff, which
			// this does not shorten.
			select {
			case s.expired <- struct{}{}:
			default:
			}
		}
		s.dropped("tunnel: connection reset", "authority", authority, "why", why)
		resetTCP(c)
		return
	}
	ctx, cancel := context.WithCancel(s.ctx)
	st := &stream{s: s, guest: c, authority: authority, cred: cred, ctx: ctx, cancel: cancel, opened: s.t.now()}
	if !s.track(st) {
		st.reset()
		return
	}
	defer s.untrack(st)
	st.run()
}

func (s *sandbox) track(st *stream) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopped != "" || s.ctx.Err() != nil {
		return false
	}
	s.streams[st] = struct{}{}
	return true
}

func (s *sandbox) untrack(st *stream) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.streams, st)
}

// resetTCP closes c with a TCP RST.
func resetTCP(c *net.TCPConn) {
	_ = c.SetLinger(0)
	_ = c.Close()
}

func (s *sandbox) String() string {
	r := s.reg.Load()
	return fmt.Sprintf("%s/%s", r.Binding.Namespace, r.Binding.PodName)
}
