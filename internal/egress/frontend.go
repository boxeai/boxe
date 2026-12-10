package egress

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"github.com/boxeai/boxe/internal/dnsrelay"
	"github.com/boxeai/boxe/internal/h2conn"
)

// Loopback headers sent by boxe-extproc (:8443) to Envoy (127.0.0.1:8444)
// over component mTLS after authenticating a CONNECT request.
const (
	HeaderIdentity   = "x-boxe-identity"
	HeaderSandbox    = "x-boxe-sandbox"
	HeaderPolicy     = "x-boxe-policy"
	HeaderDialedPort = "x-boxe-dialed-port"
	HeaderTunnelID   = "x-boxe-tunnel-id"
)

// Default DoS / concurrency limits on :8443.
const (
	DefaultMaxConnsPerIP        = 16
	DefaultMaxConnsPerPod       = 8
	DefaultMaxStreamsPerPod     = 100
	DefaultRequestsPerSecPod    = 200.0
	DefaultRequestsBurstPod     = 400
	DefaultDNSRequestsPerSecPod = 1000.0
	DefaultDNSRequestsBurstPod  = 3000
	DefaultHandshakeTimeout     = 10 * time.Second
	DefaultUpstreamDialTimeout  = 5 * time.Second
)

// FrontendConfig configures boxe-extproc's :8443 front-end listener.
type FrontendConfig struct {
	ListenAddr string
	// ServerTLS presents boxe-egress's component certificate (TLS 1.3 + ALPN h2,
	// no client certificate required because Sandboxes authenticate via bearer
	// tokens).
	ServerTLS *tls.Config
	// EnvoyAddr is loopback Envoy's egress listener (default 127.0.0.1:8444).
	EnvoyAddr string
	// EnvoyTLS is the mTLS client config presenting boxe-egress's component
	// cert and verifying Envoy's boxe-egress SPIFFE ID.
	EnvoyTLS *tls.Config

	Auth    *Authenticator
	Tables  *Tables
	DNS     *dnsrelay.Relay
	Events  *Events
	Tracker *StreamTracker
	Log     *slog.Logger

	TableWait         time.Duration
	HandshakeTimeout  time.Duration
	MaxConnsPerIP     int
	MaxConnsPerPod    int
	MaxStreamsPerPod  int
	RequestsPerSec    float64
	RequestsBurst     int
	DNSRequestsPerSec float64
	DNSRequestsBurst  int
}

// Frontend terminates TLS 1.3 + HTTP/2 from Sandbox boxe-forwarder sidecars on
// :8443, authenticates bearer tokens against live Kubernetes state, serves
// POST /dns-query in-process via dnsrelay, and forwards authenticated CONNECT
// streams over loopback mTLS to Envoy (127.0.0.1:8444).
type Frontend struct {
	cfg      FrontendConfig
	envoyH2  *h2conn.Client
	envoyTLS *tls.Config
	limiter  *frontendLimiter
	h2Server *h2conn.Server

	envoyMu    sync.Mutex
	envoyConns []*http.ClientConn
	envoyDial  *envoyDialCall
}

type envoyDialCall struct {
	done chan struct{}
	err  error
}

// NewFrontend constructs a Frontend.
func NewFrontend(cfg FrontendConfig) (*Frontend, error) {
	if cfg.ServerTLS == nil {
		return nil, errors.New("frontend: ServerTLS is required")
	}
	if cfg.EnvoyAddr == "" {
		cfg.EnvoyAddr = "127.0.0.1:8444"
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if cfg.TableWait <= 0 {
		cfg.TableWait = tableWait
	}
	if cfg.HandshakeTimeout <= 0 {
		cfg.HandshakeTimeout = DefaultHandshakeTimeout
	}
	if cfg.MaxConnsPerIP <= 0 {
		cfg.MaxConnsPerIP = DefaultMaxConnsPerIP
	}
	if cfg.MaxConnsPerPod <= 0 {
		cfg.MaxConnsPerPod = DefaultMaxConnsPerPod
	}
	if cfg.MaxStreamsPerPod <= 0 {
		cfg.MaxStreamsPerPod = DefaultMaxStreamsPerPod
	}
	if cfg.RequestsPerSec <= 0 {
		cfg.RequestsPerSec = DefaultRequestsPerSecPod
	}
	if cfg.RequestsBurst <= 0 {
		cfg.RequestsBurst = DefaultRequestsBurstPod
	}
	if cfg.DNSRequestsPerSec <= 0 {
		cfg.DNSRequestsPerSec = DefaultDNSRequestsPerSecPod
	}
	if cfg.DNSRequestsBurst <= 0 {
		cfg.DNSRequestsBurst = DefaultDNSRequestsBurstPod
	}
	var tlsCfg *tls.Config
	if cfg.EnvoyTLS != nil {
		tlsCfg = cfg.EnvoyTLS.Clone()
		tlsCfg.MinVersion = tls.VersionTLS13
		tlsCfg.MaxVersion = tls.VersionTLS13
		tlsCfg.NextProtos = []string{h2conn.ALPN}
	}
	return &Frontend{
		cfg:      cfg,
		envoyTLS: tlsCfg,
		envoyH2: h2conn.NewClient(http.HTTP2Config{
			SendPingTimeout: 30 * time.Second,
			PingTimeout:     15 * time.Second,
		}),
		limiter: newFrontendLimiter(cfg.MaxConnsPerIP, cfg.MaxConnsPerPod, cfg.MaxStreamsPerPod, cfg.RequestsPerSec, cfg.RequestsBurst, cfg.DNSRequestsPerSec, cfg.DNSRequestsBurst),
	}, nil
}

// Serve accepts TLS 1.3 + HTTP/2 connections on ln until ctx is cancelled.
func (f *Frontend) Serve(ctx context.Context, ln net.Listener) error {
	f.h2Server = h2conn.NewServer(h2conn.ServerConfig{
		Context:     ctx,
		Handler:     http.HandlerFunc(f.serveHTTP),
		IdleTimeout: 30 * time.Second,
		HTTP2: http.HTTP2Config{
			MaxConcurrentStreams: f.cfg.MaxStreamsPerPod + 64,
		},
	})
	defer func() {
		f.h2Server.Close()
		f.closeEnvoyConns()
	}()

	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	srvTLS := f.cfg.ServerTLS.Clone()
	srvTLS.MinVersion = tls.VersionTLS13
	srvTLS.MaxVersion = tls.VersionTLS13
	srvTLS.NextProtos = []string{h2conn.ALPN}

	for {
		raw, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
				return nil
			}
			continue
		}
		srcIP := remoteIP(raw.RemoteAddr())
		if !srcIP.IsValid() || !f.limiter.acquireIP(srcIP) {
			f.cfg.Log.Warn("pre-auth per-IP connection limit reached; closing", "remote", raw.RemoteAddr())
			_ = raw.Close()
			continue
		}
		go func(c net.Conn, ip netip.Addr) {
			defer f.limiter.releaseIP(ip)
			tc := tls.Server(c, srvTLS)
			hctx, cancel := context.WithTimeout(ctx, f.cfg.HandshakeTimeout)
			err := tc.HandshakeContext(hctx)
			cancel()
			if err != nil {
				_ = c.Close()
				return
			}
			f.h2Server.ServeConn(tc)
		}(raw, srcIP)
	}
}

func (f *Frontend) serveHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodConnect:
		f.handleConnect(w, r)
	case r.Method == http.MethodPost && r.URL.Path == "/dns-query":
		f.handleDNS(w, r)
	default:
		writeDeny(w, http.StatusMethodNotAllowed, ReasonConnectMalformed)
	}
}

func (f *Frontend) handleDNS(w http.ResponseWriter, r *http.Request) {
	srcIP := parseRemoteIP(r.RemoteAddr)
	as, ref := f.cfg.Auth.AuthenticateSandbox(r.Context(), r.Header.Get("Authorization"), srcIP)
	if ref != nil {
		f.cfg.Log.Info("DNS request refused", "reason", ref.Reason, "status", ref.Status, "detail", ref.Detail, "remote", r.RemoteAddr)
		writeDeny(w, ref.Status, ref.Reason)
		return
	}
	transport := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Boxe-DNS-Transport")))
	if transport != "tcp" {
		transport = "udp"
	}
	podUID := string(as.Binding.PodUID)
	if !f.limiter.allowDNSRate(podUID) {
		f.cfg.DNS.RecordRateLimited(as.Binding, transport)
		writeDeny(w, http.StatusTooManyRequests, ReasonRateLimited)
		return
	}
	releaseConn, ok := f.limiter.acquirePodConn(podUID, r.RemoteAddr)
	if !ok {
		f.cfg.DNS.RecordRateLimited(as.Binding, transport)
		writeDeny(w, http.StatusTooManyRequests, ReasonRateLimited)
		return
	}
	defer releaseConn()

	if f.cfg.DNS == nil {
		writeDeny(w, http.StatusServiceUnavailable, ReasonPolicyUnknown)
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, dnsrelay.MaxQuerySize+2))
	if err != nil {
		writeDeny(w, http.StatusBadRequest, ReasonRequestMalformed)
		return
	}
	ans := f.cfg.DNS.Handle(r.Context(), as.Binding, raw, transport)
	if len(ans) == 0 {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	w.Header().Set("Content-Type", "application/dns-message")
	w.Header().Set("Content-Length", strconv.Itoa(len(ans)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(ans)
}

func (f *Frontend) handleConnect(w http.ResponseWriter, r *http.Request) {
	srcIP := parseRemoteIP(r.RemoteAddr)
	tunnelID := newTunnelID()
	creq := ConnectRequest{
		Method:     r.Method,
		Protocol:   r.Header.Get(":protocol"),
		Authority:  r.Host,
		Path:       r.URL.Path,
		AuthHeader: r.Header.Get("Proxy-Authorization"),
		SourceIP:   srcIP,
		Now:        time.Now(),
	}
	acc, ref := f.cfg.Auth.Authenticate(r.Context(), creq)
	if ref != nil {
		f.emitConnectDeny(tunnelID, creq, ref)
		writeDeny(w, ref.Status, ref.Reason)
		return
	}

	podUID := string(acc.Binding.PodUID)
	if !f.limiter.allowRate(podUID) {
		ref = &Refusal{Status: http.StatusTooManyRequests, Reason: ReasonRateLimited, Sandbox: &acc.Sandbox}
		f.emitConnectDeny(tunnelID, creq, ref)
		writeDeny(w, ref.Status, ref.Reason)
		return
	}
	releaseConn, ok := f.limiter.acquirePodConn(podUID, r.RemoteAddr)
	if !ok {
		ref = &Refusal{Status: http.StatusTooManyRequests, Reason: ReasonRateLimited, Sandbox: &acc.Sandbox}
		f.emitConnectDeny(tunnelID, creq, ref)
		writeDeny(w, ref.Status, ref.Reason)
		return
	}
	defer releaseConn()

	releaseStream, ok := f.limiter.acquireStream(podUID)
	if !ok {
		ref = &Refusal{Status: http.StatusTooManyRequests, Reason: ReasonRateLimited, Sandbox: &acc.Sandbox}
		f.emitConnectDeny(tunnelID, creq, ref)
		writeDeny(w, ref.Status, ref.Reason)
		return
	}
	defer releaseStream()

	table := NewTable(acc.Policy)
	wctx, wcancel := context.WithTimeout(r.Context(), f.cfg.TableWait)
	err := f.cfg.Tables.Ensure(wctx, table, acc.Policy)
	wcancel()
	if err != nil {
		sbx := acc.Sandbox
		ref = &Refusal{Status: http.StatusServiceUnavailable, Reason: ReasonPolicyUnknown, Detail: err.Error(), Sandbox: &sbx}
		f.emitConnectDeny(tunnelID, creq, ref)
		writeDeny(w, ref.Status, ref.Reason)
		return
	}

	streamCtx, streamCancel := context.WithCancel(r.Context())
	defer streamCancel()
	if f.cfg.Tracker != nil {
		unreg := f.cfg.Tracker.Register(acc.Binding, acc.Policy, streamCancel)
		defer unreg()
	}

	cc, err := f.reserveEnvoyConn(streamCtx)
	if err != nil {
		sbx := acc.Sandbox
		ref = &Refusal{Status: http.StatusServiceUnavailable, Reason: ReasonExtprocUnavailable, Detail: err.Error(), Sandbox: &sbx}
		f.emitConnectDeny(tunnelID, creq, ref)
		writeDeny(w, ref.Status, ref.Reason)
		return
	}

	sbxJSON, _ := json.Marshal(acc.Sandbox)
	pr, pw := io.Pipe()
	upReq := (&http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Host: creq.Authority},
		Host:   creq.Authority,
		Header: http.Header{
			"User-Agent":     {""},
			HeaderIdentity:   {acc.Identity},
			HeaderSandbox:    {string(sbxJSON)},
			HeaderPolicy:     {table.Key},
			HeaderDialedPort: {portString(acc.Port)},
			HeaderTunnelID:   {tunnelID},
		},
		Body:          pr,
		ContentLength: -1,
		Proto:         "HTTP/2.0",
		ProtoMajor:    2,
	}).WithContext(streamCtx)

	upResp, err := cc.RoundTrip(upReq)
	if err != nil {
		_ = pw.CloseWithError(err)
		sbx := acc.Sandbox
		ref = &Refusal{Status: http.StatusServiceUnavailable, Reason: ReasonExtprocUnavailable, Detail: err.Error(), Sandbox: &sbx}
		f.emitConnectDeny(tunnelID, creq, ref)
		writeDeny(w, ref.Status, ref.Reason)
		return
	}
	defer upResp.Body.Close()
	if upResp.StatusCode != http.StatusOK {
		_ = pw.CloseWithError(errors.New("envoy refused CONNECT"))
		sbx := acc.Sandbox
		ref = &Refusal{Status: upResp.StatusCode, Reason: ReasonExtprocUnavailable, Detail: fmt.Sprintf("envoy status %d", upResp.StatusCode), Sandbox: &sbx}
		f.emitConnectDeny(tunnelID, creq, ref)
		writeDeny(w, ref.Status, ref.Reason)
		return
	}

	// Emit connect_accepted decision event.
	f.cfg.Log.Debug("CONNECT accepted", "tunnel_id", tunnelID, "spiffe_id", acc.Sandbox.SPIFFEID, "policy", table.Key)
	if f.cfg.Events != nil {
		ev := f.cfg.Events.newEvent(StageConnect, "allow", ReasonConnectAccepted)
		ev.TunnelID = tunnelID
		sbx := acc.Sandbox
		ev.Sandbox = &sbx
		ev.Destination = &EventDestination{Authority: guestName(creq.Authority), Port: int(acc.Port)}
		f.cfg.Events.Emit(ev)
	}

	w.WriteHeader(http.StatusOK)
	fl, _ := w.(http.Flusher)
	if fl != nil {
		fl.Flush()
	}

	// Close both sides when streamCtx cancels (e.g. policy narrowing) so
	// neither copy direction blocks waiting for peer bytes.
	stopClose := context.AfterFunc(streamCtx, func() {
		_ = pw.CloseWithError(context.Canceled)
		_ = upResp.Body.Close()
		_ = r.Body.Close()
	})
	defer stopClose()

	// Downstream -> Envoy.
	upDone := make(chan struct{})
	go func() {
		defer close(upDone)
		_, err := io.Copy(pw, r.Body)
		if err != nil {
			_ = pw.CloseWithError(err)
		} else {
			_ = pw.Close()
		}
	}()

	// Envoy -> Downstream (flushing each chunk so TLS handshakes and interactive
	// protocols never stall in http.ResponseWriter buffers).
	buf := make([]byte, 32*1024)
	for {
		n, rerr := upResp.Body.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				streamCancel()
				break
			}
			if fl != nil {
				fl.Flush()
			}
		}
		if rerr != nil {
			if !errors.Is(rerr, io.EOF) {
				streamCancel()
			}
			break
		}
	}
	if streamCtx.Err() != nil {
		// Policy narrowed or stream errored: abort the HTTP/2 stream with
		// RST_STREAM so boxe-forwarder immediately resets the Guest TCP socket.
		_ = r.Body.Close()
		<-upDone
		panic(http.ErrAbortHandler)
	}
	// Envoy closed its downstream side cleanly (e.g. HTTP 403 Connection: close
	// or boxe_blackhole immediate close). Close pw and return immediately so
	// HTTP/2 sends END_STREAM without deadlocking on clients waiting for EOF
	// before half-closing their write side.
	_ = pw.Close()
}

func (f *Frontend) closeEnvoyConns() {
	f.envoyMu.Lock()
	conns := f.envoyConns
	f.envoyConns = nil
	f.envoyMu.Unlock()
	for _, cc := range conns {
		_ = cc.Close()
	}
}

func (f *Frontend) reserveEnvoyConn(ctx context.Context) (*http.ClientConn, error) {
	for range 3 {
		f.envoyMu.Lock()
		kept := f.envoyConns[:0]
		var got *http.ClientConn
		for _, cc := range f.envoyConns {
			if cc.Err() != nil {
				continue
			}
			kept = append(kept, cc)
			if got == nil && cc.Reserve() == nil {
				got = cc
			}
		}
		f.envoyConns = kept
		if got != nil {
			f.envoyMu.Unlock()
			return got, nil
		}
		if d := f.envoyDial; d != nil {
			f.envoyMu.Unlock()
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
		d := &envoyDialCall{done: make(chan struct{})}
		f.envoyDial = d
		f.envoyMu.Unlock()

		cc, err := f.dialEnvoy(ctx)
		f.envoyMu.Lock()
		f.envoyDial = nil
		if err == nil {
			f.envoyConns = append(f.envoyConns, cc)
		}
		d.err = err
		close(d.done)
		f.envoyMu.Unlock()
		if err != nil {
			return nil, err
		}
	}
	return nil, errors.New("no loopback Envoy connection with room for a stream")
}

func (f *Frontend) dialEnvoy(ctx context.Context) (*http.ClientConn, error) {
	if f.envoyTLS == nil {
		return nil, errors.New("EnvoyTLS not configured")
	}
	dctx, cancel := context.WithTimeout(ctx, DefaultUpstreamDialTimeout)
	defer cancel()
	raw, err := (&net.Dialer{Timeout: DefaultUpstreamDialTimeout, KeepAlive: 30 * time.Second}).DialContext(dctx, "tcp", f.cfg.EnvoyAddr)
	if err != nil {
		return nil, fmt.Errorf("dialing loopback Envoy %s: %w", f.cfg.EnvoyAddr, err)
	}
	tc := tls.Client(raw, f.envoyTLS.Clone())
	if err := tc.HandshakeContext(dctx); err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("loopback Envoy TLS handshake: %w", err)
	}
	cc, err := f.envoyH2.NewClientConn(tc)
	if err != nil {
		return nil, fmt.Errorf("loopback Envoy h2: %w", err)
	}
	return cc, nil
}

func (f *Frontend) emitConnectDeny(tunnelID string, r ConnectRequest, ref *Refusal) {
	if f.cfg.Events != nil {
		ev := f.cfg.Events.newEvent(StageConnect, "deny", ref.Reason)
		ev.TunnelID = tunnelID
		ev.Peer, ev.Sandbox = ref.Peer, ref.Sandbox
		ev.Destination = &EventDestination{Authority: guestName(r.Authority)}
		if port, ok := parseAuthority(r.Authority); ok {
			ev.Destination.Port = int(port)
		}
		f.cfg.Events.Emit(ev)
	}
	f.cfg.Log.Info("CONNECT refused", "reason", ref.Reason, "status", ref.Status, "detail", ref.Detail, "tunnel_id", tunnelID,
		"method", r.Method, "authority", guestName(r.Authority))
}

func writeDeny(w http.ResponseWriter, status int, reason Reason) {
	w.Header().Set(DenyReasonHeader, string(reason))
	w.WriteHeader(status)
}

func newTunnelID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func remoteIP(addr net.Addr) netip.Addr {
	if ta, ok := addr.(*net.TCPAddr); ok {
		return ta.AddrPort().Addr().Unmap()
	}
	return parseRemoteIP(addr.String())
}

func parseRemoteIP(addr string) netip.Addr {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return netip.Addr{}
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}
	}
	return ip.Unmap()
}

// frontendLimiter enforces pre-auth per-IP connection limits and post-auth
// per-podUID concurrent connection, stream, and request rate limits.
type frontendLimiter struct {
	maxConnsPerIP    int
	maxConnsPerPod   int
	maxStreamsPerPod int
	rps              rate.Limit
	burst            int
	dnsRPS           rate.Limit
	dnsBurst         int

	mu      sync.Mutex
	ipConns map[netip.Addr]int
	pods    map[string]*podLimit
}

type podLimit struct {
	conns      map[string]int // remoteAddr -> active request count on that conn
	streams    int
	limiter    *rate.Limiter
	dnsLimiter *rate.Limiter
}

func newFrontendLimiter(maxIP, maxPodConns, maxPodStreams int, rps float64, burst int, dnsRPS float64, dnsBurst int) *frontendLimiter {
	return &frontendLimiter{
		maxConnsPerIP:    maxIP,
		maxConnsPerPod:   maxPodConns,
		maxStreamsPerPod: maxPodStreams,
		rps:              rate.Limit(rps),
		burst:            burst,
		dnsRPS:           rate.Limit(dnsRPS),
		dnsBurst:         dnsBurst,
		ipConns:          map[netip.Addr]int{},
		pods:             map[string]*podLimit{},
	}
}

func (l *frontendLimiter) acquireIP(ip netip.Addr) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.ipConns[ip] >= l.maxConnsPerIP {
		return false
	}
	l.ipConns[ip]++
	return true
}

func (l *frontendLimiter) releaseIP(ip netip.Addr) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if n := l.ipConns[ip]; n <= 1 {
		delete(l.ipConns, ip)
	} else {
		l.ipConns[ip] = n - 1
	}
}

func (l *frontendLimiter) podLocked(podUID string) *podLimit {
	p, ok := l.pods[podUID]
	if !ok {
		p = &podLimit{
			conns:      map[string]int{},
			limiter:    rate.NewLimiter(l.rps, l.burst),
			dnsLimiter: rate.NewLimiter(l.dnsRPS, l.dnsBurst),
		}
		l.pods[podUID] = p
	}
	return p
}

func (l *frontendLimiter) allowRate(podUID string) bool {
	l.mu.Lock()
	lim := l.podLocked(podUID).limiter
	l.mu.Unlock()
	return lim.Allow()
}

func (l *frontendLimiter) allowDNSRate(podUID string) bool {
	l.mu.Lock()
	lim := l.podLocked(podUID).dnsLimiter
	l.mu.Unlock()
	return lim.Allow()
}

func (l *frontendLimiter) acquirePodConn(podUID, remoteAddr string) (func(), bool) {
	l.mu.Lock()
	p := l.podLocked(podUID)
	if _, exists := p.conns[remoteAddr]; !exists && len(p.conns) >= l.maxConnsPerPod {
		l.mu.Unlock()
		return nil, false
	}
	p.conns[remoteAddr]++
	l.mu.Unlock()
	return func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		if p, ok := l.pods[podUID]; ok {
			if n := p.conns[remoteAddr]; n <= 1 {
				delete(p.conns, remoteAddr)
			} else {
				p.conns[remoteAddr] = n - 1
			}
		}
	}, true
}

func (l *frontendLimiter) acquireStream(podUID string) (func(), bool) {
	l.mu.Lock()
	p := l.podLocked(podUID)
	if p.streams >= l.maxStreamsPerPod {
		l.mu.Unlock()
		return nil, false
	}
	p.streams++
	l.mu.Unlock()
	return func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		if p, ok := l.pods[podUID]; ok {
			p.streams--
		}
	}, true
}
