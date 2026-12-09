package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/net/ipv4"

	"github.com/boxeai/boxe/internal/dnsrelay"
	"github.com/boxeai/boxe/internal/h2conn"
	"github.com/boxeai/boxe/internal/spiffeid"
	"github.com/boxeai/boxe/internal/tlsconfig"
)

const (
	defaultDialTimeout     = 10 * time.Second
	defaultResponseTimeout = 10 * time.Second
	defaultDNSTimeout      = 5 * time.Second
	defaultTCPIdleTimeout  = 10 * time.Second
	defaultMaxDNSInFlight  = 64
	defaultMaxDNSTCPConns  = 16
	tokenRefreshInterval   = 5 * time.Second
	maxDNSResponseSize     = 65535
	defaultForwarderMark   = uint32(0x0b0e)
)

// runForwarder runs the in-Guest transparent TCP/DNS forwarder sidecar:
// installs VM-local nftables (inet boxe_guest), listens for redirected TCP
// and DNS, and serves /readyz on 127.0.0.1:15021.
func runForwarder(ctx context.Context, args []string, log *slog.Logger) error {
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		if args[0] == "run" {
			args = args[1:]
		} else {
			return usageError("usage: boxe forwarder [ready | flags]\n")
		}
	}
	fs := flag.NewFlagSet("forwarder", flag.ExitOnError)
	defaultTD := os.Getenv("BOXE_TRUST_DOMAIN")
	if defaultTD == "" {
		defaultTD = "boxe.local"
	}
	egressAddr := fs.String("egress-addr", os.Getenv("BOXE_EGRESS_ADDR"), "boxe-egress address (host:port, default $BOXE_EGRESS_ADDR)")
	trustDomain := fs.String("trust-domain", defaultTD, "SPIFFE trust domain")
	installNS := fs.String("namespace", "boxe-system", "install namespace of boxe-egress")
	tokenFile := fs.String("token-file", "/var/run/boxe-forwarder/token", "projected serviceAccountToken file (audience boxe-egress)")
	caFile := fs.String("ca-file", "/var/run/boxe-forwarder/ca.pem", "component identity CA trust bundle")
	tcpListen := fs.String("tcp-listen", ":15001", "local TCP redirect listen address")
	dnsListen := fs.String("dns-listen", ":15053", "local DNS (UDP+TCP) redirect listen address")
	healthListen := fs.String("health-listen", "127.0.0.1:15021", "loopback HTTP /readyz listen address")
	noNFT := fs.Bool("no-nft", false, "do not install nftables rules (for tests)")
	_ = fs.Parse(args)

	if *egressAddr == "" {
		return errors.New("--egress-addr (or BOXE_EGRESS_ADDR) is required")
	}
	f, err := newForwarder(forwarderConfig{
		EgressAddr:   *egressAddr,
		TrustDomain:  *trustDomain,
		InstallNS:    *installNS,
		TokenFile:    *tokenFile,
		CAFile:       *caFile,
		TCPListen:    *tcpListen,
		DNSListen:    *dnsListen,
		HealthListen: *healthListen,
		NoNFT:        *noNFT,
		Log:          log,
	})
	if err != nil {
		return err
	}
	return f.Run(ctx)
}

// runForwarderReady is the exec probe: exits 0 when /readyz returns 200.
func runForwarderReady(args []string) error {
	fs := flag.NewFlagSet("forwarder ready", flag.ExitOnError)
	addr := fs.String("addr", "127.0.0.1:15021", "forwarder health address")
	timeout := fs.Duration("timeout", 2*time.Second, "probe timeout")
	_ = fs.Parse(args)

	return probeReady(*addr, *timeout)
}

func probeReady(addr string, timeout time.Duration) error {
	c := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DialContext: (&net.Dialer{Timeout: timeout}).DialContext,
		},
	}
	resp, err := c.Get("http://" + addr + "/readyz")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("readyz returned status %d", resp.StatusCode)
	}
	return nil
}

// forwarderConfig configures a Forwarder.
type forwarderConfig struct {
	EgressAddr      string
	TrustDomain     string
	InstallNS       string
	TokenFile       string
	CAFile          string
	TCPListen       string
	DNSListen       string
	HealthListen    string
	NoNFT           bool
	Mark            uint32
	DialTimeout     time.Duration
	ResponseTimeout time.Duration
	DNSTimeout      time.Duration
	OriginalDst     func(*net.TCPConn) (netip.AddrPort, error)
	Dial            func(ctx context.Context, network, addr string) (net.Conn, error)
	Now             func() time.Time
	Log             *slog.Logger
}

// Forwarder redirects Guest TCP and DNS traffic over TLS 1.3 + HTTP/2 to
// boxe-egress.
type Forwarder struct {
	cfg       forwarderConfig
	gatewayID spiffeid.ID
	bundle    *tlsconfig.Bundle
	tokens    *tokenSource
	h2        *h2conn.Client

	mu      sync.Mutex
	conns   []*http.ClientConn
	dialing *dialCall

	ready atomic.Bool
}

type dialCall struct {
	done chan struct{}
	err  error
}

// newForwarder validates cfg and loads initial trust and token material.
func newForwarder(cfg forwarderConfig) (*Forwarder, error) {
	if cfg.EgressAddr == "" {
		return nil, errors.New("egress address is required")
	}
	if _, _, err := net.SplitHostPort(cfg.EgressAddr); err != nil {
		return nil, fmt.Errorf("egress address %q: %w", cfg.EgressAddr, err)
	}
	if cfg.TrustDomain == "" {
		cfg.TrustDomain = "boxe.local"
	}
	if err := spiffeid.ValidateTrustDomain(cfg.TrustDomain); err != nil {
		return nil, err
	}
	if cfg.InstallNS == "" {
		cfg.InstallNS = "boxe-system"
	}
	gwID, err := spiffeid.Component(cfg.TrustDomain, cfg.InstallNS, "boxe-egress")
	if err != nil {
		return nil, err
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = defaultDialTimeout
	}
	if cfg.ResponseTimeout <= 0 {
		cfg.ResponseTimeout = defaultResponseTimeout
	}
	if cfg.DNSTimeout <= 0 {
		cfg.DNSTimeout = defaultDNSTimeout
	}
	if cfg.OriginalDst == nil {
		cfg.OriginalDst = origDst
	}
	if !cfg.NoNFT && cfg.Mark == 0 {
		cfg.Mark = defaultForwarderMark
	}
	if cfg.Dial == nil {
		d := &net.Dialer{}
		if cfg.Mark != 0 {
			mark := cfg.Mark
			d.Control = func(_, _ string, c syscall.RawConn) error {
				return dialControl(mark, c)
			}
		}
		cfg.Dial = d.DialContext
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	bundle, err := tlsconfig.NewBundle(cfg.CAFile, 5*time.Second)
	if err != nil {
		return nil, fmt.Errorf("loading component trust bundle: %w", err)
	}
	tokens, err := newTokenSource(cfg.TokenFile, tokenRefreshInterval, cfg.Now, cfg.Log)
	if err != nil {
		return nil, fmt.Errorf("loading service account token: %w", err)
	}
	return &Forwarder{
		cfg:       cfg,
		gatewayID: gwID,
		bundle:    bundle,
		tokens:    tokens,
		h2: h2conn.NewClient(http.HTTP2Config{
			SendPingTimeout: 30 * time.Second,
			PingTimeout:     15 * time.Second,
		}),
	}, nil
}

// Run starts listeners, installs VM-local nftables (unless NoNFT), marks ready,
// and serves until ctx is cancelled.
func (f *Forwarder) Run(ctx context.Context) error {
	tcpLn, err := net.Listen("tcp4", f.cfg.TCPListen)
	if err != nil {
		return fmt.Errorf("listen TCP %s: %w", f.cfg.TCPListen, err)
	}
	defer tcpLn.Close()

	dnsUDP, err := net.ListenPacket("udp4", f.cfg.DNSListen)
	if err != nil {
		return fmt.Errorf("listen DNS UDP %s: %w", f.cfg.DNSListen, err)
	}
	defer dnsUDP.Close()

	dnsTCP, err := net.Listen("tcp4", f.cfg.DNSListen)
	if err != nil {
		return fmt.Errorf("listen DNS TCP %s: %w", f.cfg.DNSListen, err)
	}
	defer dnsTCP.Close()

	tcpPort := uint16(tcpLn.Addr().(*net.TCPAddr).Port)
	dnsPort := uint16(dnsTCP.Addr().(*net.TCPAddr).Port)

	if !f.cfg.NoNFT {
		if err := installNFT(tcpPort, dnsPort, f.cfg.Mark); err != nil {
			return fmt.Errorf("installing nftables table inet boxe_guest: %w", err)
		}
		f.cfg.Log.Info("installed nftables table inet boxe_guest", "tcp_port", tcpPort, "dns_port", dnsPort)
	}

	var healthSrv *http.Server
	if f.cfg.HealthListen != "" {
		hLn, err := net.Listen("tcp4", f.cfg.HealthListen)
		if err != nil {
			return fmt.Errorf("listen health %s: %w", f.cfg.HealthListen, err)
		}
		healthSrv = &http.Server{
			ReadHeaderTimeout: 5 * time.Second,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/readyz" {
					http.NotFound(w, r)
					return
				}
				if !f.ready.Load() {
					http.Error(w, "not ready", http.StatusServiceUnavailable)
					return
				}
				_, _ = w.Write([]byte("ok\n"))
			}),
		}
		go func() {
			if err := healthSrv.Serve(hLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
				f.cfg.Log.Error("health server", "err", err)
			}
		}()
	}

	f.ready.Store(true)
	f.cfg.Log.Info("boxe-forwarder ready",
		"egress", f.cfg.EgressAddr, "gateway_id", f.gatewayID.String(),
		"tcp_listen", tcpLn.Addr().String(), "dns_listen", dnsTCP.Addr().String())

	var wg sync.WaitGroup
	wg.Add(3)
	go func() { defer wg.Done(); f.serveTCP(ctx, tcpLn) }()
	go func() { defer wg.Done(); f.serveDNSUDP(ctx, dnsUDP) }()
	go func() { defer wg.Done(); f.serveDNSTCP(ctx, dnsTCP) }()

	<-ctx.Done()
	f.ready.Store(false)
	if healthSrv != nil {
		_ = healthSrv.Close()
	}
	_ = tcpLn.Close()
	_ = dnsUDP.Close()
	_ = dnsTCP.Close()
	f.closeConns()
	wg.Wait()
	return nil
}

func (f *Forwarder) closeConns() {
	f.mu.Lock()
	conns := f.conns
	f.conns = nil
	f.mu.Unlock()
	for _, cc := range conns {
		_ = cc.Close()
	}
}

// reserveConn returns a pooled HTTP/2 connection to boxe-egress with a stream
// reserved on it, dialing a new TLS 1.3 + ALPN h2 connection when needed.
func (f *Forwarder) reserveConn(ctx context.Context) (*http.ClientConn, error) {
	for range 3 {
		f.mu.Lock()
		kept := f.conns[:0]
		var got *http.ClientConn
		for _, cc := range f.conns {
			if cc.Err() != nil {
				continue
			}
			kept = append(kept, cc)
			if got == nil && cc.Reserve() == nil {
				got = cc
			}
		}
		f.conns = kept
		if got != nil {
			f.mu.Unlock()
			return got, nil
		}
		if d := f.dialing; d != nil {
			f.mu.Unlock()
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
		f.dialing = d
		f.mu.Unlock()

		cc, err := f.dial(ctx)
		f.mu.Lock()
		f.dialing = nil
		if err == nil {
			f.conns = append(f.conns, cc)
		}
		d.err = err
		close(d.done)
		f.mu.Unlock()
		if err != nil {
			return nil, err
		}
	}
	return nil, errors.New("no gateway connection with room for a stream")
}

func (f *Forwarder) dial(ctx context.Context) (*http.ClientConn, error) {
	dctx, cancel := context.WithTimeout(ctx, f.cfg.DialTimeout)
	defer cancel()

	host, _, err := net.SplitHostPort(f.cfg.EgressAddr)
	if err != nil {
		return nil, err
	}
	raw, err := f.cfg.Dial(dctx, "tcp", f.cfg.EgressAddr)
	if err != nil {
		return nil, fmt.Errorf("dialing boxe-egress %s: %w", f.cfg.EgressAddr, err)
	}
	tc := tls.Client(raw, &tls.Config{
		MinVersion: tls.VersionTLS13,
		MaxVersion: tls.VersionTLS13,
		NextProtos: []string{h2conn.ALPN},
		ServerName: host,
		// Verified by component CA + SPIFFE ID in VerifyConnection.
		InsecureSkipVerify: true, //nolint:gosec // verified in VerifyConnection
		VerifyConnection: func(cs tls.ConnectionState) error {
			roots := f.bundle.Roots()
			if roots == nil {
				return errors.New("no component trust bundle")
			}
			id, err := tlsconfig.Verify(cs.PeerCertificates, roots, x509.ExtKeyUsageServerAuth, f.cfg.Now())
			if err != nil {
				return err
			}
			if id != f.gatewayID {
				return fmt.Errorf("gateway presented %s, want %s", id, f.gatewayID)
			}
			return nil
		},
	})
	if err := tc.HandshakeContext(dctx); err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("boxe-egress TLS handshake: %w", err)
	}
	cc, err := f.h2.NewClientConn(tc)
	if err != nil {
		return nil, fmt.Errorf("boxe-egress h2: %w", err)
	}
	f.cfg.Log.Debug("connected to boxe-egress", "addr", f.cfg.EgressAddr, "local", raw.LocalAddr().String())
	return cc, nil
}

func (f *Forwarder) serveTCP(ctx context.Context, ln net.Listener) {
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		c, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
				return
			}
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			f.handleTCP(ctx, c.(*net.TCPConn))
		}()
	}
}

func (f *Forwarder) handleTCP(parent context.Context, guest *net.TCPConn) {
	orig, err := f.cfg.OriginalDst(guest)
	if err != nil || !orig.Addr().Is4() || orig.Port() == 0 || orig.Addr().IsLoopback() {
		f.cfg.Log.Debug("dropping TCP connection without valid original destination", "orig", orig, "err", err)
		resetTCP(guest)
		return
	}
	authority := orig.String()
	token, err := f.tokens.Token()
	if err != nil {
		f.cfg.Log.Warn("no service account token; resetting connection", "authority", authority, "err", err)
		resetTCP(guest)
		return
	}

	ctx, cancel := context.WithCancel(parent)
	defer cancel()

	cc, err := f.reserveConn(ctx)
	if err != nil {
		f.cfg.Log.Warn("boxe-egress unavailable; resetting connection", "authority", authority, "err", err)
		resetTCP(guest)
		return
	}

	pr, pw := io.Pipe()
	req := (&http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Host: authority},
		Host:   authority,
		Header: http.Header{
			"User-Agent":          {""},
			"Proxy-Authorization": {"Bearer " + token},
		},
		Body:          pr,
		ContentLength: -1,
		Proto:         "HTTP/2.0",
		ProtoMajor:    2,
	}).WithContext(ctx)

	var timedOut atomic.Bool
	timer := time.AfterFunc(f.cfg.ResponseTimeout, func() { timedOut.Store(true); cancel() })
	resp, err := cc.RoundTrip(req)
	timer.Stop()
	if err != nil {
		_ = pw.CloseWithError(err)
		if timedOut.Load() {
			err = fmt.Errorf("no CONNECT response within %s", f.cfg.ResponseTimeout)
		}
		f.cfg.Log.Debug("CONNECT failed", "authority", authority, "err", err)
		resetTCP(guest)
		return
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		_ = pw.CloseWithError(errors.New("refused"))
		f.cfg.Log.Debug("CONNECT refused", "authority", authority, "status", resp.StatusCode, "reason", resp.Header.Get("boxe-deny-reason"))
		resetTCP(guest)
		return
	}

	up := make(chan error, 1)
	go func() {
		_, err := io.Copy(pw, guest)
		if err != nil {
			_ = pw.CloseWithError(err)
			cancel()
		} else {
			_ = pw.Close()
		}
		up <- err
	}()

	_, err = io.Copy(guest, resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		cancel()
		resetTCP(guest)
		if uerr := <-up; uerr != nil {
			f.cfg.Log.Debug("CONNECT guest read ended after error", "authority", authority, "err", uerr)
		}
		return
	}
	_ = guest.CloseWrite()
	if uerr := <-up; uerr != nil {
		resetTCP(guest)
		return
	}
	_ = guest.Close()
}

func resetTCP(c *net.TCPConn) {
	_ = c.SetLinger(0)
	_ = c.Close()
}

func (f *Forwarder) serveDNSUDP(ctx context.Context, conn net.PacketConn) {
	pc := ipv4.NewPacketConn(conn)
	if err := pc.SetControlMessage(ipv4.FlagDst, true); err != nil {
		f.cfg.Log.Warn("UDP IP_PKTINFO unavailable; replies will use kernel source IP", "err", err)
	}
	sem := make(chan struct{}, defaultMaxDNSInFlight)
	buf := make([]byte, dnsrelay.MaxQuerySize+1)
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			return
		}
		n, cm, from, err := pc.ReadFrom(buf)
		if err != nil {
			<-sem
			if errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
				return
			}
			continue
		}
		msg := append([]byte(nil), buf[:n]...)
		var replySrc net.IP
		if cm != nil && cm.Dst != nil {
			replySrc = cm.Dst
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			out := f.forwardDNS(ctx, msg, "udp")
			if len(out) == 0 {
				return
			}
			var wcm *ipv4.ControlMessage
			if replySrc != nil {
				wcm = &ipv4.ControlMessage{Src: replySrc}
			}
			if _, err := pc.WriteTo(out, wcm, from); err != nil && ctx.Err() == nil {
				f.cfg.Log.Debug("DNS UDP reply write failed", "err", err)
			}
		}()
	}
}

func (f *Forwarder) serveDNSTCP(ctx context.Context, ln net.Listener) {
	sem := make(chan struct{}, defaultMaxDNSTCPConns)
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			return
		}
		c, err := ln.Accept()
		if err != nil {
			<-sem
			if errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
				return
			}
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			defer c.Close()
			f.handleDNSTCP(ctx, c)
		}()
	}
}

func (f *Forwarder) handleDNSTCP(ctx context.Context, c net.Conn) {
	var lenBuf [2]byte
	for {
		_ = c.SetReadDeadline(time.Now().Add(defaultTCPIdleTimeout))
		if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
			return
		}
		n := int(binary.BigEndian.Uint16(lenBuf[:]))
		if n == 0 {
			return
		}
		msg := make([]byte, n)
		_ = c.SetReadDeadline(time.Now().Add(defaultTCPIdleTimeout))
		if _, err := io.ReadFull(c, msg); err != nil {
			return
		}
		out := f.forwardDNS(ctx, msg, "tcp")
		if len(out) == 0 || len(out) > maxDNSResponseSize {
			return
		}
		frame := make([]byte, 2+len(out))
		binary.BigEndian.PutUint16(frame, uint16(len(out)))
		copy(frame[2:], out)
		_ = c.SetWriteDeadline(time.Now().Add(defaultTCPIdleTimeout))
		if _, err := c.Write(frame); err != nil {
			return
		}
	}
}

func (f *Forwarder) forwardDNS(parent context.Context, raw []byte, transport string) []byte {
	token, err := f.tokens.Token()
	if err != nil {
		f.cfg.Log.Warn("no service account token for DNS query", "err", err)
		return servfail(raw)
	}
	ctx, cancel := context.WithTimeout(parent, f.cfg.DNSTimeout)
	defer cancel()

	cc, err := f.reserveConn(ctx)
	if err != nil {
		f.cfg.Log.Debug("boxe-egress unavailable for DNS", "err", err)
		return servfail(raw)
	}
	req := (&http.Request{
		Method: http.MethodPost,
		URL:    &url.URL{Scheme: "https", Host: f.cfg.EgressAddr, Path: "/dns-query"},
		Host:   f.cfg.EgressAddr,
		Header: http.Header{
			"User-Agent":           {""},
			"Content-Type":         {"application/dns-message"},
			"Accept":               {"application/dns-message"},
			"Authorization":        {"Bearer " + token},
			"X-Boxe-DNS-Transport": {transport},
		},
		Body:          io.NopCloser(bytes.NewReader(raw)),
		ContentLength: int64(len(raw)),
		Proto:         "HTTP/2.0",
		ProtoMajor:    2,
	}).WithContext(ctx)

	resp, err := cc.RoundTrip(req)
	if err != nil {
		f.cfg.Log.Debug("DNS POST failed", "err", err)
		return servfail(raw)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxDNSResponseSize+1))
	if err != nil || len(body) > maxDNSResponseSize {
		return servfail(raw)
	}
	if resp.StatusCode == http.StatusNoContent {
		return nil
	}
	if resp.StatusCode != http.StatusOK || len(body) == 0 {
		f.cfg.Log.Debug("DNS POST rejected", "status", resp.StatusCode, "reason", resp.Header.Get("boxe-deny-reason"))
		return servfail(raw)
	}
	return body
}

// servfail synthesizes a minimal SERVFAIL DNS reply when raw looks like a
// query (at least a 12-byte header with QR=0).
func servfail(raw []byte) []byte {
	if len(raw) < 12 || raw[2]&0x80 != 0 {
		return nil
	}
	h := make([]byte, 12)
	copy(h[:2], raw[:2])
	h[2] = 0x80 | (raw[2] & 0x79) // QR=1, keep opcode and RD
	h[3] = 0x80 | 2               // RA=1, RCODE=SERVFAIL
	return h
}

// tokenSource caches the projected serviceAccountToken and refreshes it
// periodically so kubelet token rotations take effect without restarting.
type tokenSource struct {
	path            string
	refreshInterval time.Duration
	now             func() time.Time
	log             *slog.Logger

	mu        sync.Mutex
	lastCheck time.Time
	token     string
}

func newTokenSource(path string, refreshInterval time.Duration, now func() time.Time, log *slog.Logger) (*tokenSource, error) {
	ts := &tokenSource{path: path, refreshInterval: refreshInterval, now: now, log: log}
	if err := ts.reloadLocked(); err != nil {
		return nil, err
	}
	return ts, nil
}

func (t *tokenSource) Token() (string, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.now().Sub(t.lastCheck) >= t.refreshInterval {
		if err := t.reloadLocked(); err != nil {
			t.log.Warn("reloading service account token; keeping previous", "path", t.path, "err", err)
		}
	}
	if t.token == "" {
		return "", errors.New("service account token is empty")
	}
	return t.token, nil
}

func (t *tokenSource) reloadLocked() error {
	t.lastCheck = t.now()
	raw, err := os.ReadFile(t.path)
	if err != nil {
		return err
	}
	tok := strings.TrimSpace(string(raw))
	if tok == "" {
		return fmt.Errorf("token file %s is empty", t.path)
	}
	t.token = tok
	return nil
}
