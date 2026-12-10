package terminator

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/boxeai/boxe/internal/h2conn"
)

const (
	terminatorDialTimeout    = 5 * time.Second
	terminatorConnectTimeout = 15 * time.Second
	terminatorDNSTimeout     = 5 * time.Second
	terminatorMaxUDPDNS      = 64
	terminatorMaxUDPPacket   = 4096
)

// Terminator terminates Guest CONNECT and DNS traffic on a VM's host netns and
// forwards it over component mTLS + node-bound runner SA token to boxe-egress.
type Terminator struct {
	opts     Options
	ln       net.Listener
	udpConn  net.PacketConn
	srv      *http.Server
	h2Client *h2conn.Client
	pool     h2conn.Pool
	ctx      context.Context
	cancel   context.CancelFunc

	closeOnce sync.Once
}

// Start opens listeners inside opts.NetNSPath (or current netns if empty) and
// starts forwarding Guest CONNECT and DNS traffic to opts.EgressAddr.
func Start(opts Options) (*Terminator, error) {
	if opts.EgressAddr == "" || opts.EgressTLS == nil || opts.Token == nil {
		return nil, errors.New("terminator requires EgressAddr, EgressTLS, and Token")
	}
	if opts.Identity.Namespace == "" || opts.Identity.SandboxName == "" || opts.Identity.SandboxUID == "" || opts.Identity.PodUID == "" {
		return nil, errors.New("terminator requires complete ChannelIdentity")
	}
	if opts.ListenAddr == "" {
		opts.ListenAddr = "10.200.0.1:8443"
	}
	if opts.Log == nil {
		opts.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}

	ln, pc, err := openListeners(opts.NetNSPath, opts.ListenAddr, opts.DNSAddr)
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithCancel(context.Background())
	tlsCfg := opts.EgressTLS.Clone()
	tlsCfg.MinVersion = tls.VersionTLS13
	tlsCfg.MaxVersion = tls.VersionTLS13
	tlsCfg.NextProtos = []string{h2conn.ALPN}

	t := &Terminator{
		opts:    opts,
		ln:      ln,
		udpConn: pc,
		h2Client: h2conn.NewClient(http.HTTP2Config{
			SendPingTimeout: 30 * time.Second,
			PingTimeout:     15 * time.Second,
		}),
		ctx:    ctx,
		cancel: cancel,
	}
	t.pool.Dial = func(dctx context.Context) (*http.ClientConn, error) {
		dialCtx, dcancel := context.WithTimeout(dctx, terminatorDialTimeout)
		defer dcancel()
		d := net.Dialer{Timeout: terminatorDialTimeout, KeepAlive: 30 * time.Second}
		raw, derr := d.DialContext(dialCtx, "tcp", opts.EgressAddr)
		if derr != nil {
			return nil, derr
		}
		tc := tls.Client(raw, tlsCfg)
		if herr := tc.HandshakeContext(dialCtx); herr != nil {
			_ = raw.Close()
			return nil, herr
		}
		cc, cerr := t.h2Client.NewClientConn(tc)
		if cerr != nil {
			_ = tc.Close()
			return nil, cerr
		}
		return cc, nil
	}

	var protos http.Protocols
	protos.SetUnencryptedHTTP2(true)
	t.srv = &http.Server{
		Handler:           http.HandlerFunc(t.serveHTTP),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		Protocols:         &protos,
		HTTP2: &http.HTTP2Config{
			MaxConcurrentStreams: 256,
		},
	}
	go func() { _ = t.srv.Serve(ln) }()
	if pc != nil {
		go t.serveUDPDNS()
	}
	return t, nil
}

// Addr returns the bound TCP listener address.
func (t *Terminator) Addr() net.Addr {
	if t == nil || t.ln == nil {
		return nil
	}
	return t.ln.Addr()
}

// UDPAddr returns the bound UDP DNS listener address, if any.
func (t *Terminator) UDPAddr() net.Addr {
	if t == nil || t.udpConn == nil {
		return nil
	}
	return t.udpConn.LocalAddr()
}

// Close immediately closes all listeners and cancels every open upstream stream
// for this VM (used on pause, deletion, or shutdown).
func (t *Terminator) Close() {
	if t == nil {
		return
	}
	t.closeOnce.Do(func() {
		t.cancel()
		if t.srv != nil {
			_ = t.srv.Close()
		}
		if t.ln != nil {
			_ = t.ln.Close()
		}
		if t.udpConn != nil {
			_ = t.udpConn.Close()
		}
		t.pool.Close()
	})
}

func openListenersLocal(tcpAddr, udpAddr string) (net.Listener, net.PacketConn, error) {
	ln, err := net.Listen("tcp", tcpAddr)
	if err != nil {
		return nil, nil, fmt.Errorf("listen tcp %s: %w", tcpAddr, err)
	}
	var pc net.PacketConn
	if udpAddr != "" {
		pc, err = net.ListenPacket("udp", udpAddr)
		if err != nil {
			_ = ln.Close()
			return nil, nil, fmt.Errorf("listen udp %s: %w", udpAddr, err)
		}
	}
	return ln, pc, nil
}

func (t *Terminator) stampIdentityHeaders(h http.Header) {
	// Strip every Guest-supplied X-Boxe-* or Authorization header before stamping.
	for k := range h {
		lk := strings.ToLower(k)
		if strings.HasPrefix(lk, "x-boxe-") || lk == "authorization" || lk == "proxy-authorization" {
			h.Del(k)
		}
	}
	h.Set(HeaderRunnerNamespace, t.opts.Identity.Namespace)
	h.Set(HeaderRunnerSandbox, t.opts.Identity.SandboxName)
	h.Set(HeaderRunnerSandboxUID, t.opts.Identity.SandboxUID)
	h.Set(HeaderRunnerPodUID, t.opts.Identity.PodUID)
	if t.opts.Identity.InstanceUID != "" {
		h.Set(HeaderRunnerInstanceUID, t.opts.Identity.InstanceUID)
	}
}

func (t *Terminator) serveHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodConnect:
		t.handleConnect(w, r)
	case r.Method == http.MethodPost && r.URL.Path == "/dns-query":
		t.handleDNSQuery(w, r)
	default:
		http.Error(w, "denied", http.StatusMethodNotAllowed)
	}
}

func (t *Terminator) handleConnect(w http.ResponseWriter, r *http.Request) {
	tok, err := t.opts.Token()
	if err != nil || tok == "" {
		http.Error(w, "runner token unavailable", http.StatusServiceUnavailable)
		return
	}

	reqCtx, cancel := context.WithCancel(t.ctx)
	defer cancel()
	go func() {
		<-r.Context().Done()
		cancel()
	}()

	pr, pw := io.Pipe()
	upReq, err := http.NewRequestWithContext(reqCtx, http.MethodConnect, "https://"+r.Host, pr)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	upReq.Host = r.Host
	t.stampIdentityHeaders(upReq.Header)
	upReq.Header.Set("Proxy-Authorization", "Bearer "+tok)

	// Bound reserve + CONNECT handshake wait without capping the tunnel lifetime.
	rtTimer := time.AfterFunc(terminatorConnectTimeout, cancel)
	cc, err := t.pool.Reserve(reqCtx)
	if err != nil {
		rtTimer.Stop()
		_ = pr.Close()
		_ = pw.Close()
		http.Error(w, "egress dial failed", http.StatusBadGateway)
		return
	}
	upResp, err := cc.RoundTrip(upReq)
	rtTimer.Stop()
	if err != nil {
		_ = pr.Close()
		_ = pw.Close()
		http.Error(w, "egress dial failed", http.StatusBadGateway)
		return
	}
	defer func() { _ = upResp.Body.Close() }()

	if upResp.StatusCode != http.StatusOK {
		_ = pr.Close()
		_ = pw.Close()
		w.WriteHeader(upResp.StatusCode)
		_, _ = io.Copy(w, io.LimitReader(upResp.Body, 4096))
		return
	}

	w.WriteHeader(http.StatusOK)
	fl, _ := w.(http.Flusher)
	if fl != nil {
		fl.Flush()
	}

	stopClose := context.AfterFunc(reqCtx, func() {
		_ = pw.CloseWithError(context.Canceled)
		_ = upResp.Body.Close()
		_ = r.Body.Close()
	})
	defer func() {
		cancel()
		stopClose()
	}()

	upDone := make(chan struct{})
	go func() {
		defer close(upDone)
		if _, cerr := io.Copy(pw, r.Body); cerr != nil {
			_ = pw.CloseWithError(cerr)
		} else {
			_ = pw.Close()
		}
	}()

	buf := make([]byte, 32*1024)
	for {
		n, rerr := upResp.Body.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				cancel()
				break
			}
			if fl != nil {
				fl.Flush()
			}
		}
		if rerr != nil {
			if !errors.Is(rerr, io.EOF) {
				cancel()
			}
			break
		}
	}
	if reqCtx.Err() != nil {
		_ = r.Body.Close()
		<-upDone
		panic(http.ErrAbortHandler)
	}
	_ = pw.Close()
	_ = r.Body.Close()
	<-upDone
}

func (t *Terminator) handleDNSQuery(w http.ResponseWriter, r *http.Request) {
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(terminatorDNSTimeout))
	body, err := io.ReadAll(io.LimitReader(r.Body, 64*1024))
	_ = rc.SetReadDeadline(time.Time{})
	if err != nil {
		http.Error(w, "read dns query", http.StatusBadRequest)
		return
	}
	transport := r.Header.Get("X-Boxe-DNS-Transport")
	if transport != "tcp" {
		transport = "udp"
	}
	dnsCtx, cancel := context.WithTimeout(r.Context(), terminatorDNSTimeout)
	defer cancel()
	status, respBody, err := t.forwardDNS(dnsCtx, body, transport)
	if err != nil {
		http.Error(w, "dns forward failed", http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", "application/dns-message")
	w.WriteHeader(status)
	_, _ = w.Write(respBody)
}

func (t *Terminator) serveUDPDNS() {
	sem := make(chan struct{}, terminatorMaxUDPDNS)
	// +1 byte detects truncated datagrams exceeding terminatorMaxUDPPacket.
	buf := make([]byte, terminatorMaxUDPPacket+1)
	for {
		n, addr, err := t.udpConn.ReadFrom(buf)
		if err != nil {
			return
		}
		if n == 0 || n > terminatorMaxUDPPacket {
			continue
		}
		select {
		case sem <- struct{}{}:
		default:
			// Drop under flood to protect host boxe-runner memory/CPU.
			continue
		}
		pkt := append([]byte(nil), buf[:n]...)
		go func(q []byte, dst net.Addr) {
			defer func() { <-sem }()
			ctx, cancel := context.WithTimeout(t.ctx, terminatorDNSTimeout)
			defer cancel()
			status, resp, err := t.forwardDNS(ctx, q, "udp")
			if err == nil && status == http.StatusOK && len(resp) > 0 {
				_, _ = t.udpConn.WriteTo(resp, dst)
			}
		}(pkt, addr)
	}
}

func (t *Terminator) forwardDNS(ctx context.Context, query []byte, transport string) (int, []byte, error) {
	tok, err := t.opts.Token()
	if err != nil || tok == "" {
		return http.StatusServiceUnavailable, nil, errors.New("runner token unavailable")
	}
	upReq, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://boxe-egress/dns-query", bytes.NewReader(query))
	if err != nil {
		return 0, nil, err
	}
	upReq.Header.Set("Content-Type", "application/dns-message")
	t.stampIdentityHeaders(upReq.Header)
	upReq.Header.Set("Authorization", "Bearer "+tok)
	upReq.Header.Set("X-Boxe-DNS-Transport", transport)

	cc, err := t.pool.Reserve(ctx)
	if err != nil {
		return 0, nil, err
	}
	resp, err := cc.RoundTrip(upReq)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	return resp.StatusCode, b, err
}
