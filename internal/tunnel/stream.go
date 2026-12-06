package tunnel

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/http2"

	"github.com/samueltorres/boxe/internal/tlsconfig"
)

// gwConn is one HTTP/2 connection to the gateway, made with one credential
// of one registration. active counts the streams on it (under sandbox.mu).
type gwConn struct {
	cred   *credential
	cc     *http2.ClientConn
	active int
}

// dialCall is a gateway connection being made; Guest connections arriving
// meanwhile wait for it rather than each dialing their own.
type dialCall struct {
	cred *credential
	done chan struct{}
	err  error
}

// errStopped: the registration's egress stopped while a tunnel was set up.
var errStopped = errors.New("egress stopped for this Sandbox")

// conn returns a gateway connection made with cred with a stream reserved on
// it, dialing one if none has room. Connections of another credential, or
// that the server is closing, are never used.
func (s *sandbox) conn(ctx context.Context, cred *credential) (*gwConn, error) {
	for range 3 {
		s.mu.Lock()
		if s.stopped != "" || s.cred != cred {
			s.mu.Unlock()
			return nil, errStopped
		}
		kept := s.conns[:0]
		var got *gwConn
		for _, g := range s.conns {
			if st := g.cc.State(); st.Closed {
				continue
			}
			kept = append(kept, g)
			if got == nil && g.cred == cred && g.cc.ReserveNewRequest() {
				got = g
			}
		}
		s.conns = kept
		if got != nil {
			got.active++
			s.mu.Unlock()
			return got, nil
		}
		if d := s.dialing; d != nil && d.cred == cred {
			s.mu.Unlock()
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
		d := &dialCall{cred: cred, done: make(chan struct{})}
		s.dialing = d
		s.mu.Unlock()

		g, err := s.dial(ctx, cred)
		s.mu.Lock()
		s.dialing = nil
		if err == nil && (s.stopped != "" || s.cred != cred) {
			_ = g.cc.Close()
			err = errStopped
		}
		if err == nil {
			s.conns = append(s.conns, g)
		}
		d.err = err
		close(d.done)
		s.mu.Unlock()
		if err != nil {
			return nil, err
		}
	}
	return nil, errors.New("no gateway connection with room for a stream")
}

// release ends a stream on g. A connection of a replaced credential closes
// with its last stream.
func (s *sandbox) release(g *gwConn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g.active--
	if g.active == 0 && g.cred != s.cred {
		_ = g.cc.Close()
		for i, c := range s.conns {
			if c == g {
				s.conns = append(s.conns[:i], s.conns[i+1:]...)
				break
			}
		}
	}
}

// dial makes a TLS 1.3 connection to the gateway presenting cred, offering
// only h2, verifying the gateway's component certificate and SPIFFE ID, and
// starts an HTTP/2 client on it.
func (s *sandbox) dial(ctx context.Context, cred *credential) (*gwConn, error) {
	cfg := s.t.cfg
	ctx, cancel := context.WithTimeout(ctx, cfg.DialTimeout)
	defer cancel()
	host, _, err := net.SplitHostPort(cfg.Gateway)
	if err != nil {
		return nil, err
	}
	raw, err := cfg.Dial(ctx, "tcp", cfg.Gateway)
	if err != nil {
		return nil, fmt.Errorf("dialing the gateway: %w", err)
	}
	tc := tls.Client(raw, &tls.Config{
		MinVersion: tls.VersionTLS13,
		MaxVersion: tls.VersionTLS13,
		NextProtos: []string{http2.NextProtoTLS},
		ServerName: host,
		// The gateway is authenticated by SPIFFE ID in VerifyConnection;
		// component certificates carry no DNS name.
		InsecureSkipVerify: true, //nolint:gosec // verified in VerifyConnection
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return &cred.cert, nil
		},
		VerifyConnection: func(cs tls.ConnectionState) error {
			var roots *x509.CertPool
			if cfg.GatewayRoots != nil {
				roots = cfg.GatewayRoots()
			}
			if roots == nil {
				return errors.New("no component trust bundle")
			}
			id, err := tlsconfig.Verify(cs.PeerCertificates, roots, x509.ExtKeyUsageServerAuth, s.t.now())
			if err != nil {
				return err
			}
			if id != cfg.GatewayID {
				return fmt.Errorf("gateway presented %s, want %s", id, cfg.GatewayID)
			}
			return nil
		},
	})
	if err := tc.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("gateway TLS handshake: %w", err)
	}
	if p := tc.ConnectionState().NegotiatedProtocol; p != http2.NextProtoTLS {
		_ = tc.Close()
		return nil, fmt.Errorf("gateway negotiated ALPN %q, want h2", p)
	}
	cc, err := s.t.h2.NewClientConn(tc)
	if err != nil {
		_ = tc.Close()
		return nil, err
	}
	s.log.Info("gateway connection open", "serial", cred.serial, "gateway", cfg.Gateway, "local", raw.LocalAddr().String())
	return &gwConn{cred: cred, cc: cc}, nil
}

// stream is one Guest connection and its CONNECT stream.
type stream struct {
	s         *sandbox
	guest     *net.TCPConn
	authority string
	cred      *credential
	// opened is when the Guest connection was accepted (the narrowing window).
	opened time.Time

	ctx    context.Context
	cancel context.CancelFunc
	once   sync.Once
}

// reset resets the Guest connection and, if the stream is open, the stream
// (RST_STREAM CANCEL).
func (st *stream) reset() {
	st.once.Do(func() {
		st.cancel()
		resetTCP(st.guest)
	})
}

// refused logs a tunnel that ended before carrying bytes and resets the
// Guest connection.
func (st *stream) refused(msg string, args ...any) {
	st.s.log.Warn(msg, append([]any{"authority", st.authority, "serial", st.cred.serial}, args...)...)
	st.reset()
}

func (st *stream) run() {
	ctx, cancel := st.ctx, st.cancel
	defer cancel()

	g, err := st.s.conn(ctx, st.cred)
	if err != nil {
		st.refused("tunnel: gateway unavailable; Guest connection reset", "err", err)
		return
	}
	defer st.s.release(g)

	pr, pw := io.Pipe()
	req := (&http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Host: st.authority},
		Host:   st.authority,
		// No headers at all: an empty User-Agent suppresses the default.
		Header:        http.Header{"User-Agent": {""}},
		Body:          pr,
		ContentLength: -1,
		Proto:         "HTTP/2.0", ProtoMajor: 2,
	}).WithContext(ctx)
	var timedOut atomic.Bool
	timer := time.AfterFunc(st.s.t.cfg.ResponseTimeout, func() { timedOut.Store(true); cancel() })
	resp, err := g.cc.RoundTrip(req)
	timer.Stop()
	if err != nil {
		_ = pw.CloseWithError(err)
		if timedOut.Load() {
			err = fmt.Errorf("no CONNECT response within %s", st.s.t.cfg.ResponseTimeout)
		}
		st.refused("tunnel: CONNECT failed; Guest connection reset", "err", err)
		return
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		_ = pw.CloseWithError(errors.New("refused"))
		st.refused("tunnel: gateway refused the CONNECT; Guest connection reset",
			"status", resp.StatusCode, "reason", resp.Header.Get("boxe-deny-reason"))
		return
	}

	// Guest to gateway: the Guest's FIN ends the stream (END_STREAM); a
	// Guest reset or read error resets it (RST_STREAM CANCEL).
	up := make(chan error, 1)
	go func() {
		_, err := io.Copy(pw, st.guest)
		if err != nil {
			_ = pw.CloseWithError(err)
			cancel()
		} else {
			_ = pw.Close()
		}
		up <- err
	}()
	// Gateway to Guest: END_STREAM becomes a half-close; RST_STREAM, a
	// dropped connection or anything else becomes a reset.
	_, err = io.Copy(st.guest, resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		st.reset()
		<-up //nolint:errcheck // the stream is already reset; only wait for the Guest-to-gateway copy to end
		return
	}
	_ = st.guest.CloseWrite()
	if uerr := <-up; uerr != nil {
		st.reset()
		return
	}
	_ = st.guest.Close()
}
