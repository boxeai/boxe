// Package h2conn runs net/http's HTTP/2 over TLS connections the caller has
// already dialed or accepted and handshaken itself, one connection at a
// time.
//
// The tunnel and ingress delivery make their own TLS connections: each
// gateway connection presents one Sandbox's certificate and verifies the
// gateway's SPIFFE ID, and each accepted connection is handshaken under a
// deadline with its failures counted. net/http's HTTP/2 has no call that takes
// such a connection, so Client hands it to http.Transport.NewClientConn
// through the dial context, and Server hands it to http.Server.Serve through
// a listener it feeds.
package h2conn

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"sync"
	"time"
)

// ALPN is HTTP/2's TLS protocol identifier.
const ALPN = "h2"

func h2Only() *http.Protocols {
	p := new(http.Protocols)
	p.SetHTTP2(true)
	return p
}

// Client makes HTTP/2 client connections over handshaken TLS connections.
// It keeps no pool: every connection is the caller's to use and close.
type Client struct {
	t *http.Transport
}

type preDialed struct{}

// NewClient returns a Client whose connections use conf (flow control,
// health pings, frame sizes). Responses are never decompressed.
func NewClient(conf http.HTTP2Config) *Client {
	c := conf
	return &Client{t: &http.Transport{
		Protocols:          h2Only(),
		HTTP2:              &c,
		DisableCompression: true,
		// Only ever the connection NewClientConn was given: never a dial
		// of its own, never a proxy.
		Proxy: nil,
		DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			tc, ok := ctx.Value(preDialed{}).(net.Conn)
			if !ok {
				return nil, errors.New("h2conn: no connection to wrap")
			}
			return tc, nil
		},
	}}
}

// NewClientConn starts an HTTP/2 client on tc, which must have negotiated
// ALPN h2. tc belongs to the returned connection from then on; on an error it
// is closed.
func (c *Client) NewClientConn(tc *tls.Conn) (*http.ClientConn, error) {
	return c.newClientConn(tc, tc)
}

func (c *Client) newClientConn(tc *tls.Conn, nc net.Conn) (*http.ClientConn, error) {
	if p := tc.ConnectionState().NegotiatedProtocol; p != ALPN {
		_ = tc.Close()
		return nil, fmt.Errorf("negotiated ALPN %q, want h2", p)
	}
	// The connection outlives this call: no deadline or cancellation here.
	ctx := context.WithValue(context.Background(), preDialed{}, nc)
	cc, err := c.t.NewClientConn(ctx, "https", tc.RemoteAddr().String())
	if err != nil {
		_ = tc.Close()
		return nil, err
	}
	return cc, nil
}

// NewClientConnWait is NewClientConn that then waits, up to timeout, for the
// server's first bytes (its SETTINGS). Under TLS 1.3 a server's refusal of
// the client certificate arrives only then, as an alert; this returns it as
// an error. A server that sends nothing within timeout is an error too.
func (c *Client) NewClientConnWait(tc *tls.Conn, timeout time.Duration) (*http.ClientConn, error) {
	fr := &firstRead{Conn: tc, done: make(chan error, 1)}
	cc, err := c.newClientConn(tc, fr)
	if err != nil {
		return nil, err
	}
	select {
	case err = <-fr.done:
	case <-time.After(timeout):
		err = fmt.Errorf("no response from the server within %s", timeout)
	}
	if err != nil {
		_ = cc.Close()
		return nil, err
	}
	return cc, nil
}

// firstRead reports the outcome of the first read on a TLS connection.
type firstRead struct {
	*tls.Conn
	once sync.Once
	done chan error
}

func (f *firstRead) Read(p []byte) (int, error) {
	n, err := f.Conn.Read(p)
	f.once.Do(func() {
		if n > 0 {
			f.done <- nil
		} else if err != nil {
			f.done <- err
		} else {
			f.done <- errors.New("empty read")
		}
	})
	return n, err
}

// Server serves HTTP/2 on handshaken TLS connections with net/http's server.
type Server struct {
	srv *http.Server
	ln  *connListener
}

// ServerConfig is a Server's configuration.
type ServerConfig struct {
	// Context is the base context of every request (default Background).
	Context context.Context
	Handler http.Handler
	// HTTP2 sets the streams per connection, flow control and frame sizes.
	HTTP2 http.HTTP2Config
	// IdleTimeout closes a connection with no open streams (0: never).
	IdleTimeout time.Duration
	// ErrorLog receives the server's own errors (default: the log
	// package's standard logger).
	ErrorLog *log.Logger
}

// NewServer starts a Server. It serves until Close.
func NewServer(cfg ServerConfig) *Server {
	ctx := cfg.Context
	if ctx == nil {
		ctx = context.Background()
	}
	conf := cfg.HTTP2
	s := &Server{
		srv: &http.Server{
			Handler:     cfg.Handler,
			Protocols:   h2Only(),
			HTTP2:       &conf,
			IdleTimeout: cfg.IdleTimeout,
			ErrorLog:    cfg.ErrorLog,
			BaseContext: func(net.Listener) context.Context { return ctx },
		},
		ln: &connListener{conns: make(chan net.Conn), closed: make(chan struct{})},
	}
	go func() { _ = s.srv.Serve(s.ln) }()
	return s
}

// ServeConn serves HTTP/2 on tc, which must have negotiated ALPN h2, and
// returns when the connection has ended. tc belongs to the Server: it is
// closed when serving ends, or at once if the Server is closed.
func (s *Server) ServeConn(tc *tls.Conn) {
	if tc.ConnectionState().NegotiatedProtocol != ALPN {
		_ = tc.Close()
		return
	}
	c := &servedConn{Conn: tc, done: make(chan struct{})}
	select {
	case s.ln.conns <- c:
	case <-s.ln.closed:
		_ = tc.Close()
		return
	}
	<-c.done
}

// Close stops accepting connections. Connections being served are left to
// end on their own (their streams finish or the idle timeout closes them).
func (s *Server) Close() { s.ln.close() }

// servedConn closes done when the server closes the connection.
type servedConn struct {
	*tls.Conn
	once sync.Once
	done chan struct{}
}

func (c *servedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { close(c.done) })
	return err
}

// connListener hands ServeConn's connections to http.Server.Serve.
type connListener struct {
	conns  chan net.Conn
	once   sync.Once
	closed chan struct{}
}

func (l *connListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *connListener) close() { l.once.Do(func() { close(l.closed) }) }

func (l *connListener) Close() error { l.close(); return nil }

func (l *connListener) Addr() net.Addr { return &net.TCPAddr{} }
