package h2conn

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"testing"
	"time"
)

func cert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// pair returns a handshaken client and server TLS connection over loopback.
func pair(t *testing.T, alpn ...string) (client, server *tls.Conn) {
	t.Helper()
	if alpn == nil {
		alpn = []string{ALPN}
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	srvCfg := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert(t)}, NextProtos: alpn}
	ch := make(chan *tls.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			ch <- nil
			return
		}
		tc := tls.Server(c, srvCfg)
		if tc.Handshake() != nil {
			ch <- nil
			return
		}
		ch <- tc
	}()
	client, err = tls.Dial("tcp", ln.Addr().String(), &tls.Config{
		MinVersion: tls.VersionTLS13, NextProtos: alpn,
		InsecureSkipVerify: true, //nolint:gosec // a test pair
	})
	if err != nil {
		t.Fatal(err)
	}
	server = <-ch
	if server == nil {
		t.Fatal("server handshake failed")
	}
	t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
	return client, server
}

type ctxKey struct{}

func connect(cc *http.ClientConn, body io.Reader) (*http.Response, error) {
	return cc.RoundTrip(&http.Request{Method: http.MethodConnect, URL: &url.URL{Host: "x:1"}, Host: "x:1",
		Header: http.Header{"User-Agent": {""}}, Body: io.NopCloser(body), ContentLength: -1, Proto: "HTTP/2.0", ProtoMajor: 2})
}

func waitClosed(t *testing.T, cc *http.ClientConn, within time.Duration) {
	t.Helper()
	deadline := time.Now().Add(within)
	for cc.Err() == nil {
		if time.Now().After(deadline) {
			t.Fatalf("connection still open after %s", within)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestConnectEchoAndContext(t *testing.T) {
	c, s := pair(t)
	ctx := context.WithValue(context.Background(), ctxKey{}, "base")
	srv := NewServer(ServerConfig{Context: ctx, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect || r.TLS == nil || r.Context().Value(ctxKey{}) != "base" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		_, _ = io.Copy(w, r.Body)
	})})
	defer srv.Close()
	go srv.ServeConn(s)
	cc, err := NewClient(http.HTTP2Config{}).NewClientConnWait(c, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Close()
	pr, pw := io.Pipe()
	resp, err := connect(cc, pr)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	go func() { _, _ = io.WriteString(pw, "hello"); _ = pw.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil || string(b) != "hello" {
		t.Fatalf("echo %q, %v", b, err)
	}
}

func TestMaxConcurrentStreams(t *testing.T) {
	c, s := pair(t)
	release := make(chan struct{})
	srv := NewServer(ServerConfig{HTTP2: http.HTTP2Config{MaxConcurrentStreams: 1},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
			<-release
		})})
	defer srv.Close()
	go srv.ServeConn(s)
	cc, err := NewClient(http.HTTP2Config{}).NewClientConnWait(c, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Close()
	// The server's SETTINGS may follow its first bytes by a little.
	deadline := time.Now().Add(2 * time.Second)
	for cc.Available() != 1 {
		if time.Now().After(deadline) {
			t.Fatalf("available %d, want 1", cc.Available())
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := cc.Reserve(); err != nil {
		t.Fatal(err)
	}
	resp, err := connect(cc, http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if err := cc.Reserve(); err == nil {
		t.Fatal("reserved a second stream over the server's limit")
	}
	close(release)
}

func TestIdleTimeoutClosesConnection(t *testing.T) {
	c, s := pair(t)
	srv := NewServer(ServerConfig{IdleTimeout: 200 * time.Millisecond,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })})
	defer srv.Close()
	done := make(chan struct{})
	go func() { srv.ServeConn(s); close(done) }()
	cc, err := NewClient(http.HTTP2Config{}).NewClientConnWait(c, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Close()
	waitClosed(t, cc, 3*time.Second)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("ServeConn did not return after the connection closed")
	}
}

// A server that stops answering is found by the health ping and the
// connection closed.
func TestHealthPingClosesSilentConnection(t *testing.T) {
	c, _ := pair(t) // the server side never speaks
	cc, err := NewClient(http.HTTP2Config{SendPingTimeout: 200 * time.Millisecond, PingTimeout: 200 * time.Millisecond}).NewClientConn(c)
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Close()
	waitClosed(t, cc, 3*time.Second)
	if err := cc.Reserve(); err == nil {
		t.Fatal("reserved a stream on a closed connection")
	}
}

func TestPeerGoneClosesConnection(t *testing.T) {
	c, s := pair(t)
	srv := NewServer(ServerConfig{Handler: http.NotFoundHandler()})
	defer srv.Close()
	go srv.ServeConn(s)
	cc, err := NewClient(http.HTTP2Config{}).NewClientConnWait(c, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Close()
	_ = s.Close()
	waitClosed(t, cc, 2*time.Second)
}

func TestNotH2Refused(t *testing.T) {
	c, s := pair(t, "http/1.1")
	if _, err := NewClient(http.HTTP2Config{}).NewClientConn(c); err == nil {
		t.Fatal("client accepted a connection without h2")
	}
	srv := NewServer(ServerConfig{Handler: http.NotFoundHandler()})
	defer srv.Close()
	srv.ServeConn(s) // returns at once, closing s
	if _, err := s.Write([]byte("x")); err == nil {
		t.Fatal("server connection still open")
	}
}

func TestClosedServerClosesNewConnections(t *testing.T) {
	_, s := pair(t)
	srv := NewServer(ServerConfig{Handler: http.NotFoundHandler()})
	srv.Close()
	srv.ServeConn(s)
	if _, err := s.Write([]byte("x")); err == nil {
		t.Fatal("server connection still open")
	}
}

func TestClientRefusedByServerAlert(t *testing.T) {
	// A server that closes right after the handshake: the wait sees it.
	c, s := pair(t)
	_ = s.Close()
	if _, err := NewClient(http.HTTP2Config{}).NewClientConnWait(c, 2*time.Second); err == nil {
		t.Fatal("no error from a server that closed")
	}
}
