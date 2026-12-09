package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/boxeai/boxe/internal/h2conn"
)

func makeTestPKI(t *testing.T, spiffeURI string) (caPEM []byte, serverCert tls.Certificate) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-component-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	caPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(spiffeURI)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		URIs:                  []*url.URL{u},
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leafCert, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	return caPEM, tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: leafKey, Leaf: leafCert}
}

func startMockGateway(t *testing.T, cert tls.Certificate, handler http.Handler) (string, *atomic.Int32) {
	t.Helper()
	var conns atomic.Int32
	h2s := h2conn.NewServer(h2conn.ServerConfig{Handler: handler})
	t.Cleanup(h2s.Close)

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	tlsCfg := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		NextProtos:   []string{h2conn.ALPN},
		Certificates: []tls.Certificate{cert},
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			conns.Add(1)
			go func() {
				tc := tls.Server(c, tlsCfg)
				if err := tc.Handshake(); err != nil {
					_ = c.Close()
					return
				}
				h2s.ServeConn(tc)
			}()
		}
	}()
	return ln.Addr().String(), &conns
}

func buildDNSQuery(t *testing.T, id uint16, name string) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, RecursionDesired: true})
	if err := b.StartQuestions(); err != nil {
		t.Fatal(err)
	}
	if err := b.Question(dnsmessage.Question{
		Name:  dnsmessage.MustNewName(name),
		Type:  dnsmessage.TypeA,
		Class: dnsmessage.ClassINET,
	}); err != nil {
		t.Fatal(err)
	}
	out, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestForwarderMultiplexesTCPAndDNS(t *testing.T) {
	caPEM, cert := makeTestPKI(t, "spiffe://boxe.local/ns/boxe-system/sa/boxe-egress")
	dir := t.TempDir()
	caFile := filepath.Join(dir, "ca.pem")
	tokFile := filepath.Join(dir, "token")
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tokFile, []byte("tok-v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var gotConnectAuth, gotDNSAuth, gotDNSTransport atomic.Value
	gwAddr, connCount := startMockGateway(t, cert, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodConnect:
			gotConnectAuth.Store(r.Header.Get("Proxy-Authorization"))
			if r.Host != "198.51.100.10:443" {
				http.Error(w, "bad authority", http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusOK)
			if fl, ok := w.(http.Flusher); ok {
				fl.Flush()
			}
			// Echo stream back.
			buf := make([]byte, 1024)
			for {
				n, err := r.Body.Read(buf)
				if n > 0 {
					_, _ = w.Write(buf[:n])
					if fl, ok := w.(http.Flusher); ok {
						fl.Flush()
					}
				}
				if err != nil {
					return
				}
			}
		case r.Method == http.MethodPost && r.URL.Path == "/dns-query":
			gotDNSAuth.Store(r.Header.Get("Authorization"))
			gotDNSTransport.Store(r.Header.Get("X-Boxe-DNS-Transport"))
			body, _ := io.ReadAll(r.Body)
			if len(body) < 12 {
				http.Error(w, "short", http.StatusBadRequest)
				return
			}
			// Return a minimal NOERROR response echoing ID.
			reply := make([]byte, 12)
			copy(reply[:2], body[:2])
			reply[2] = 0x81
			reply[3] = 0x80
			w.Header().Set("Content-Type", "application/dns-message")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(reply)
		default:
			http.NotFound(w, r)
		}
	}))

	// Find free ports for TCP, DNS, and health.
	freePort := func() int {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		p := l.Addr().(*net.TCPAddr).Port
		_ = l.Close()
		return p
	}
	tcpAddr := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(freePort())).String()
	dnsAddr := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(freePort())).String()
	healthAddr := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(freePort())).String()

	var nowUnix atomic.Int64
	nowUnix.Store(time.Now().Unix())
	f, err := newForwarder(forwarderConfig{
		EgressAddr:   gwAddr,
		TrustDomain:  "boxe.local",
		InstallNS:    "boxe-system",
		TokenFile:    tokFile,
		CAFile:       caFile,
		TCPListen:    tcpAddr,
		DNSListen:    dnsAddr,
		HealthListen: healthAddr,
		NoNFT:        true,
		Mark:         0,
		Now:          func() time.Time { return time.Unix(nowUnix.Load(), 0) },
		OriginalDst: func(*net.TCPConn) (netip.AddrPort, error) {
			return netip.MustParseAddrPort("198.51.100.10:443"), nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- f.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("forwarder Run: %v", err)
		}
	})

	// Wait for /readyz via `boxe forwarder ready --addr=...`.
	deadline := time.Now().Add(5 * time.Second)
	for {
		var out, errBuf bytes.Buffer
		if code := runMain(context.Background(), []string{"forwarder", "ready", "--addr=" + healthAddr}, &out, &errBuf); code == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("forwarder never became ready")
		}
		time.Sleep(20 * time.Millisecond)
	}

	// 1. TCP CONNECT echo.
	c, err := net.Dial("tcp4", tcpAddr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write([]byte("hello-boxe")); err != nil {
		t.Fatal(err)
	}
	_ = c.(*net.TCPConn).CloseWrite()
	got, err := io.ReadAll(c)
	_ = c.Close()
	if err != nil || string(got) != "hello-boxe" {
		t.Fatalf("TCP echo got %q err=%v", got, err)
	}
	if gotConnectAuth.Load() != "Bearer tok-v1" {
		t.Fatalf("CONNECT auth = %v, want Bearer tok-v1", gotConnectAuth.Load())
	}

	// 2. Rotate token file and advance clock past refresh interval.
	if err := os.WriteFile(tokFile, []byte("tok-v2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	nowUnix.Add(10)

	// 3. UDP DNS query.
	uc, err := net.Dial("udp4", dnsAddr)
	if err != nil {
		t.Fatal(err)
	}
	q := buildDNSQuery(t, 0x1234, "example.com.")
	if _, err := uc.Write(q); err != nil {
		t.Fatal(err)
	}
	_ = uc.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 512)
	n, err := uc.Read(buf)
	_ = uc.Close()
	if err != nil || n < 12 || binary.BigEndian.Uint16(buf[:2]) != 0x1234 {
		t.Fatalf("UDP DNS reply n=%d err=%v", n, err)
	}
	if gotDNSAuth.Load() != "Bearer tok-v2" {
		t.Fatalf("DNS auth after rotation = %v, want Bearer tok-v2", gotDNSAuth.Load())
	}
	if gotDNSTransport.Load() != "udp" {
		t.Fatalf("DNS transport = %v, want udp", gotDNSTransport.Load())
	}

	// 4. TCP DNS query.
	tc, err := net.Dial("tcp4", dnsAddr)
	if err != nil {
		t.Fatal(err)
	}
	qTCP := buildDNSQuery(t, 0x5678, "example.org.")
	frame := make([]byte, 2+len(qTCP))
	binary.BigEndian.PutUint16(frame, uint16(len(qTCP)))
	copy(frame[2:], qTCP)
	if _, err := tc.Write(frame); err != nil {
		t.Fatal(err)
	}
	_ = tc.SetReadDeadline(time.Now().Add(3 * time.Second))
	var lbuf [2]byte
	if _, err := io.ReadFull(tc, lbuf[:]); err != nil {
		t.Fatal(err)
	}
	resp := make([]byte, binary.BigEndian.Uint16(lbuf[:]))
	if _, err := io.ReadFull(tc, resp); err != nil {
		t.Fatal(err)
	}
	_ = tc.Close()
	if len(resp) < 12 || binary.BigEndian.Uint16(resp[:2]) != 0x5678 {
		t.Fatalf("TCP DNS reply %x", resp)
	}
	if gotDNSTransport.Load() != "tcp" {
		t.Fatalf("TCP DNS transport = %v, want tcp", gotDNSTransport.Load())
	}

	// Verify TCP + UDP DNS + TCP DNS multiplexed onto a single H2 connection.
	if got := connCount.Load(); got != 1 {
		t.Fatalf("gateway accepted %d TLS connections, want 1 (multiplexed)", got)
	}
}

func TestForwarderRejectsWrongGatewaySPIFFEID(t *testing.T) {
	caPEM, cert := makeTestPKI(t, "spiffe://boxe.local/ns/boxe-system/sa/wrong-component")
	dir := t.TempDir()
	caFile := filepath.Join(dir, "ca.pem")
	tokFile := filepath.Join(dir, "token")
	_ = os.WriteFile(caFile, caPEM, 0o600)
	_ = os.WriteFile(tokFile, []byte("tok"), 0o600)

	gwAddr, _ := startMockGateway(t, cert, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	f, err := newForwarder(forwarderConfig{
		EgressAddr:  gwAddr,
		TrustDomain: "boxe.local",
		InstallNS:   "boxe-system",
		TokenFile:   tokFile,
		CAFile:      caFile,
		NoNFT:       true,
		Mark:        0,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.dial(context.Background())
	if err == nil || !strings.Contains(err.Error(), "want spiffe://boxe.local/ns/boxe-system/sa/boxe-egress") {
		t.Fatalf("dial with wrong gateway SPIFFE ID: got %v", err)
	}

	// DNS query when gateway fails returns SERVFAIL.
	q := buildDNSQuery(t, 0xabcd, "example.com.")
	reply := f.forwardDNS(context.Background(), q, "udp")
	if len(reply) != 12 || !bytes.Equal(reply[:2], []byte{0xab, 0xcd}) || reply[3]&0x0f != 2 {
		t.Fatalf("expected SERVFAIL reply, got %x", reply)
	}
}
