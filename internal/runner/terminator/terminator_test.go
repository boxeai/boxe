package terminator

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/boxeai/boxe/internal/h2conn"
)

func TestStampIdentityHeadersStripsGuestSpoofs(t *testing.T) {
	term := &Terminator{
		opts: Options{
			Identity: ChannelIdentity{
				Namespace:   "research",
				SandboxName: "sbx-1",
				SandboxUID:  "sbx-uid-1",
				PodUID:      "pod-uid-1",
				InstanceUID: "inst-uid-1",
			},
		},
	}
	h := http.Header{
		"X-Boxe-Runner-Namespace": []string{"evil-ns"},
		"X-Boxe-Runner-Sandbox":   []string{"victim"},
		"X-Boxe-Custom-Spoof":     []string{"1"},
		"Proxy-Authorization":     []string{"Bearer guest-fake"},
		"Authorization":           []string{"Bearer guest-fake"},
		"Content-Type":            []string{"application/dns-message"},
	}
	term.stampIdentityHeaders(h)

	if got := h.Get(HeaderRunnerNamespace); got != "research" {
		t.Fatalf("namespace = %q, want research", got)
	}
	if got := h.Get(HeaderRunnerSandbox); got != "sbx-1" {
		t.Fatalf("sandbox = %q, want sbx-1", got)
	}
	if got := h.Get("X-Boxe-Custom-Spoof"); got != "" {
		t.Fatalf("spoofed X-Boxe-* header survived: %q", got)
	}
	if got := h.Get("Proxy-Authorization"); got != "" {
		t.Fatalf("guest Proxy-Authorization survived: %q", got)
	}
	if got := h.Get("Content-Type"); got != "application/dns-message" {
		t.Fatalf("non-boxe header lost: %q", got)
	}
}

func startMockEgressH2(t *testing.T, handler http.Handler) (addr string, clientTLS *tls.Config) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "boxe-egress-test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)

	srvTLS := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		NextProtos:   []string{h2conn.ALPN},
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
	}
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsLn := tls.NewListener(rawLn, srvTLS)

	var protos http.Protocols
	protos.SetHTTP2(true)
	srv := &http.Server{
		Handler:           handler,
		Protocols:         &protos,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() { _ = srv.Serve(tlsLn) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = tlsLn.Close()
	})
	return rawLn.Addr().String(), &tls.Config{
		RootCAs:    pool,
		ServerName: "127.0.0.1",
		MinVersion: tls.VersionTLS13,
	}
}

func newH2CClient() *http.Client {
	var protos http.Protocols
	protos.SetUnencryptedHTTP2(true)
	return &http.Client{
		Transport: &http.Transport{
			Protocols: &protos,
		},
		Timeout: 10 * time.Second,
	}
}

func TestTerminatorConnectDNSAndHeaderStripping(t *testing.T) {
	var mu sync.Mutex
	var lastConnectHeaders http.Header
	var lastDNSHeaders http.Header

	mockEgress := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodConnect:
			mu.Lock()
			lastConnectHeaders = r.Header.Clone()
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
			if fl, ok := w.(http.Flusher); ok {
				fl.Flush()
			}
			// Echo payload back over the CONNECT stream.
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
			mu.Lock()
			lastDNSHeaders = r.Header.Clone()
			mu.Unlock()
			q, _ := io.ReadAll(r.Body)
			w.Header().Set("Content-Type", "application/dns-message")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(append([]byte("RESP:"), q...))
		default:
			http.Error(w, "unexpected", http.StatusBadRequest)
		}
	})

	egressAddr, egressTLS := startMockEgressH2(t, mockEgress)
	term, err := Start(Options{
		ListenAddr: "127.0.0.1:0",
		DNSAddr:    "127.0.0.1:0",
		EgressAddr: egressAddr,
		EgressTLS:  egressTLS,
		Token:      func() (string, error) { return "runner-sa-token", nil },
		Identity: ChannelIdentity{
			Namespace:   "research",
			SandboxName: "box-1",
			SandboxUID:  "sb-uid-1",
			PodUID:      "pod-uid-1",
			InstanceUID: "inst-uid-1",
		},
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer term.Close()

	cli := newH2CClient()
	baseURL := "http://" + term.Addr().String()

	// 1. CONNECT tunnel + header stripping.
	pr, pw := io.Pipe()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodConnect, baseURL, pr)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "example.com:443"
	req.Header.Set("X-Boxe-Runner-Namespace", "evil-ns")
	req.Header.Set("X-Boxe-Spoof", "1")
	req.Header.Set("Proxy-Authorization", "Bearer guest-spoof")

	resp, err := cli.Do(req)
	if err != nil {
		t.Fatalf("CONNECT failed: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT status = %d, want 200", resp.StatusCode)
	}
	go func() {
		_, _ = pw.Write([]byte("hello-connect"))
		_ = pw.Close()
	}()
	echoed, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("read CONNECT echo: %v", err)
	}
	if string(echoed) != "hello-connect" {
		t.Fatalf("CONNECT echo = %q, want hello-connect", string(echoed))
	}

	mu.Lock()
	ch := lastConnectHeaders
	mu.Unlock()
	if got := ch.Get(HeaderRunnerNamespace); got != "research" {
		t.Fatalf("CONNECT %s = %q, want research", HeaderRunnerNamespace, got)
	}
	if got := ch.Get(HeaderRunnerSandbox); got != "box-1" {
		t.Fatalf("CONNECT %s = %q, want box-1", HeaderRunnerSandbox, got)
	}
	if got := ch.Get("Proxy-Authorization"); got != "Bearer runner-sa-token" {
		t.Fatalf("CONNECT Proxy-Authorization = %q, want Bearer runner-sa-token", got)
	}
	if got := ch.Get("X-Boxe-Spoof"); got != "" {
		t.Fatalf("CONNECT spoofed header survived: %q", got)
	}

	// 2. HTTP /dns-query forwarding.
	dnsReq, err := http.NewRequestWithContext(context.Background(), http.MethodPost, baseURL+"/dns-query", bytes.NewReader([]byte("dns-q")))
	if err != nil {
		t.Fatal(err)
	}
	dnsReq.Header.Set("X-Boxe-DNS-Transport", "tcp")
	dnsResp, err := cli.Do(dnsReq)
	if err != nil {
		t.Fatalf("POST /dns-query failed: %v", err)
	}
	dnsBody, _ := io.ReadAll(dnsResp.Body)
	_ = dnsResp.Body.Close()
	if dnsResp.StatusCode != http.StatusOK || string(dnsBody) != "RESP:dns-q" {
		t.Fatalf("DNS HTTP response = (%d, %q), want (200, RESP:dns-q)", dnsResp.StatusCode, string(dnsBody))
	}
	mu.Lock()
	dh := lastDNSHeaders
	mu.Unlock()
	if got := dh.Get("Authorization"); got != "Bearer runner-sa-token" {
		t.Fatalf("DNS Authorization = %q, want Bearer runner-sa-token", got)
	}
	if got := dh.Get("X-Boxe-DNS-Transport"); got != "tcp" {
		t.Fatalf("DNS transport = %q, want tcp", got)
	}

	// 3. UDP DNS forwarding.
	udpConn, err := net.Dial("udp", term.UDPAddr().String())
	if err != nil {
		t.Fatalf("dial udp: %v", err)
	}
	defer func() { _ = udpConn.Close() }()
	_ = udpConn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := udpConn.Write([]byte("udp-q")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 128)
	n, err := udpConn.Read(buf)
	if err != nil {
		t.Fatalf("read udp dns reply: %v", err)
	}
	if string(buf[:n]) != "RESP:udp-q" {
		t.Fatalf("UDP DNS reply = %q, want RESP:udp-q", string(buf[:n]))
	}

	// 4. Unsupported HTTP method denied.
	getResp, err := cli.Get(baseURL + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	_ = getResp.Body.Close()
	if getResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET / status = %d, want 405", getResp.StatusCode)
	}
}

func TestTerminatorUDPSemaphoreBoundsConcurrency(t *testing.T) {
	var inFlight atomic.Int32
	var maxSeen atomic.Int32
	gate := make(chan struct{})

	mockEgress := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cur := inFlight.Add(1)
		for {
			prev := maxSeen.Load()
			if cur <= prev || maxSeen.CompareAndSwap(prev, cur) {
				break
			}
		}
		<-gate
		inFlight.Add(-1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})

	egressAddr, egressTLS := startMockEgressH2(t, mockEgress)
	term, err := Start(Options{
		ListenAddr: "127.0.0.1:0",
		DNSAddr:    "127.0.0.1:0",
		EgressAddr: egressAddr,
		EgressTLS:  egressTLS,
		Token:      func() (string, error) { return "tok", nil },
		Identity: ChannelIdentity{
			Namespace:   "research",
			SandboxName: "box-1",
			SandboxUID:  "sb-uid-1",
			PodUID:      "pod-uid-1",
		},
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer term.Close()

	udpConn, err := net.Dial("udp", term.UDPAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = udpConn.Close() }()

	// Blast 2x the semaphore limit of UDP DNS packets while egress is blocked.
	for i := 0; i < terminatorMaxUDPDNS*2; i++ {
		_, _ = udpConn.Write([]byte{byte(i), 0x01, 0x02})
	}
	time.Sleep(150 * time.Millisecond)
	close(gate)

	if got := maxSeen.Load(); got > terminatorMaxUDPDNS {
		t.Fatalf("UDP DNS in-flight peaked at %d, exceeds semaphore cap %d", got, terminatorMaxUDPDNS)
	}
}
