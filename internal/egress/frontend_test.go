package egress

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	authenticationv1 "k8s.io/api/authentication/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	clocktesting "k8s.io/utils/clock/testing"

	"github.com/boxeai/boxe/api/v1alpha1"
	"github.com/boxeai/boxe/internal/dnsrelay"
	"github.com/boxeai/boxe/internal/h2conn"
)

func makeFakeJWT(exp time.Time) string {
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256"}`))
	body, _ := json.Marshal(map[string]any{"exp": exp.Unix()})
	pay := base64.RawURLEncoding.EncodeToString(body)
	return hdr + "." + pay + ".sig"
}

func TestKubeTokenReviewerCachingAndValidation(t *testing.T) {
	nowTime := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	cs := fake.NewSimpleClientset()
	var calls atomic.Int32
	cs.PrependReactor("create", "tokenreviews", func(action ktesting.Action) (bool, runtime.Object, error) {
		calls.Add(1)
		tr := action.(ktesting.CreateAction).GetObject().(*authenticationv1.TokenReview).DeepCopy()
		if tr.Spec.Token == "bad-token" {
			tr.Status = authenticationv1.TokenReviewStatus{Authenticated: false}
			return true, tr, nil
		}
		tr.Status = authenticationv1.TokenReviewStatus{
			Authenticated: true,
			Audiences:     []string{ForwarderAudience},
			User: authenticationv1.UserInfo{
				Username: "system:serviceaccount:research:default",
				Extra: map[string]authenticationv1.ExtraValue{
					extraPodName: {"build-7"},
					extraPodUID:  {"pod-uid"},
				},
			},
		}
		return true, tr, nil
	})

	rev := &KubeTokenReviewer{Client: cs, Now: func() time.Time { return nowTime }}
	tok := makeFakeJWT(nowTime.Add(2 * time.Minute))

	// First call hits API.
	info, err := rev.Review(context.Background(), tok)
	if err != nil || info.Namespace != "research" || info.PodName != "build-7" || info.PodUID != "pod-uid" {
		t.Fatalf("Review: info=%+v err=%v", info, err)
	}
	if calls.Load() != 1 {
		t.Fatalf("calls = %d, want 1", calls.Load())
	}

	// Second call within exp (2m < 5m) hits cache.
	nowTime = nowTime.Add(time.Minute)
	if _, err := rev.Review(context.Background(), tok); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 1 {
		t.Fatalf("expected cache hit, calls = %d", calls.Load())
	}

	// Past exp (2m): cache expires and token is rejected as expired.
	nowTime = nowTime.Add(2 * time.Minute)
	if _, err := rev.Review(context.Background(), tok); err == nil {
		t.Fatal("expected expired token refusal")
	}

	// Negative results are never cached.
	if _, err := rev.Review(context.Background(), "bad-token"); err == nil {
		t.Fatal("expected bad-token error")
	}
	before := calls.Load()
	if _, err := rev.Review(context.Background(), "bad-token"); err == nil {
		t.Fatal("expected bad-token error")
	}
	if calls.Load() != before+1 {
		t.Fatal("negative result was cached")
	}
}

func makeFrontendPKI(t *testing.T) (ca *x509.CertPool, cert tls.Certificate) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	caCert, _ := x509.ParseCertificate(caDER)
	ca = x509.NewCertPool()
	ca.AddCert(caCert)

	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	u, _ := url.Parse("spiffe://boxe.local/ns/boxe-system/sa/boxe-egress")
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		URIs: []*url.URL{u}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	leafDER, _ := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	leafCert, _ := x509.ParseCertificate(leafDER)
	return ca, tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: leafKey, Leaf: leafCert}
}

func TestFrontendConnectDNSAndImmediateNarrowing(t *testing.T) {
	caPool, cert := makeFrontendPKI(t)
	w := newWorld(t)
	// Connect from loopback in unit test.
	w.cluster.pods["research/build-7"].Status.PodIP = "127.0.0.1"

	// Mock loopback Envoy on 127.0.0.1:0 verifying mTLS and x-boxe-* headers.
	var envoyHdrs atomic.Value
	envoyEchoDone := make(chan struct{}, 1)
	envoyH2 := h2conn.NewServer(h2conn.ServerConfig{
		Handler: http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			envoyHdrs.Store(r.Header.Clone())
			rw.WriteHeader(http.StatusOK)
			if fl, ok := rw.(http.Flusher); ok {
				fl.Flush()
			}
			buf := make([]byte, 256)
			for {
				n, err := r.Body.Read(buf)
				if n > 0 {
					_, _ = rw.Write(buf[:n])
					if fl, ok := rw.(http.Flusher); ok {
						fl.Flush()
					}
				}
				if err != nil {
					select {
					case envoyEchoDone <- struct{}{}:
					default:
					}
					return
				}
			}
		}),
	})
	t.Cleanup(envoyH2.Close)
	envoyLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = envoyLn.Close() })
	envoySrvTLS := &tls.Config{
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, NextProtos: []string{h2conn.ALPN},
		Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: caPool,
	}
	go func() {
		for {
			c, err := envoyLn.Accept()
			if err != nil {
				return
			}
			go func() {
				tc := tls.Server(c, envoySrvTLS)
				if err := tc.Handshake(); err != nil {
					_ = c.Close()
					return
				}
				envoyH2.ServeConn(tc)
			}()
		}
	}()

	clk := clocktesting.NewFakeClock(now)
	tables := &Tables{Recent: time.Minute, Retain: time.Hour}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go envoyAcker(ctx, tables)

	narrowBuf := &bytes.Buffer{}
	var narrowMu sync.Mutex
	tracker := &StreamTracker{
		TrustDomain: td, Cluster: w.cluster, Policies: w.policies, Clock: clk,
		Log: slog.New(slog.NewJSONHandler(&lockedWriter{mu: &narrowMu, w: narrowBuf}, nil)),
	}
	t.Cleanup(tracker.Close)

	evBuf := &bytes.Buffer{}
	var evMu sync.Mutex
	events := &Events{W: &lockedWriter{mu: &evMu, w: evBuf}, Instance: "boxe-egress-0", Now: func() time.Time { return now }}
	dns := dnsrelay.New(dnsrelay.Config{Policies: w.policies})

	fe, err := NewFrontend(FrontendConfig{
		ServerTLS: &tls.Config{Certificates: []tls.Certificate{cert}},
		EnvoyAddr: envoyLn.Addr().String(),
		EnvoyTLS: &tls.Config{
			Certificates:       []tls.Certificate{cert},
			RootCAs:            caPool,
			InsecureSkipVerify: true, //nolint:gosec // test loopback
		},
		Auth:    w.auth(),
		Tables:  tables,
		DNS:     dns,
		Events:  events,
		Tracker: tracker,
	})
	if err != nil {
		t.Fatal(err)
	}

	feLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = fe.Serve(ctx, feLn) }()

	// Connect client over TLS 1.3 + ALPN h2.
	raw, err := net.Dial("tcp4", feLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	tc := tls.Client(raw, &tls.Config{
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, NextProtos: []string{h2conn.ALPN},
		InsecureSkipVerify: true, //nolint:gosec // unit test
	})
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	cc, err := h2conn.NewClient(http.HTTP2Config{}).NewClientConn(tc)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cc.Close() })

	// 1. POST /dns-query for uncovered name -> NXDOMAIN.
	qb := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 0x4242, RecursionDesired: true})
	_ = qb.StartQuestions()
	_ = qb.Question(dnsmessage.Question{Name: dnsmessage.MustNewName("blocked.example."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
	qRaw, _ := qb.Finish()
	dnsResp, err := cc.RoundTrip(&http.Request{
		Method: http.MethodPost,
		URL:    &url.URL{Scheme: "https", Host: feLn.Addr().String(), Path: "/dns-query"},
		Header: runnerHeaders(http.Header{
			"Content-Type":         {"application/dns-message"},
			"Authorization":        {"Bearer " + validToken},
			"X-Boxe-DNS-Transport": {"udp"},
		}),
		Body:          io.NopCloser(bytes.NewReader(qRaw)),
		ContentLength: int64(len(qRaw)),
	})
	if err != nil || dnsResp.StatusCode != http.StatusOK {
		t.Fatalf("DNS POST: resp=%v err=%v", dnsResp, err)
	}
	dnsBody, _ := io.ReadAll(dnsResp.Body)
	_ = dnsResp.Body.Close()
	var dp dnsmessage.Parser
	dhdr, err := dp.Start(dnsBody)
	if err != nil || dhdr.ID != 0x4242 || dhdr.RCode != dnsmessage.RCodeNameError {
		t.Fatalf("DNS reply hdr=%+v err=%v", dhdr, err)
	}

	// 2. CONNECT stream through frontend -> loopback Envoy.
	pr, pw := io.Pipe()
	connResp, err := cc.RoundTrip(&http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Host: "203.0.113.10:443"},
		Host:   "203.0.113.10:443",
		Header: runnerHeaders(http.Header{"Proxy-Authorization": {"Bearer " + validToken}}),
		Body:   pr,
	})
	if err != nil {
		t.Fatalf("CONNECT: err=%v", err)
		return
	}
	defer connResp.Body.Close()
	if connResp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT: resp=%v", connResp)
	}
	if _, err := pw.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	echo := make([]byte, 4)
	if _, err := io.ReadFull(connResp.Body, echo); err != nil || string(echo) != "ping" {
		t.Fatalf("CONNECT echo: %q err=%v", echo, err)
	}
	// Check headers forwarded to loopback Envoy.
	eh := envoyHdrs.Load().(http.Header)
	if eh.Get(HeaderIdentity) != "spiffe://boxe.local/ns/research/sandbox/build-7 sbx-uid pod-uid" ||
		eh.Get(HeaderDialedPort) != "443" || !strings.HasPrefix(eh.Get(HeaderPolicy), "p-") || eh.Get(HeaderTunnelID) == "" {
		t.Fatalf("unexpected loopback headers: %+v", eh)
	}

	// 3. Policy narrowing cancels open CONNECT stream immediately (no 90 s window!).
	if tracker.ActiveCount("pod-uid") != 1 {
		t.Fatalf("active streams = %d, want 1", tracker.ActiveCount("pod-uid"))
	}
	w.policies.policies = []*v1alpha1.EgressPolicy{} // narrowed to deny-all
	tracker.Changed()
	clk.Step(NarrowingDebounce + time.Millisecond)

	// The open CONNECT stream must terminate immediately!
	readDone := make(chan struct{})
	go func(r io.Reader) {
		defer close(readDone)
		_, _ = io.ReadAll(r)
	}(connResp.Body)
	select {
	case <-readDone:
	case <-time.After(3 * time.Second):
		t.Fatal("open CONNECT stream was not cancelled on policy narrowing")
	}
	narrowMu.Lock()
	narrowLogs := narrowBuf.String()
	narrowMu.Unlock()
	if !strings.Contains(narrowLogs, "egress policy narrowed") || !strings.Contains(narrowLogs, `"reason":"policy_narrowed"`) {
		t.Fatalf("expected narrowing log line, got:\n%s", narrowLogs)
	}
	_ = pw.Close()
}

func TestFrontendDNSRateLimitEmitsDecisionEvent(t *testing.T) {
	_, cert := makeFrontendPKI(t)
	w := newWorld(t)
	w.cluster.pods["research/build-7"].Status.PodIP = "127.0.0.1"

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	dnsBuf := &bytes.Buffer{}
	var dnsMu sync.Mutex
	dnsEvents := &dnsrelay.Events{
		W:        &lockedWriter{mu: &dnsMu, w: dnsBuf},
		Instance: "boxe-egress-0",
		Now:      func() time.Time { return now },
	}
	dns := dnsrelay.New(dnsrelay.Config{Policies: w.policies, Events: dnsEvents})

	fe, err := NewFrontend(FrontendConfig{
		ServerTLS: &tls.Config{Certificates: []tls.Certificate{cert}},
		Auth:      w.auth(),
		DNS:       dns,
	})
	if err != nil {
		t.Fatal(err)
	}
	// A DNS budget of two queries, so the third is rate limited.
	fe.limiter = newFrontendLimiter(maxConnsPerIP, maxConnsPerPod, maxStreamsPerPod, requestsPerSecPod, requestsBurstPod, 0.001, 2)
	feLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = fe.Serve(ctx, feLn) }()

	raw, err := net.Dial("tcp4", feLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	tc := tls.Client(raw, &tls.Config{
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, NextProtos: []string{h2conn.ALPN},
		InsecureSkipVerify: true, //nolint:gosec // unit test
	})
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	cc, err := h2conn.NewClient(http.HTTP2Config{}).NewClientConn(tc)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cc.Close() })

	qb := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 0x1234, RecursionDesired: true})
	_ = qb.StartQuestions()
	_ = qb.Question(dnsmessage.Question{Name: dnsmessage.MustNewName("blocked.example."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
	qRaw, _ := qb.Finish()

	sendDNS := func() (int, http.Header) {
		t.Helper()
		resp, err := cc.RoundTrip(&http.Request{
			Method: http.MethodPost,
			URL:    &url.URL{Scheme: "https", Host: feLn.Addr().String(), Path: "/dns-query"},
			Header: runnerHeaders(http.Header{
				"Content-Type":         {"application/dns-message"},
				"Authorization":        {"Bearer " + validToken},
				"X-Boxe-DNS-Transport": {"udp"},
			}),
			Body:          io.NopCloser(bytes.NewReader(qRaw)),
			ContentLength: int64(len(qRaw)),
		})
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode, resp.Header
	}

	for i := range 2 {
		if status, _ := sendDNS(); status != http.StatusOK {
			t.Fatalf("query %d: status=%d, want 200", i, status)
		}
	}
	if status, hdr := sendDNS(); status != http.StatusTooManyRequests || hdr.Get(DenyReasonHeader) != string(ReasonRateLimited) {
		t.Fatalf("rate-limited query: status=%d reason=%q, want 429 %q", status, hdr.Get(DenyReasonHeader), ReasonRateLimited)
	}

	dnsMu.Lock()
	lines := strings.Split(strings.TrimSpace(dnsBuf.String()), "\n")
	dnsMu.Unlock()
	if len(lines) != 3 {
		t.Fatalf("got %d DNS decision events, want 3:\n%s", len(lines), strings.Join(lines, "\n"))
	}
	var last dnsrelay.Event
	if err := json.Unmarshal([]byte(lines[2]), &last); err != nil {
		t.Fatalf("unmarshal rate-limited event: %v (%s)", err, lines[2])
	}
	if last.Component != "dns-relay" || last.Stage != "dns" || last.Decision != "deny" ||
		last.Reason != dnsrelay.ReasonRateLimited || last.DNS.RCode != "SERVFAIL" || last.DNS.Transport != "udp" ||
		last.Sandbox == nil || last.Sandbox.PodUID != "pod-uid" {
		t.Fatalf("unexpected rate-limited DNS event: %+v", last)
	}
}

// TestFrontendConnectClosesWithoutClientHalfClose verifies that when loopback
// Envoy writes a response (such as HTTP/1.1 403 Connection: close) or closes
// immediately (such as boxe_blackhole) and sends END_STREAM, the frontend
// propagates EOF to the client immediately even if the client has not
// half-closed its request body.
func TestFrontendConnectClosesWithoutClientHalfClose(t *testing.T) {
	caPool, cert := makeFrontendPKI(t)
	w := newWorld(t)
	w.cluster.pods["research/build-7"].Status.PodIP = "127.0.0.1"

	var envoyMode atomic.Value
	envoyMode.Store("403")
	envoyH2 := h2conn.NewServer(h2conn.ServerConfig{
		Handler: http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			rw.WriteHeader(http.StatusOK)
			if fl, ok := rw.(http.Flusher); ok {
				fl.Flush()
			}
			if envoyMode.Load() == "403" {
				_, _ = rw.Write([]byte("HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n"))
				if fl, ok := rw.(http.Flusher); ok {
					fl.Flush()
				}
			}
			// Return immediately (sends END_STREAM without reading r.Body to EOF).
		}),
	})
	t.Cleanup(envoyH2.Close)
	envoyLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = envoyLn.Close() })
	go func() {
		srvTLS := &tls.Config{
			MinVersion:   tls.VersionTLS13,
			MaxVersion:   tls.VersionTLS13,
			NextProtos:   []string{h2conn.ALPN},
			Certificates: []tls.Certificate{cert},
			ClientAuth:   tls.RequireAndVerifyClientCert,
			ClientCAs:    caPool,
		}
		for {
			c, err := envoyLn.Accept()
			if err != nil {
				return
			}
			go func() {
				tc := tls.Server(c, srvTLS)
				if err := tc.Handshake(); err != nil {
					_ = c.Close()
					return
				}
				envoyH2.ServeConn(tc)
			}()
		}
	}()

	tables := &Tables{Recent: time.Minute, Retain: time.Hour}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go envoyAcker(ctx, tables)

	fe, err := NewFrontend(FrontendConfig{
		ServerTLS: &tls.Config{Certificates: []tls.Certificate{cert}},
		EnvoyAddr: envoyLn.Addr().String(),
		EnvoyTLS: &tls.Config{
			Certificates:       []tls.Certificate{cert},
			RootCAs:            caPool,
			InsecureSkipVerify: true, //nolint:gosec // test loopback
		},
		Auth:   w.auth(),
		Tables: tables,
	})
	if err != nil {
		t.Fatal(err)
	}
	feLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = fe.Serve(ctx, feLn) }()

	raw, err := net.Dial("tcp4", feLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	tc := tls.Client(raw, &tls.Config{
		MinVersion:         tls.VersionTLS13,
		MaxVersion:         tls.VersionTLS13,
		NextProtos:         []string{h2conn.ALPN},
		InsecureSkipVerify: true, //nolint:gosec // test loopback
	})
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	cc, err := h2conn.NewClient(http.HTTP2Config{}).NewClientConn(tc)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cc.Close() })

	for _, tcCase := range []struct {
		mode string
		want string
	}{
		{"403", "HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n"},
		{"blackhole", ""},
	} {
		t.Run(tcCase.mode, func(t *testing.T) {
			envoyMode.Store(tcCase.mode)
			pr, pw := io.Pipe()
			defer func() { _ = pw.Close() }() // NOT closed before reading response!
			resp, err := cc.RoundTrip(&http.Request{
				Method: http.MethodConnect,
				URL:    &url.URL{Host: "203.0.113.10:47000"},
				Host:   "203.0.113.10:47000",
				Header: runnerHeaders(http.Header{"Proxy-Authorization": {"Bearer " + validToken}}),
				Body:   pr,
			})
			if err != nil {
				t.Fatalf("CONNECT: err=%v", err)
				return
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("CONNECT: resp=%v", resp)
			}
			type result struct {
				body string
				err  error
			}
			ch := make(chan result, 1)
			go func(r io.ReadCloser) {
				b, rerr := io.ReadAll(r)
				_ = r.Close()
				ch <- result{string(b), rerr}
			}(resp.Body)
			select {
			case got := <-ch:
				if got.err != nil || got.body != tcCase.want {
					t.Fatalf("got body=%q err=%v, want %q", got.body, got.err, tcCase.want)
				}
			case <-time.After(2 * time.Second):
				t.Fatalf("CONNECT response deadlocked waiting for client half-close")
			}
		})
	}
}

type lockedWriter struct {
	mu *sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

// ActiveCount returns the number of active streams currently tracked for podUID.
func (t *StreamTracker) ActiveCount(podUID string) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	if tp, ok := t.pods[podUID]; ok {
		return len(tp.streams)
	}
	return 0
}

// The limiter forgets a pod once it is idle and its bucket has refilled,
// and not before: a pod that reconnects mid-bucket keeps its spent tokens.
func TestFrontendLimiterPrunesIdlePods(t *testing.T) {
	l := newFrontendLimiter(1, 1, 1, 1000, 2, 1000, 2)
	releaseConn, ok := l.acquirePodConn("busy", "10.0.0.1:1")
	if !ok {
		t.Fatal("first connection refused")
	}
	l.allowRate("spent")
	l.allowRate("spent")
	l.allowDNSRate("dns-spent")
	l.allowDNSRate("dns-spent")
	l.prune()
	if _, ok := l.pods["busy"]; !ok {
		t.Error("a pod holding a connection was forgotten")
	}
	if _, ok := l.pods["spent"]; !ok {
		t.Error("a pod with a spent bucket was forgotten")
	}
	if _, ok := l.pods["dns-spent"]; !ok {
		t.Error("a pod with a spent DNS bucket was forgotten")
	}
	releaseConn()
	time.Sleep(10 * time.Millisecond) // the buckets refill at 1000 tokens a second
	l.prune()
	if len(l.pods) != 0 {
		t.Errorf("idle pods kept: %d", len(l.pods))
	}
}
