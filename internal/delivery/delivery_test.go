package delivery

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/boxeai/boxe/internal/h2conn"
	"github.com/boxeai/boxe/internal/nodeagent"
	"github.com/boxeai/boxe/internal/sandboxbinding"
	"github.com/boxeai/boxe/internal/spiffeid"
	"github.com/boxeai/boxe/internal/tlsconfig"
	"github.com/boxeai/boxe/internal/tunnel/tunneltest"
)

const (
	td        = "boxe.local"
	thisNode  = "boxe-worker"
	testNS    = "team"
	sbxName   = "agent-1"
	sbxUID    = types.UID("11111111-1111-4111-8111-111111111111")
	podUID    = types.UID("22222222-2222-4222-8222-222222222222")
	claimUID  = types.UID("33333333-3333-4333-8333-333333333333")
	otherUID  = types.UID("44444444-4444-4444-8444-444444444444")
	podIP     = "10.244.1.7"
	guestPort = 8080
)

var (
	ingressID = spiffeid.ID{TrustDomain: td, Path: "/ns/boxe-system/sa/boxe-ingress"}
	nodeID    = spiffeid.ID{TrustDomain: td, Path: "/ns/boxe-system/sa/boxe-node"}
	egressID  = spiffeid.ID{TrustDomain: td, Path: "/ns/boxe-system/sa/boxe-egress"}
)

// fakeSource is the informer caches.
type fakeSource struct {
	mu        sync.Mutex
	healthy   error
	pods      map[string]*corev1.Pod
	sandboxes map[string]*metav1.ObjectMeta
}

func (f *fakeSource) Healthy() error { f.mu.Lock(); defer f.mu.Unlock(); return f.healthy }
func (f *fakeSource) Pod(ns, name string) *corev1.Pod {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.pods[ns+"/"+name]
}
func (f *fakeSource) Sandbox(ns, name string) *metav1.ObjectMeta {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.sandboxes[ns+"/"+name]
}

func ptr[T any](v T) *T { return &v }

// sandboxPod is the running pod, on this node and exposing guestPort, of a
// Sandbox claimed by a claim of its own name.
func sandboxPod() (*corev1.Pod, *metav1.ObjectMeta) {
	sbx := &metav1.ObjectMeta{Namespace: testNS, Name: sbxName, UID: sbxUID, OwnerReferences: []metav1.OwnerReference{
		{APIVersion: "extensions.agents.x-k8s.io/v1beta1", Kind: "SandboxClaim", Name: sbxName, UID: claimUID}}}
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: testNS, Name: sbxName, UID: podUID,
			Labels:      map[string]string{"boxe.dev/profile": "e2e", "agents.x-k8s.io/claim-uid": string(claimUID)},
			Annotations: map[string]string{"agents.x-k8s.io/claim-name": sbxName},
			OwnerReferences: []metav1.OwnerReference{{APIVersion: "agents.x-k8s.io/v1beta1", Kind: "Sandbox",
				Name: sbxName, UID: sbxUID, Controller: ptr(true)}}},
		Spec: corev1.PodSpec{NodeName: thisNode, Containers: []corev1.Container{{Name: "c",
			Ports: []corev1.ContainerPort{{ContainerPort: guestPort}, {ContainerPort: 5353, Protocol: corev1.ProtocolUDP}}}}},
		Status: corev1.PodStatus{Phase: corev1.PodRunning, PodIP: podIP},
	}
	return pod, sbx
}

func registration(pod *corev1.Pod, sbx *metav1.ObjectMeta) nodeagent.Registration {
	b := sandboxbinding.Compute(pod, sbx, td)
	return nodeagent.Registration{Interface: "veth1", PodIP: netip.MustParseAddr(b.PodIP), Binding: b,
		TunnelPort: 20000, DNSPort: 20001}
}

// guest is the Sandbox's port, on loopback; the fake dialer sends every
// dial there and records the address asked for.
type guest struct {
	ln     net.Listener
	conns  chan net.Conn
	mu     sync.Mutex
	dialed []string
	fail   error
}

func newGuest(t *testing.T) *guest {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	g := &guest{ln: ln, conns: make(chan net.Conn, 16)}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			g.conns <- c
		}
	}()
	return g
}

func (g *guest) dial(ctx context.Context, iface string, addr netip.AddrPort) (net.Conn, error) {
	g.mu.Lock()
	g.dialed = append(g.dialed, iface+" "+addr.String())
	fail := g.fail
	g.mu.Unlock()
	if fail != nil {
		return nil, fail
	}
	var d net.Dialer
	return d.DialContext(ctx, "tcp", g.ln.Addr().String())
}

func (g *guest) dials() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]string(nil), g.dialed...)
}

func (g *guest) accept(t *testing.T) net.Conn {
	t.Helper()
	select {
	case c := <-g.conns:
		t.Cleanup(func() { _ = c.Close() })
		return c
	case <-time.After(5 * time.Second):
		t.Fatal("no connection reached the Guest port")
		return nil
	}
}

// syncBuffer is an events sink safe for concurrent writes.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) events(t *testing.T) []map[string]any {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []map[string]any
	for _, l := range strings.Split(strings.TrimSpace(s.b.String()), "\n") {
		if l == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("event not JSON: %q", l)
		}
		out = append(out, m)
	}
	return out
}

type harness struct {
	t      *testing.T
	ca     *tunneltest.CA
	d      *Delivery
	src    *fakeSource
	guest  *guest
	events *syncBuffer
	addr   string
	fails  chan struct{}
	open   prometheus.Gauge
}

// pemBundle writes a kubelet-style credential bundle for cert.
func pemBundle(t *testing.T, cert *tls.Certificate) []byte {
	t.Helper()
	k, err := x509.MarshalECPrivateKey(cert.PrivateKey.(*ecdsa.PrivateKey))
	if err != nil {
		t.Fatal(err)
	}
	out := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: k})
	for _, c := range cert.Certificate {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c})...)
	}
	return out
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	ca, err := tunneltest.NewCA("component")
	if err != nil {
		t.Fatal(err)
	}
	server, err := ca.ComponentCert(nodeID)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	cred, trust := filepath.Join(dir, "cred.pem"), filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(cred, pemBundle(t, server), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(trust, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Cert.Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	src, err := tlsconfig.NewSource(cred, trust)
	if err != nil {
		t.Fatal(err)
	}
	serverTLS := src.ServerConfig(tlsconfig.AuthorizeIDs(ingressID))

	pod, sbx := sandboxPod()
	h := &harness{t: t, ca: ca, guest: newGuest(t), events: &syncBuffer{}, fails: make(chan struct{}, 16),
		open: prometheus.NewGauge(prometheus.GaugeOpts{Name: "open"}),
		src: &fakeSource{pods: map[string]*corev1.Pod{testNS + "/" + sbxName: pod},
			sandboxes: map[string]*metav1.ObjectMeta{testNS + "/" + sbxName: sbx}}}
	h.d = New(Config{
		NodeName: thisNode, TrustDomain: td,
		ServerTLS: func() *tls.Config { return serverTLS },
		Source:    h.src, Events: &Events{W: h.events, Instance: "boxe-node-x"},
		Dial:            h.guest.dial,
		HandshakeFailed: func() { h.fails <- struct{}{} },
		OpenStreams:     h.open,
	})
	h.d.Add(registration(pod, sbx))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = h.d.Serve(ctx, ln) }()
	h.addr = ln.Addr().String()
	return h
}

// client opens an HTTP/2 connection as the holder of cert (nil: none).
func (h *harness) client(cert *tls.Certificate, alpn ...string) (*http.ClientConn, error) {
	if alpn == nil {
		alpn = []string{"h2"}
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: alpn,
		InsecureSkipVerify: true, //nolint:gosec // the test checks the server's side
	}
	if cert != nil {
		cfg.Certificates = []tls.Certificate{*cert}
	}
	tc, err := tls.Dial("tcp", h.addr, cfg)
	if err != nil {
		return nil, err
	}
	// TLS 1.3: a refused client certificate shows on the first read.
	return h2conn.NewClient(http.HTTP2Config{}).NewClientConnWait(tc, 2*time.Second)
}

func (h *harness) ingress() *http.ClientConn {
	h.t.Helper()
	cert, err := h.ca.ComponentCert(ingressID)
	if err != nil {
		h.t.Fatal(err)
	}
	cc, err := h.client(cert)
	if err != nil {
		h.t.Fatalf("ingress gateway refused: %v", err)
	}
	h.t.Cleanup(func() { _ = cc.Close() })
	return cc
}

type req struct {
	method    string
	authority string
	headers   http.Header
}

func good() req {
	h := http.Header{}
	h.Set(HeaderNamespace, testNS)
	h.Set(HeaderName, sbxName)
	h.Set(HeaderSandboxUID, string(sbxUID))
	return req{method: http.MethodConnect, authority: string(podUID) + ":8080", headers: h}
}

func (r req) with(k, v string) req {
	h := r.headers.Clone()
	if v == "" {
		h.Del(k)
	} else {
		h.Set(k, v)
	}
	r.headers = h
	return r
}

// connect sends one request; body is the Caller's side.
func connect(t *testing.T, cc *http.ClientConn, r req, body io.Reader) *http.Response {
	t.Helper()
	if body == nil {
		body = http.NoBody
	}
	hr := &http.Request{Method: r.method, URL: &url.URL{Host: r.authority}, Host: r.authority,
		Header: r.headers.Clone(), Body: io.NopCloser(body), ContentLength: -1, Proto: "HTTP/2.0", ProtoMajor: 2}
	if r.method != http.MethodConnect {
		hr.URL = &url.URL{Scheme: "https", Host: r.authority, Path: "/"}
	}
	hr.Header.Set("User-Agent", "")
	resp, err := cc.RoundTrip(hr)
	if err != nil {
		t.Fatalf("round trip: %v", err)
	}
	return resp
}

func TestDeliversToTheSandboxPort(t *testing.T) {
	h := newHarness(t)
	cc := h.ingress()
	pr, pw := io.Pipe()
	resp := connect(t, cc, good(), pr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d reason %q", resp.StatusCode, resp.Header.Get(HeaderDenyReason))
	}
	if resp.Header.Get(HeaderDeliveryID) == "" {
		t.Error("no delivery id")
	}
	g := h.guest.accept(t)
	if d := h.guest.dials(); len(d) != 1 || d[0] != "veth1 "+podIP+":8080" {
		t.Fatalf("dialed %v, want the registration's interface, pod IP and the requested port", d)
	}
	// Caller to Guest.
	if _, err := pw.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(g, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("Guest read %q %v", buf, err)
	}
	// Caller's END_STREAM is a half-close: the Guest sees EOF and can still answer.
	_ = pw.Close()
	if n, err := g.Read(buf); err != io.EOF {
		t.Fatalf("Guest after END_STREAM: %d %v, want EOF", n, err)
	}
	if got := testutil.ToFloat64(h.open); got != 1 {
		t.Fatalf("open streams %v while delivered, want 1", got)
	}
	if _, err := g.Write([]byte("pong")); err != nil {
		t.Fatal(err)
	}
	_ = g.(*net.TCPConn).CloseWrite()
	got, err := io.ReadAll(resp.Body)
	if err != nil || string(got) != "pong" {
		t.Fatalf("Caller read %q %v", got, err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for testutil.ToFloat64(h.open) != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := testutil.ToFloat64(h.open); got != 0 {
		t.Fatalf("open streams %v after the stream ended, want 0", got)
	}

	evs := h.events.events(t)
	if len(evs) != 1 {
		t.Fatalf("%d events, want exactly one", len(evs))
	}
	ev := evs[0]
	sb, _ := ev["sandbox"].(map[string]any)
	peer, _ := ev["peer"].(map[string]any)
	if ev["msg"] != "boxe.decision" || ev["component"] != "ingress-delivery" || ev["stage"] != "delivery" ||
		ev["decision"] != "allow" || ev["reason"] != "delivery_accepted" || ev["node"] != thisNode ||
		ev["delivery_id"] != resp.Header.Get(HeaderDeliveryID) || peer["spiffe_id"] != ingressID.String() ||
		sb["spiffe_id"] != "spiffe://boxe.local/ns/team/sandbox/agent-1" || sb["pod_uid"] != string(podUID) ||
		ev["target"] != nil {
		t.Fatalf("event %v", ev)
	}
	if dst, _ := ev["destination"].(map[string]any); dst["port"] != float64(8080) {
		t.Fatalf("destination %v", ev["destination"])
	}
}

func TestGuestEndsAndResets(t *testing.T) {
	h := newHarness(t)
	cc := h.ingress()

	// The Guest's FIN ends the stream.
	pr, pw := io.Pipe()
	defer pw.Close()
	resp := connect(t, cc, good(), pr)
	g := h.guest.accept(t)
	_, _ = g.Write([]byte("bye"))
	_ = g.Close()
	got, err := io.ReadAll(resp.Body)
	if err != nil || string(got) != "bye" {
		t.Fatalf("after the Guest's FIN: %q %v, want a clean end", got, err)
	}

	// A Guest reset becomes RST_STREAM.
	pr2, pw2 := io.Pipe()
	defer pw2.Close()
	resp = connect(t, cc, good(), pr2)
	g = h.guest.accept(t)
	_ = g.(*net.TCPConn).SetLinger(0)
	_ = g.Close()
	if _, err := io.ReadAll(resp.Body); err == nil {
		t.Fatal("Guest reset ended the stream cleanly")
	}

	// A Caller reset resets the Guest connection.
	ctx, cancel := context.WithCancel(context.Background())
	pr3, pw3 := io.Pipe()
	defer pw3.Close()
	r := good()
	hr := (&http.Request{Method: http.MethodConnect, URL: &url.URL{Host: r.authority}, Host: r.authority,
		Header: r.headers, Body: pr3, ContentLength: -1, Proto: "HTTP/2.0", ProtoMajor: 2}).WithContext(ctx)
	resp, err = cc.RoundTrip(hr)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("%v %v", resp, err)
	}
	g = h.guest.accept(t)
	cancel()
	_ = pw3.CloseWithError(errors.New("caller gone"))
	_ = g.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := g.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("Guest after a Caller reset: %v, want a reset", err)
	}
}

func TestOnlyTheIngressGatewayIsAccepted(t *testing.T) {
	h := newHarness(t)
	other, _ := h.ca.ComponentCert(egressID)
	node, _ := h.ca.ComponentCert(nodeID)
	foreignCA, _ := tunneltest.NewCA("foreign")
	forged, _ := foreignCA.ComponentCert(ingressID)
	good, _ := h.ca.ComponentCert(ingressID)
	for _, c := range []struct {
		name string
		cert *tls.Certificate
		alpn []string
	}{
		{"another component", other, nil},
		{"boxe-node itself", node, nil},
		{"the ingress ID from another CA", forged, nil},
		{"no client certificate", nil, nil},
		{"ALPN http/1.1", good, []string{"http/1.1"}},
		{"no ALPN", good, []string{}},
		{"unknown ALPN", good, []string{"x-other"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			cc, err := h.client(c.cert, c.alpn...)
			if err == nil {
				resp := connect(t, cc, okReq(), nil)
				t.Fatalf("accepted: status %d", resp.StatusCode)
			}
			select {
			case <-h.fails:
			case <-time.After(2 * time.Second):
				t.Fatal("handshake failure not counted")
			}
		})
	}
	if n := len(h.events.events(t)); n != 0 {
		t.Fatalf("%d decision events for refused handshakes, want none", n)
	}
	if d := h.guest.dials(); len(d) != 0 {
		t.Fatalf("dialed %v", d)
	}
}

func okReq() req { return good() }

func TestNoCertificateLoadedRefusesEveryHandshake(t *testing.T) {
	h := newHarness(t)
	h.d.cfg.ServerTLS = func() *tls.Config { return nil }
	cert, _ := h.ca.ComponentCert(ingressID)
	if _, err := h.client(cert); err == nil {
		t.Fatal("handshake succeeded without the node's certificate")
	}
}

func TestRefusals(t *testing.T) {
	type mutate func(h *harness, pod *corev1.Pod, sbx *metav1.ObjectMeta)
	none := func(*harness, *corev1.Pod, *metav1.ObjectMeta) {}
	cases := []struct {
		name   string
		req    req
		mut    mutate
		status int
		reason Reason
		// verified: the event names the verified Sandbox
		verified bool
	}{
		{"not CONNECT", func() req { r := good(); r.method = http.MethodGet; return r }(), none, 400, ReasonMalformed, false},
		{"authority not a UID", func() req { r := good(); r.authority = "agent-1:8080"; return r }(), none, 400, ReasonMalformed, false},
		{"port zero", func() req { r := good(); r.authority = string(podUID) + ":0"; return r }(), none, 400, ReasonMalformed, false},
		{"port leading zero", func() req { r := good(); r.authority = string(podUID) + ":08080"; return r }(), none, 400, ReasonMalformed, false},
		{"port too large", func() req { r := good(); r.authority = string(podUID) + ":65536"; return r }(), none, 400, ReasonMalformed, false},
		{"no port", func() req { r := good(); r.authority = string(podUID); return r }(), none, 400, ReasonMalformed, false},
		{"no namespace", good().with(HeaderNamespace, ""), none, 400, ReasonMalformed, false},
		{"no name", good().with(HeaderName, ""), none, 400, ReasonMalformed, false},
		{"no sandbox UID", good().with(HeaderSandboxUID, ""), none, 400, ReasonMalformed, false},
		{"bad namespace", good().with(HeaderNamespace, "Team"), none, 400, ReasonMalformed, false},
		{"bad sandbox UID", good().with(HeaderSandboxUID, "nope"), none, 400, ReasonMalformed, false},
		{"two namespaces", func() req {
			r := good()
			r.headers = r.headers.Clone()
			r.headers.Add(HeaderNamespace, "other")
			return r
		}(), none, 400, ReasonMalformed, false},
		{"caches not healthy", good(), func(h *harness, _ *corev1.Pod, _ *metav1.ObjectMeta) {
			h.src.healthy = errors.New("not synced")
		}, 503, ReasonIdentityStateUnknown, false},
		{"no such pod on this node", good().with(HeaderName, "agent-2"), none, 403, ReasonPodNotOnNode, false},
		{"pod on another node", good(), func(_ *harness, pod *corev1.Pod, _ *metav1.ObjectMeta) {
			pod.Spec.NodeName = "boxe-worker2"
		}, 403, ReasonPodNotOnNode, false},
		{"other namespace", good().with(HeaderNamespace, "elsewhere"), none, 403, ReasonPodNotOnNode, false},
		{"pod UID mismatch", func() req { r := good(); r.authority = string(otherUID) + ":8080"; return r }(), none, 403, ReasonPodUIDMismatch, false},
		{"sandbox gone", good(), func(h *harness, _ *corev1.Pod, _ *metav1.ObjectMeta) {
			delete(h.src.sandboxes, testNS+"/"+sbxName)
		}, 403, ReasonSandboxNotFound, false},
		{"sandbox UID mismatch", good().with(HeaderSandboxUID, string(otherUID)), none, 403, ReasonSandboxUIDMismatch, false},
		{"pod terminating", good(), func(_ *harness, pod *corev1.Pod, _ *metav1.ObjectMeta) {
			pod.DeletionTimestamp = &metav1.Time{Time: time.Now()}
		}, 403, ReasonPodNotActive, false},
		{"pod succeeded", good(), func(_ *harness, pod *corev1.Pod, _ *metav1.ObjectMeta) {
			pod.Status.Phase = corev1.PodSucceeded
		}, 403, ReasonPodNotActive, false},
		{"unclaimed warm pod", good(), func(_ *harness, pod *corev1.Pod, sbx *metav1.ObjectMeta) {
			sbx.OwnerReferences = []metav1.OwnerReference{{APIVersion: "extensions.agents.x-k8s.io/v1beta1",
				Kind: "SandboxWarmPool", Name: "pool", UID: claimUID}}
			delete(pod.Labels, "agents.x-k8s.io/claim-uid")
			pod.Annotations = nil
			pod.Labels["agents.x-k8s.io/warm-pool-sandbox"] = "pool"
		}, 403, ReasonSandboxNotClaimed, false},
		{"adoption half-way", good(), func(_ *harness, pod *corev1.Pod, _ *metav1.ObjectMeta) {
			delete(pod.Labels, "agents.x-k8s.io/claim-uid")
		}, 403, ReasonSandboxNotClaimed, false},
		{"sandbox with no owner", good(), func(_ *harness, pod *corev1.Pod, sbx *metav1.ObjectMeta) {
			sbx.OwnerReferences = nil
			delete(pod.Labels, "agents.x-k8s.io/claim-uid")
			pod.Annotations = nil
		}, 403, ReasonSandboxNotClaimed, false},
		{"ambiguous", good(), func(_ *harness, pod *corev1.Pod, _ *metav1.ObjectMeta) {
			pod.Labels["agents.x-k8s.io/claim-uid"] = string(otherUID)
		}, 403, ReasonBindingAmbiguous, false},
		{"pod not owned by the sandbox", good(), func(_ *harness, pod *corev1.Pod, _ *metav1.ObjectMeta) {
			pod.OwnerReferences = nil
		}, 403, ReasonSandboxNotFound, false},
		{"not registered", good(), func(h *harness, pod *corev1.Pod, sbx *metav1.ObjectMeta) {
			h.d.Remove(registration(pod, sbx))
		}, 503, ReasonSandboxNotRegistered, true},
		{"registration with another pod IP", good(), func(h *harness, pod *corev1.Pod, sbx *metav1.ObjectMeta) {
			pod.Status.PodIP = "10.244.1.99"
		}, 503, ReasonSandboxNotRegistered, true},
		{"registration of another identity", good(), func(h *harness, pod *corev1.Pod, sbx *metav1.ObjectMeta) {
			r := registration(pod, sbx)
			r.Binding.SPIFFEID = "spiffe://boxe.local/ns/team/sandbox/other"
			h.d.Add(r)
		}, 503, ReasonSandboxNotRegistered, true},
		{"undeclared port", func() req { r := good(); r.authority = string(podUID) + ":9090"; return r }(), none, 403, ReasonPortNotExposed, true},
		{"UDP-only port", func() req { r := good(); r.authority = string(podUID) + ":5353"; return r }(), none, 403, ReasonPortNotExposed, true},
		{"nothing listening", good(), func(h *harness, _ *corev1.Pod, _ *metav1.ObjectMeta) {
			h.guest.fail = errors.New("connection refused")
		}, 502, ReasonSandboxUnreachable, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t)
			pod, sbx := h.src.pods[testNS+"/"+sbxName], h.src.sandboxes[testNS+"/"+sbxName]
			c.mut(h, pod, sbx)
			cc := h.ingress()
			resp := connect(t, cc, c.req, nil)
			_ = resp.Body.Close()
			if resp.StatusCode != c.status || resp.Header.Get(HeaderDenyReason) != string(c.reason) {
				t.Fatalf("got %d %q, want %d %q", resp.StatusCode, resp.Header.Get(HeaderDenyReason), c.status, c.reason)
			}
			dials := h.guest.dials()
			if c.reason == ReasonSandboxUnreachable {
				if len(dials) != 1 {
					t.Fatalf("dialed %v", dials)
				}
			} else if len(dials) != 0 {
				t.Fatalf("dialed %v on a refusal", dials)
			}
			evs := h.events.events(t)
			if len(evs) != 1 {
				t.Fatalf("%d events, want exactly one", len(evs))
			}
			ev := evs[0]
			if ev["decision"] != "deny" || ev["reason"] != string(c.reason) || ev["stage"] != "delivery" ||
				ev["delivery_id"] != resp.Header.Get(HeaderDeliveryID) {
				t.Fatalf("event %v", ev)
			}
			_, hasSandbox := ev["sandbox"]
			_, hasTarget := ev["target"]
			if hasSandbox != c.verified || hasTarget == c.verified {
				t.Fatalf("event sandbox %v target %v, want verified=%v", ev["sandbox"], ev["target"], c.verified)
			}
		})
	}
}

func TestClaimedSandboxIsDelivered(t *testing.T) {
	h := newHarness(t)
	pod, sbx := h.src.pods[testNS+"/"+sbxName], h.src.sandboxes[testNS+"/"+sbxName]
	sbx.OwnerReferences = []metav1.OwnerReference{{APIVersion: "extensions.agents.x-k8s.io/v1beta1",
		Kind: "SandboxClaim", Name: "alice", UID: claimUID}}
	pod.Labels["agents.x-k8s.io/claim-uid"] = string(claimUID)
	pod.Annotations = map[string]string{"agents.x-k8s.io/claim-name": "alice"}
	h.d.Add(registration(pod, sbx))
	resp := connect(t, h.ingress(), good(), nil)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status %d %q", resp.StatusCode, resp.Header.Get(HeaderDenyReason))
	}
	ev := h.events.events(t)[0]
	if sb, _ := ev["sandbox"].(map[string]any); sb["spiffe_id"] != "spiffe://boxe.local/ns/team/sandbox/alice" ||
		sb["claim_uid"] != string(claimUID) || sb["name"] != "alice" {
		t.Fatalf("event %v", ev)
	}
}

func TestRegistrationChangesResetDeliveredConnections(t *testing.T) {
	open := func(t *testing.T, h *harness) (net.Conn, io.ReadCloser) {
		pr, pw := io.Pipe()
		t.Cleanup(func() { _ = pw.Close() })
		resp := connect(t, h.ingress(), good(), pr)
		if resp.StatusCode != 200 {
			t.Fatalf("status %d", resp.StatusCode)
		}
		return h.guest.accept(t), resp.Body
	}
	wantReset := func(t *testing.T, g net.Conn, body io.ReadCloser) {
		t.Helper()
		_ = g.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := g.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("Guest connection not reset: %v", err)
		}
		if _, err := io.ReadAll(body); err == nil {
			t.Fatal("Caller stream ended cleanly")
		}
	}

	t.Run("removed", func(t *testing.T) {
		h := newHarness(t)
		g, body := open(t, h)
		pod, sbx := h.src.pods[testNS+"/"+sbxName], h.src.sandboxes[testNS+"/"+sbxName]
		h.d.Remove(registration(pod, sbx))
		wantReset(t, g, body)
	})
	t.Run("new pod IP", func(t *testing.T) {
		h := newHarness(t)
		g, body := open(t, h)
		pod, sbx := h.src.pods[testNS+"/"+sbxName], h.src.sandboxes[testNS+"/"+sbxName]
		r := registration(pod, sbx)
		r.PodIP = netip.MustParseAddr("10.244.1.8")
		h.d.Add(r)
		wantReset(t, g, body)
	})
	t.Run("label change keeps them", func(t *testing.T) {
		h := newHarness(t)
		g, _ := open(t, h)
		pod, sbx := h.src.pods[testNS+"/"+sbxName], h.src.sandboxes[testNS+"/"+sbxName]
		r := registration(pod, sbx)
		r.Binding.SelectionLabels = map[string]string{"boxe.dev/profile": "other"}
		h.d.Add(r)
		_ = g.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		if _, err := g.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("Guest connection ended on a label change: %v", err)
		}
	})
	t.Run("close", func(t *testing.T) {
		h := newHarness(t)
		g, body := open(t, h)
		h.d.Close()
		wantReset(t, g, body)
	})
}

func TestEveryStreamOnAConnectionIsChecked(t *testing.T) {
	h := newHarness(t)
	cc := h.ingress()
	resp := connect(t, cc, good(), nil)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("first: %d", resp.StatusCode)
	}
	// The Sandbox goes; the same connection's next stream is refused.
	pod, sbx := h.src.pods[testNS+"/"+sbxName], h.src.sandboxes[testNS+"/"+sbxName]
	h.src.mu.Lock()
	delete(h.src.sandboxes, testNS+"/"+sbxName)
	h.src.mu.Unlock()
	h.d.Remove(registration(pod, sbx))
	resp = connect(t, cc, good(), nil)
	_ = resp.Body.Close()
	if resp.StatusCode != 403 || resp.Header.Get(HeaderDenyReason) != string(ReasonSandboxNotFound) {
		t.Fatalf("second: %d %q", resp.StatusCode, resp.Header.Get(HeaderDenyReason))
	}
	if n := len(h.events.events(t)); n != 2 {
		t.Fatalf("%d events, want one per stream", n)
	}
}
