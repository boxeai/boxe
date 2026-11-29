package freshness

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/cache"
)

// partition black-holes a client's connections, as P5.2's nftables drop
// did: while it is on, new dials hang until dialTimeout (the SYN is
// dropped) and established connections deliver nothing either way.
type partition struct {
	on          atomic.Bool
	dialTimeout time.Duration
	mu          sync.Mutex
	lifted      chan struct{}
}

func newPartition(dialTimeout time.Duration) *partition {
	return &partition{dialTimeout: dialTimeout, lifted: make(chan struct{})}
}

func (p *partition) set(on bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.on.Load() == on {
		return
	}
	p.on.Store(on)
	if on {
		p.lifted = make(chan struct{})
	} else {
		close(p.lifted)
	}
}

func (p *partition) wait() <-chan struct{} {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.lifted
}

func (p *partition) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	if p.on.Load() {
		t := time.NewTimer(p.dialTimeout)
		defer t.Stop()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-t.C:
			return nil, fmt.Errorf("dial tcp %s: i/o timeout", addr)
		}
	}
	c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	return &holeConn{Conn: c, p: p}, nil
}

// holeConn: while partitioned, writes vanish and reads wait.
type holeConn struct {
	net.Conn
	p *partition
}

func (c *holeConn) Write(b []byte) (int, error) {
	if c.p.on.Load() {
		return len(b), nil
	}
	return c.Conn.Write(b)
}

func (c *holeConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	for c.p.on.Load() && err == nil {
		// Drop what arrived and wait for the lift; the peer's bytes are
		// lost, as they would be.
		<-c.p.wait()
		n, err = c.Conn.Read(b)
	}
	return n, err
}

// fakeAPI serves pods (list and watch, with watch-list's initial-events
// bookmark) and one Node, and holds each watch open with no events.
func fakeAPI(t *testing.T) *httptest.Server {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/api/v1/nodes/n":
			fmt.Fprint(w, `{"kind":"Node","apiVersion":"v1","metadata":{"name":"n","resourceVersion":"1"}}`)
		case r.URL.Path == "/api/v1/pods" && r.URL.Query().Get("watch") != "":
			w.WriteHeader(http.StatusOK)
			if r.URL.Query().Get("sendInitialEvents") == "true" {
				fmt.Fprint(w, `{"type":"BOOKMARK","object":{"kind":"Pod","apiVersion":"v1","metadata":{"resourceVersion":"1","annotations":{"k8s.io/initial-events-end":"true"}}}}`+"\n")
			}
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		case r.URL.Path == "/api/v1/pods":
			fmt.Fprint(w, `{"kind":"PodList","apiVersion":"v1","metadata":{"resourceVersion":"1"},"items":[]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

// TestClientGoPartition is the diagnosis D98 asks for (P5.2 finding 2):
// with a real client-go reflector over HTTP/2 and its health check
// shortened (HTTP2_READ_IDLE_TIMEOUT_SECONDS, HTTP2_PING_TIMEOUT_SECONDS),
// a black-holed API connection ends the watch by closing its channel; the
// informer's watch error handler (what boxe-node's WatchHealth listened to)
// is not called for that, while a List/Watch-call wrapper only learns of it
// once a re-dial times out. The freshness wrapper sees the close at once.
func TestClientGoPartition(t *testing.T) {
	if testing.Short() {
		t.Skip("about 15 s")
	}
	t.Setenv("HTTP2_READ_IDLE_TIMEOUT_SECONDS", "2")
	t.Setenv("HTTP2_PING_TIMEOUT_SECONDS", "1")
	srv := fakeAPI(t)
	part := newPartition(4 * time.Second)
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	cfg := &rest.Config{Host: srv.URL, TLSClientConfig: rest.TLSClientConfig{CAData: ca}, Dial: part.dial}
	if _, err := x509.ParseCertificate(srv.Certificate().Raw); err != nil {
		t.Fatal(err)
	}
	cs, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}

	tr := New(nil, nil)
	pods := tr.Watch("pods")
	var (
		mu          sync.Mutex
		handlerErrs []string
		callErrs    []string
	)
	inner := cache.NewListWatchFromClient(cs.CoreV1().RESTClient(), "pods", metav1.NamespaceAll, fields.Everything())
	// The P5.2 policy cache's wrapper: report the error of each call.
	reporting := &cache.ListWatch{
		ListWithContextFunc: func(ctx context.Context, o metav1.ListOptions) (runtime.Object, error) {
			obj, err := inner.ListWithContext(ctx, o)
			if err != nil {
				mu.Lock()
				callErrs = append(callErrs, "list: "+err.Error())
				mu.Unlock()
			}
			return obj, err
		},
		WatchFuncWithContext: func(ctx context.Context, o metav1.ListOptions) (watch.Interface, error) {
			w, err := inner.WatchWithContext(ctx, o)
			if err != nil {
				mu.Lock()
				callErrs = append(callErrs, "watch: "+err.Error())
				mu.Unlock()
			}
			return w, err
		},
	}
	inf := cache.NewSharedIndexInformer(pods.Wrap(reporting), &corev1.Pod{}, 0, cache.Indexers{})
	if err := inf.SetWatchErrorHandlerWithContext(func(ctx context.Context, r *cache.Reflector, err error) {
		mu.Lock()
		handlerErrs = append(handlerErrs, err.Error())
		mu.Unlock()
	}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go inf.Run(ctx.Done())
	if !cache.WaitForCacheSync(ctx.Done(), inf.HasSynced) {
		t.Fatal("no sync")
	}
	_, err = cs.CoreV1().Nodes().Get(ctx, "n", metav1.GetOptions{})
	tr.Heartbeat(err)
	if err := tr.Err(); err != nil {
		t.Fatalf("not fresh after sync: %v", err)
	}

	part.set(true)
	cut := time.Now()
	established := func() bool {
		tr.mu.Lock()
		defer tr.mu.Unlock()
		return pods.established
	}
	deadline := cut.Add(10 * time.Second)
	for established() && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if established() {
		t.Fatal("the wrapped watch channel did not close after the HTTP/2 health check")
	}
	closedAfter := time.Since(cut)
	mu.Lock()
	handlersAtClose, callsAtClose := len(handlerErrs), len(callErrs)
	mu.Unlock()

	// A bounded wait: the re-dial times out (4 s here, 30 s in client-go).
	time.Sleep(7 * time.Second)
	mu.Lock()
	t.Logf("watch channel closed %.1f s after the cut (health check 2 s + 1 s); at that moment: %d error-handler calls, %d failed calls", closedAfter.Seconds(), handlersAtClose, callsAtClose)
	t.Logf("%.1f s after the cut: error handler %d %q; failed List/Watch calls %d %q", time.Since(cut).Seconds(), len(handlerErrs), handlerErrs, len(callErrs), callErrs)
	if handlersAtClose != 0 || callsAtClose != 0 {
		t.Errorf("an error callback fired when the watch ended: the diagnosis no longer holds")
	}
	mu.Unlock()
	if closedAfter > 6*time.Second {
		t.Errorf("channel closed %s after the cut", closedAfter)
	}

	part.set(false)
	eventuallyReal(t, 30*time.Second, "watch re-established after the lift", established)
	var msgs []string
	mu.Lock()
	msgs = append(msgs, handlerErrs...)
	mu.Unlock()
	if s := strings.Join(msgs, "; "); s != "" {
		t.Logf("error handler calls in all: %s", s)
	}
}

func eventuallyReal(t *testing.T, d time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(50 * time.Millisecond)
	}
}
