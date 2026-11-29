package delivery

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"testing"
	"time"
)

func TestWatchHealth(t *testing.T) {
	now := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	synced := false
	h := &WatchHealth{Synced: func() bool { return synced }, Now: func() time.Time { return now }}
	if h.Healthy() == nil {
		t.Fatal("healthy before sync")
	}
	synced = true
	if err := h.Healthy(); err != nil {
		t.Fatal(err)
	}
	h.Failed(context.Background(), nil, errors.New("watch closed"))
	if h.Healthy() == nil {
		t.Fatal("healthy right after a watch failure")
	}
	now = now.Add(time.Second)
	h.Event()
	if err := h.Healthy(); err != nil {
		t.Fatalf("an event after the failure: %v", err)
	}
	h.Failed(context.Background(), nil, errors.New("again"))
	now = now.Add(WatchFailWindow - time.Second)
	if h.Healthy() == nil {
		t.Fatal("healthy inside the failure window")
	}
	now = now.Add(2 * time.Second)
	if err := h.Healthy(); err != nil {
		t.Fatalf("still failing after the window with no new failure: %v", err)
	}
	var none WatchHealth
	if none.Healthy() == nil {
		t.Fatal("zero WatchHealth is healthy")
	}
}

func TestParseRequest(t *testing.T) {
	mk := func(method, authority string, kv ...string) *http.Request {
		r := &http.Request{Method: method, Host: authority, URL: &url.URL{Host: authority}, ProtoMajor: 2, Header: http.Header{}}
		for i := 0; i+1 < len(kv); i += 2 {
			r.Header.Add(kv[i], kv[i+1])
		}
		return r
	}
	hdrs := []string{HeaderNamespace, "team", HeaderName, "agent-1.v2", HeaderSandboxUID, string(sbxUID)}
	tg, ok := parseRequest(mk("CONNECT", string(podUID)+":8080", hdrs...))
	if !ok || tg != (Target{Namespace: "team", SandboxName: "agent-1.v2", SandboxUID: sbxUID, PodUID: podUID, Port: 8080}) {
		t.Fatalf("good request: %+v %v", tg, ok)
	}
	bad := map[string]*http.Request{
		"upper-case pod UID": mk("CONNECT", "22222222-2222-4222-8222-22222222222A:8080", hdrs...),
		"upper-case sandbox UID": mk("CONNECT", string(podUID)+":8080", HeaderNamespace, "team", HeaderName, "agent-1",
			HeaderSandboxUID, "11111111-1111-4111-8111-11111111111A"),
		"IPv4 authority": mk("CONNECT", "10.244.1.7:8080", hdrs...),
		"empty name":     mk("CONNECT", string(podUID)+":8080", HeaderNamespace, "team", HeaderName, "", HeaderSandboxUID, string(sbxUID)),
		"two names": mk("CONNECT", string(podUID)+":8080", HeaderNamespace, "team", HeaderName, "a", HeaderName, "b",
			HeaderSandboxUID, string(sbxUID)),
		"HTTP/1.1": func() *http.Request { r := mk("CONNECT", string(podUID)+":8080", hdrs...); r.ProtoMajor = 1; return r }(),
		"extended CONNECT": func() *http.Request {
			r := mk("CONNECT", string(podUID)+":8080", hdrs...)
			r.Header.Set(":protocol", "websocket")
			return r
		}(),
		"with a path": func() *http.Request {
			r := mk("CONNECT", string(podUID)+":8080", hdrs...)
			r.URL.Path = "/x"
			return r
		}(),
		"port with sign": mk("CONNECT", string(podUID)+":+80", hdrs...),
	}
	for name, r := range bad {
		if _, ok := parseRequest(r); ok {
			t.Errorf("%s accepted", name)
		}
	}
}

// D98: while boxe-node is stale, every new delivery is refused, even with
// synced caches and no failed watch.
func TestWatchHealthStale(t *testing.T) {
	var stale error = errors.New("boxe-node's view of the API is stale")
	h := &WatchHealth{Synced: func() bool { return true }, Stale: func() error { return stale }}
	if err := h.Healthy(); !errors.Is(err, stale) {
		t.Fatalf("Healthy while stale = %v", err)
	}
	stale = nil
	if err := h.Healthy(); err != nil {
		t.Fatalf("Healthy when fresh = %v", err)
	}
}
