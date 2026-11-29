package certminter

import (
	"io"
	"log/slog"
	"testing"
	"time"

	discovery "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	"google.golang.org/grpc"
)

type fakeStream struct {
	grpc.ServerStream
	reqs  chan *discovery.DeltaDiscoveryRequest
	resps chan *discovery.DeltaDiscoveryResponse
}

func (f *fakeStream) Recv() (*discovery.DeltaDiscoveryRequest, error) {
	r, ok := <-f.reqs
	if !ok {
		return nil, io.EOF
	}
	return r, nil
}

func (f *fakeStream) Send(r *discovery.DeltaDiscoveryResponse) error {
	f.resps <- r
	return nil
}

// Names on one stream are answered independently: a slow mint does not
// hold up the response for another name, and a refused name is removed.
func TestSDSAnswersEachNameWhenReady(t *testing.T) {
	release := make(chan struct{})
	m := &Minter{Pool: fixedPool{newPool(t)}}
	m.beforeSign = func(name string) {
		if name == "slow.example.com" {
			<-release
		}
	}
	st := &fakeStream{reqs: make(chan *discovery.DeltaDiscoveryRequest, 1), resps: make(chan *discovery.DeltaDiscoveryResponse, 4)}
	s := &SDS{Minter: m, Log: slog.New(slog.DiscardHandler)}
	done := make(chan error, 1)
	go func() { done <- s.DeltaSecrets(st) }()
	st.reqs <- &discovery.DeltaDiscoveryRequest{TypeUrl: SecretTypeURL,
		ResourceNamesSubscribe: []string{"slow.example.com", "fast.example.com", "1.2.3.4"}}
	got := map[string]bool{}
	for range 2 {
		select {
		case r := <-st.resps:
			for _, res := range r.GetResources() {
				got[res.GetName()] = true
			}
			for _, n := range r.GetRemovedResources() {
				got["removed:"+n] = true
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("only %v answered while one mint was slow", got)
		}
	}
	if !got["fast.example.com"] || !got["removed:1.2.3.4"] {
		t.Fatalf("answered %v", got)
	}
	close(release)
	select {
	case r := <-st.resps:
		if len(r.GetResources()) != 1 || r.GetResources()[0].GetName() != "slow.example.com" || r.GetNonce() == "" {
			t.Fatalf("response %v", r)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("slow name never answered")
	}
	close(st.reqs)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
