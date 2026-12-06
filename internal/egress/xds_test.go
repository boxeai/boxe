package egress

import (
	"bytes"
	"context"
	"log/slog"
	"net"
	"testing"
	"time"

	discovery "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	lds "github.com/envoyproxy/go-control-plane/envoy/service/listener/v3"
	rpcstatus "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"

	"github.com/samueltorres/boxe/api/v1alpha1"
	"github.com/samueltorres/boxe/internal/policy"
)

func TestTablesEnsureWaitsForAck(t *testing.T) {
	tables := &Tables{Recent: time.Minute, Retain: time.Hour}
	p := samplePolicy()
	table := NewTable(p)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if err := tables.Ensure(ctx, table, p); err == nil {
		t.Fatal("Ensure returned without an ACK")
	}
	snap, _ := tables.Current()
	if !snap.Keys[table.Key] {
		t.Fatal("table not in the snapshot")
	}
	tables.Acked("0") // not the current version
	tables.Acked(snap.Version)
	if err := tables.Ensure(context.Background(), table, p); err != nil {
		t.Fatal(err)
	}
	if got, ok := tables.Policy(table.Key); !ok || got != p {
		t.Fatal("policy not kept by key")
	}
	// Unused handed-out tables expire.
	clock := time.Now().Add(time.Hour)
	tables.Now = func() time.Time { return clock }
	tables.Expire()
	if snap2, _ := tables.Current(); snap2.Keys[table.Key] || snap2.Version == snap.Version {
		t.Fatal("expired table still pushed")
	}
}

// TestLDSStream drives the LDS server as Envoy does: subscribe, ACK, get the
// next version on change, NACK.
func TestLDSStream(t *testing.T) {
	tables := &Tables{Recent: time.Minute, Retain: time.Hour}
	lis := bufconn.Listen(1 << 20)
	gs := grpc.NewServer()
	lds.RegisterListenerDiscoveryServiceServer(gs, &LDS{Tables: tables, Log: slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil))})
	go func() { _ = gs.Serve(lis) }()
	defer gs.Stop()
	conn, err := grpc.NewClient("passthrough:///buf", grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return lis.Dial() }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	stream, err := lds.NewListenerDiscoveryServiceClient(conn).StreamListeners(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := stream.Send(&discovery.DiscoveryRequest{TypeUrl: ListenerTypeURL}); err != nil {
		t.Fatal(err)
	}
	r1, err := stream.Recv()
	if err != nil || len(r1.Resources) != 1 {
		t.Fatalf("%v %v", r1, err)
	}
	// A CONNECT for a new policy waits until Envoy has it.
	p := policy.Compile([]*v1alpha1.EgressPolicy{egressPolicy("team", "z", httpsRule(nil, "z.example.com"))})
	table := NewTable(p)
	done := make(chan error, 1)
	go func() { done <- tables.Ensure(context.Background(), table, p) }()
	_ = stream.Send(&discovery.DiscoveryRequest{TypeUrl: ListenerTypeURL, VersionInfo: r1.VersionInfo, ResponseNonce: r1.Nonce})
	r2, err := stream.Recv()
	if err != nil || r2.VersionInfo == r1.VersionInfo {
		t.Fatalf("%v %v", r2, err)
	}
	select {
	case err := <-done:
		t.Fatalf("Ensure returned before the ACK: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	// A NACK does not acknowledge.
	_ = stream.Send(&discovery.DiscoveryRequest{TypeUrl: ListenerTypeURL, VersionInfo: r1.VersionInfo, ResponseNonce: r2.Nonce,
		ErrorDetail: &rpcstatus.Status{Code: 3, Message: "rejected"}})
	select {
	case err := <-done:
		t.Fatalf("Ensure returned on a request for the old version: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	_ = stream.Send(&discovery.DiscoveryRequest{TypeUrl: ListenerTypeURL, VersionInfo: r2.VersionInfo, ResponseNonce: r2.Nonce})
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Ensure did not return after the ACK")
	}
}
