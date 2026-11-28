package egress

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"testing"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	accesslogv3 "github.com/envoyproxy/go-control-plane/envoy/data/accesslog/v3"
	discovery "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	lds "github.com/envoyproxy/go-control-plane/envoy/service/listener/v3"
	rpcstatus "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/samueltorres/boxe/api/v1alpha1"
	"github.com/samueltorres/boxe/internal/policy"
)

func logEntry(typ accesslogv3.AccessLogType, connected bool, fs map[string]string) *accesslogv3.TCPAccessLogEntry {
	objs := map[string]*anypb.Any{}
	for k, v := range fs {
		objs[k], _ = anypb.New(wrapperspb.String(v))
	}
	c := &accesslogv3.AccessLogCommon{AccessLogType: typ, FilterStateObjects: objs}
	if connected {
		c.UpstreamRemoteAddress = &corev3.Address{Address: &corev3.Address_SocketAddress{SocketAddress: &corev3.SocketAddress{Address: "10.0.0.1"}}}
	}
	return &accesslogv3.TCPAccessLogEntry{CommonProperties: c}
}

func TestAccessLogConnectionEvents(t *testing.T) {
	p := samplePolicy()
	table := NewTable(p)
	tables := &Tables{Recent: time.Minute, Retain: time.Hour}
	tables.SetLive(map[string]Table{table.Key: table}, map[string]*policy.Policy{table.Key: p})
	out := &bytes.Buffer{}
	a := &AccessLog{Tables: tables, Events: &Events{W: out, Instance: "i"}, Log: slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil))}
	sbx, _ := json.Marshal(EventSandbox{SPIFFEID: "spiffe://boxe.local/ns/team/direct/s", Namespace: "team", Name: "s", SandboxName: "s", SandboxUID: "su", PodUID: "pu"})
	base := func(chain, sni, port string) map[string]string {
		m := map[string]string{"dev.boxe.chain": chain, "dev.boxe.policy": table.Key, "dev.boxe.sandbox": string(sbx),
			"dev.boxe.tunnel_id": "t1", "dev.boxe.connect.authority": "203.0.113.10:" + port, "dev.boxe.connect.port": port}
		if sni != "" {
			m["dev.boxe.sni"] = sni
		}
		return m
	}
	for _, tc := range []struct {
		name  string
		entry *accesslogv3.TCPAccessLogEntry
		want  map[string]any // nil: no event
	}{
		{"passthrough connected", logEntry(accesslogv3.AccessLogType_TcpUpstreamConnected, true, base(ChainPassthrough, "pinned.example.com", "8443")),
			map[string]any{"stage": "connection", "decision": "allow", "reason": "rule_matched", "verdict": "Passthrough",
				"policy.name": "a", "rule.index": 1, "rule.type": "tlsPassthrough", "rule.host": "pinned.example.com",
				"destination.sni": "pinned.example.com", "destination.host": "pinned.example.com", "destination.port": 8443,
				"destination.transport": "tls", "tunnel_id": "t1", "sandbox.pod_uid": "pu"}},
		{"passthrough closed after connecting: already reported", logEntry(accesslogv3.AccessLogType_TcpConnectionEnd, true, base(ChainPassthrough, "pinned.example.com", "443")), nil},
		{"passthrough whose upstream never connected", logEntry(accesslogv3.AccessLogType_TcpConnectionEnd, false, base(ChainPassthrough, "q.pass.example.com", "443")),
			map[string]any{"decision": "allow", "rule.host": "*.pass.example.com"}},
		{"not covered", logEntry(accesslogv3.AccessLogType_TcpConnectionEnd, false, base(ChainDenyTLS, "other.org", "443")),
			map[string]any{"decision": "deny", "reason": "not_covered", "verdict": "Deny", "policy": nil, "rule": nil, "destination.sni": "other.org"}},
		{"rejected policy", logEntry(accesslogv3.AccessLogType_TcpConnectionEnd, false, base(ChainDenyTLS, "x.svc.example.com", "443")),
			map[string]any{"decision": "deny", "reason": "policy_rejected", "policy.rejected": true, "rule.host": "x.svc.example.com"}},
		{"no server name", logEntry(accesslogv3.AccessLogType_TcpConnectionEnd, false, base(ChainSNIMissing, "", "443")),
			map[string]any{"reason": "sni_missing", "destination.sni": nil, "destination.transport": "tls"}},
		{"unknown protocol", logEntry(accesslogv3.AccessLogType_TcpConnectionEnd, false, base(ChainProtocol, "", "22")),
			map[string]any{"reason": "protocol_unsupported", "destination.transport": nil, "destination.port": 22}},
		{"unknown policy key", logEntry(accesslogv3.AccessLogType_TcpConnectionEnd, false, base(ChainPolicyUnknown, "a", "443")),
			map[string]any{"reason": "policy_unknown"}},
		{"periodic entry", logEntry(accesslogv3.AccessLogType_TcpPeriodic, true, base(ChainPassthrough, "pinned.example.com", "443")), nil},
		{"deny chain's connected entry", logEntry(accesslogv3.AccessLogType_TcpUpstreamConnected, true, base(ChainDenyTLS, "other.org", "443")), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out.Reset()
			a.entry(tc.entry)
			h := &harness{out: out}
			evs := h.events(t)
			if tc.want == nil {
				if len(evs) != 0 {
					t.Fatalf("emitted %v", evs)
				}
				return
			}
			if len(evs) != 1 {
				t.Fatalf("%d events", len(evs))
			}
			expectFields(t, evs[0], tc.want)
		})
	}
}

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
	case <-done:
		t.Fatal("Ensure returned before the ACK")
	case <-time.After(50 * time.Millisecond):
	}
	// A NACK does not acknowledge.
	_ = stream.Send(&discovery.DiscoveryRequest{TypeUrl: ListenerTypeURL, VersionInfo: r1.VersionInfo, ResponseNonce: r2.Nonce,
		ErrorDetail: &rpcstatus.Status{Code: 3, Message: "rejected"}})
	select {
	case <-done:
		t.Fatal("Ensure returned on a request for the old version")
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
