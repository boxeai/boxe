package egress

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/grpc"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/boxeai/boxe/api/v1alpha1"
)

// envoyAcker plays Envoy's side of LDS: it acknowledges every snapshot.
func envoyAcker(ctx context.Context, tables *Tables) {
	for {
		snap, changed := tables.Current()
		if snap != nil {
			tables.Acked(snap.Version)
		}
		select {
		case <-ctx.Done():
			return
		case <-changed:
		}
	}
}

type harness struct {
	w      *world
	srv    *Server
	tables *Tables
	out    *bytes.Buffer
}

func newHarness(t *testing.T, ack bool) *harness {
	t.Helper()
	w := newWorld(t)
	out := &bytes.Buffer{}
	tables := &Tables{Recent: time.Minute, Retain: time.Hour}
	log := slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil))
	if ack {
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		go envoyAcker(ctx, tables)
	}
	return &harness{w: w, out: out, tables: tables, srv: &Server{
		Auth: w.auth(), Tables: tables, Events: &Events{W: out, Instance: "boxe-egress-x", Now: func() time.Time { return now }},
		Log: log, Now: func() time.Time { return now }, TableWait: 200 * time.Millisecond,
	}}
}

func (h *harness) events(t *testing.T) []map[string]any {
	t.Helper()
	var evs []map[string]any
	for _, l := range strings.Split(strings.TrimSpace(h.out.String()), "\n") {
		if l == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("event %q: %v", l, err)
		}
		evs = append(evs, m)
	}
	h.out.Reset()
	return evs
}

func evField(m map[string]any, path string) any {
	var cur any = m
	for _, k := range strings.Split(path, ".") {
		mm, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = mm[k]
	}
	return cur
}

func expectFields(t *testing.T, ev map[string]any, want map[string]any) {
	t.Helper()
	for k, v := range want {
		got := evField(ev, k)
		if v == nil {
			if got != nil {
				t.Errorf("%s = %v, want absent", k, got)
			}
			continue
		}
		if fmtAny(got) != fmtAny(v) {
			t.Errorf("%s = %v, want %v", k, got, v)
		}
	}
	for _, k := range []string{"time", "level", "msg", "schema", "component", "instance", "stage", "decision", "reason", "mode"} {
		if evField(ev, k) == nil {
			t.Errorf("event lacks %s", k)
		}
	}
}

func fmtAny(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func connectAttrs(cert string) map[string]string {
	return map[string]string{"xds.filter_chain_name": ChainConnect, "filter_state['dev.boxe.peer_cert']": cert}
}

var connectHdrs = map[string]string{":method": "CONNECT", ":authority": "203.0.113.10:443", "x-request-id": "tunnel-1"}

func TestConnectAccepted(t *testing.T) {
	h := newHarness(t, true)
	resp := h.srv.handle(context.Background(), connectAttrs(h.w.leaf(t, h.w.id, nil)), connectHdrs)
	if resp.GetImmediateResponse() != nil {
		t.Fatalf("refused: %v", resp)
	}
	md := resp.GetDynamicMetadata().GetFields()[MetadataNamespace].GetStructValue().GetFields()
	if md["identity"].GetStringValue() != "spiffe://boxe.local/ns/research/sandbox/build-7 sbx-uid pod-uid" ||
		md["dialed_port"].GetStringValue() != "443" || !strings.HasPrefix(md["policy"].GetStringValue(), "p-") {
		t.Fatalf("metadata %v", md)
	}
	var sbx EventSandbox
	if err := json.Unmarshal([]byte(md["sandbox"].GetStringValue()), &sbx); err != nil || sbx.SandboxName != "build-7" {
		t.Fatalf("sandbox %v %v", md["sandbox"], err)
	}
	// The key handed out is in a version Envoy acknowledged.
	snap, _ := h.tables.Current()
	if !snap.Keys[md["policy"].GetStringValue()] {
		t.Fatalf("policy key not in the listener")
	}
	evs := h.events(t)
	if len(evs) != 1 {
		t.Fatalf("an accepted CONNECT emitted %d events, want 1", len(evs))
	}
	expectFields(t, evs[0], map[string]any{"stage": "connect", "decision": "allow", "reason": "connect_accepted",
		"tunnel_id": "tunnel-1", "sandbox.sandbox_name": "build-7", "sandbox.pod_uid": "pod-uid", "peer": nil, "verdict": nil,
		"destination.authority": "203.0.113.10:443", "destination.port": 443, "destination.host": nil})
}

func TestConnectRefusedEmitsEvent(t *testing.T) {
	h := newHarness(t, true)
	h.w.cluster.sandboxes["research/build-7"].UID = "re-created"
	resp := h.srv.handle(context.Background(), connectAttrs(h.w.leaf(t, h.w.id, nil)), connectHdrs)
	ir := resp.GetImmediateResponse()
	if ir == nil || ir.GetStatus().GetCode() != 403 || len(ir.GetBody()) != 0 || ir.GetDetails() != deniedDetails {
		t.Fatalf("response %v", resp)
	}
	hv := ir.GetHeaders().GetSetHeaders()
	if len(hv) != 1 || hv[0].GetHeader().GetKey() != DenyReasonHeader || string(hv[0].GetHeader().GetRawValue()) != "sandbox_uid_mismatch" {
		t.Fatalf("headers %v", hv)
	}
	evs := h.events(t)
	if len(evs) != 1 {
		t.Fatalf("%d events", len(evs))
	}
	expectFields(t, evs[0], map[string]any{
		"stage": "connect", "decision": "deny", "reason": "sandbox_uid_mismatch", "mode": "Enforce", "schema": 1,
		"component": "egress-gateway", "instance": "boxe-egress-x", "tunnel_id": "tunnel-1",
		"peer.uri_san": "spiffe://boxe.local/ns/research/sandbox/build-7", "sandbox": nil,
		"destination.authority": "203.0.113.10:443", "destination.port": 443, "time": "2026-11-28T12:00:00.000Z",
	})
	if len(evField(evs[0], "peer.cert_sha256").(string)) != 64 {
		t.Errorf("cert_sha256 %v", evField(evs[0], "peer.cert_sha256"))
	}
}

func TestConnectNoPolicyReportsSandbox(t *testing.T) {
	h := newHarness(t, true)
	h.w.policies.policies = nil
	resp := h.srv.handle(context.Background(), connectAttrs(h.w.leaf(t, h.w.id, nil)), connectHdrs)
	if resp.GetImmediateResponse().GetStatus().GetCode() != 403 {
		t.Fatalf("%v", resp)
	}
	expectFields(t, h.events(t)[0], map[string]any{"reason": "no_egress_policy", "peer": nil,
		"sandbox.spiffe_id": "spiffe://boxe.local/ns/research/sandbox/build-7", "sandbox.sandbox_uid": "sbx-uid", "sandbox.pod_uid": "pod-uid",
		"sandbox.name": "build-7", "sandbox.namespace": "research", "sandbox.claim_uid": "claim-uid"})
}

// Envoy never acknowledging the table is a policy that cannot be
// determined: refused, never handed out.
func TestConnectEnvoyWithoutTable(t *testing.T) {
	h := newHarness(t, false)
	resp := h.srv.handle(context.Background(), connectAttrs(h.w.leaf(t, h.w.id, nil)), connectHdrs)
	ir := resp.GetImmediateResponse()
	if ir.GetStatus().GetCode() != 503 || string(ir.GetHeaders().GetSetHeaders()[0].GetHeader().GetRawValue()) != "policy_unknown" {
		t.Fatalf("%v", resp)
	}
}

func TestConnectPolicyUnknown(t *testing.T) {
	h := newHarness(t, true)
	h.w.policies.err = context.DeadlineExceeded
	resp := h.srv.handle(context.Background(), connectAttrs(h.w.leaf(t, h.w.id, nil)), connectHdrs)
	if ir := resp.GetImmediateResponse(); ir.GetStatus().GetCode() != 503 {
		t.Fatalf("%v", resp)
	}
	expectFields(t, h.events(t)[0], map[string]any{"reason": "policy_unknown", "sandbox.name": "build-7"})
}

func requestAttrs(chain, sni, port string) map[string]string {
	sbx, _ := json.Marshal(EventSandbox{SPIFFEID: "spiffe://boxe.local/ns/research/sandbox/build-7", Namespace: "research",
		Name: "build-7", SandboxName: "build-7", SandboxUID: "sbx-uid", PodUID: "pod-uid", ClaimUID: "claim-uid"})
	return map[string]string{
		"xds.filter_chain_name":                      chain,
		"connection.requested_server_name":           sni,
		"filter_state['dev.boxe.identity']":          "spiffe://boxe.local/ns/research/sandbox/build-7 sbx-uid pod-uid",
		"filter_state['dev.boxe.sandbox']":           string(sbx),
		"filter_state['dev.boxe.tunnel_id']":         "tunnel-1",
		"filter_state['dev.boxe.connect.authority']": "203.0.113.10:" + port,
		"filter_state['dev.boxe.connect.port']":      port,
	}
}

func hdrs(method, authority, path string) map[string]string {
	return map[string]string{":method": method, ":authority": authority, ":path": path, "x-request-id": "req-1", "authorization": "Bearer secret-placeholder"}
}

var messagesRoute = v1alpha1.Route{Methods: []v1alpha1.Method{"POST"}, Paths: []string{"/v1/messages"}}

// withAPIRoutes sets the routes of the world's api.example.com rule; with
// none, routes: [].
func withAPIRoutes(routes ...v1alpha1.Route) func(*world) {
	return func(w *world) {
		if routes == nil {
			routes = []v1alpha1.Route{}
		}
		w.policies.policies[0].Spec.Rules[0].HTTPS.Routes = routes
	}
}

// inAudit puts the world's policy in Audit, after setup.
func inAudit(setup func(*world)) func(*world) {
	return func(w *world) {
		if setup != nil {
			setup(w)
		}
		w.policies.policies[0].Spec.EnforcementMode = v1alpha1.EnforcementModeAudit
	}
}

// withEnforce adds an Enforce policy selecting the Sandbox, after setup.
func withEnforce(setup func(*world), rules ...v1alpha1.EgressRule) func(*world) {
	return func(w *world) {
		setup(w)
		p := egressPolicy("research", "zz-enforce", rules...)
		p.Spec.SandboxSelector = metav1.LabelSelector{}
		w.policies.policies = append(w.policies.policies, p)
	}
}

func TestRequests(t *testing.T) {
	for _, tc := range []struct {
		name    string
		attrs   map[string]string
		hdrs    map[string]string
		setup   func(*world)
		allowed bool
		reason  string
		fields  map[string]any
	}{
		{name: "inspected, allowed", attrs: requestAttrs(ChainMITM, "api.example.com", "443"), hdrs: hdrs("GET", "api.example.com", "/v1/x?token=s3cret#frag"),
			allowed: true, reason: "rule_matched", fields: map[string]any{
				"stage": "request", "verdict": "Inspect", "policy.name": "coding", "policy.namespace": "research", "rule.index": 0,
				"rule.type": "https", "rule.host": "api.example.com", "destination.host": "api.example.com", "destination.sni": "api.example.com",
				"destination.transport": "tls", "destination.port": 443, "destination.authority": "203.0.113.10:443",
				"request.method": "GET", "request.path": "/v1/x", "request.query_present": true, "tunnel_id": "tunnel-1", "request_id": "req-1",
				"sandbox.pod_uid": "pod-uid"}},
		{name: "Host with port and upper case", attrs: requestAttrs(ChainMITM, "api.example.com", "443"), hdrs: hdrs("GET", "API.Example.com:443", "/"),
			allowed: true, reason: "rule_matched", fields: map[string]any{"destination.host": "api.example.com", "request.query_present": false}},
		{name: "Host differs from the server name", attrs: requestAttrs(ChainMITM, "api.example.com", "443"), hdrs: hdrs("GET", "plain.example.com", "/"),
			reason: "host_sni_mismatch", fields: map[string]any{"destination.host": "plain.example.com", "destination.sni": "api.example.com"}},
		{name: "Host covered nowhere", attrs: requestAttrs(ChainMITM, "api.example.com", "443"), hdrs: hdrs("GET", "evil.example.com", "/"),
			reason: "host_sni_mismatch", fields: map[string]any{"verdict": "Deny"}},
		{name: "passthrough host on the inspected leg", attrs: requestAttrs(ChainMITM, "pinned.example.com", "443"), hdrs: hdrs("GET", "pinned.example.com", "/"),
			reason: "not_covered", fields: map[string]any{"verdict": "Passthrough"}},
		{name: "inspected host on another port", attrs: requestAttrs(ChainMITM, "api.example.com", "8443"), hdrs: hdrs("GET", "api.example.com", "/"),
			reason: "not_covered", fields: map[string]any{"destination.port": 8443}},
		{name: "cleartext, allowed", attrs: requestAttrs(ChainCleartext, "", "80"), hdrs: hdrs("POST", "plain.example.com", "/p"),
			allowed: true, reason: "rule_matched", fields: map[string]any{"rule.type": "http", "rule.index": 2, "destination.transport": "cleartext", "destination.sni": nil, "verdict": "Inspect"}},
		{name: "cleartext to an https host", attrs: requestAttrs(ChainCleartext, "", "80"), hdrs: hdrs("GET", "api.example.com", "/"),
			reason: "not_covered"},
		{name: "cleartext IP Host", attrs: requestAttrs(ChainCleartext, "", "80"), hdrs: hdrs("GET", "203.0.113.10", "/"),
			reason: "not_covered"},
		{name: "no Host", attrs: requestAttrs(ChainCleartext, "", "80"), hdrs: hdrs("GET", "", "/"), reason: "request_malformed"},
		{name: "invalid Host", attrs: requestAttrs(ChainCleartext, "", "80"), hdrs: hdrs("GET", "a..b", "/"), reason: "request_malformed"},
		{name: "CONNECT inside the tunnel", attrs: requestAttrs(ChainCleartext, "", "80"), hdrs: hdrs("CONNECT", "plain.example.com:80", ""), reason: "request_malformed"},
		{name: "WebSocket handshake", attrs: requestAttrs(ChainMITM, "api.example.com", "443"),
			hdrs: func() map[string]string {
				h := hdrs("GET", "api.example.com", "/ws")
				h["upgrade"] = "WebSocket"
				return h
			}(),
			allowed: true, reason: "rule_matched", fields: map[string]any{"request.upgrade": "websocket"}},
		{name: "pod gone since the CONNECT", attrs: requestAttrs(ChainMITM, "api.example.com", "443"), hdrs: hdrs("GET", "api.example.com", "/"),
			setup: func(w *world) { delete(w.cluster.pods, "research/build-7") }, reason: "policy_unknown", fields: map[string]any{"sandbox.pod_uid": "pod-uid"}},
		{name: "Sandbox re-created since the CONNECT", attrs: requestAttrs(ChainMITM, "api.example.com", "443"), hdrs: hdrs("GET", "api.example.com", "/"),
			setup: func(w *world) { w.cluster.sandboxes["research/build-7"].UID = "new" }, reason: "policy_unknown"},
		{name: "policies unknown", attrs: requestAttrs(ChainMITM, "api.example.com", "443"), hdrs: hdrs("GET", "api.example.com", "/"),
			setup: func(w *world) { w.policies.err = context.Canceled }, reason: "policy_unknown"},
		{name: "policy change since the CONNECT applies", attrs: requestAttrs(ChainMITM, "api.example.com", "443"), hdrs: hdrs("GET", "api.example.com", "/"),
			setup: func(w *world) { w.policies.policies[0].Spec.Rules = w.policies.policies[0].Spec.Rules[1:] }, reason: "not_covered"},
		{name: "rejected policy", attrs: requestAttrs(ChainMITM, "api.example.com", "443"), hdrs: hdrs("GET", "api.example.com", "/"),
			setup: func(w *world) {
				p := egressPolicy("research", "conflict", passRule([]v1alpha1.Port{443}, "api.example.com"))
				p.Spec.SandboxSelector = metav1.LabelSelector{}
				w.policies.policies = append(w.policies.policies, p)
			}, reason: "policy_rejected", fields: map[string]any{"policy.rejected": true, "rule.host": "api.example.com"}},
		{name: "route matched", attrs: requestAttrs(ChainMITM, "api.example.com", "443"), hdrs: hdrs("POST", "api.example.com", "/v1/messages?beta=1"),
			setup: withAPIRoutes(messagesRoute), allowed: true, reason: "rule_matched",
			fields: map[string]any{"verdict": "Inspect", "rule.index": 0, "rule.type": "https", "request.path": "/v1/messages", "request.query_present": true}},
		{name: "route: other path", attrs: requestAttrs(ChainMITM, "api.example.com", "443"), hdrs: hdrs("POST", "api.example.com", "/v1/admin"),
			setup: withAPIRoutes(messagesRoute), reason: "route_not_matched",
			fields: map[string]any{"verdict": "Inspect", "policy.name": "coding", "rule.index": 0, "rule.type": "https", "rule.host": "api.example.com",
				"policy.rejected": nil, "request.method": "POST", "request.path": "/v1/admin"}},
		{name: "route: other method", attrs: requestAttrs(ChainMITM, "api.example.com", "443"), hdrs: hdrs("GET", "api.example.com", "/v1/messages"),
			setup: withAPIRoutes(messagesRoute), reason: "route_not_matched", fields: map[string]any{"verdict": "Inspect"}},
		{name: "route: allowed path only in the query", attrs: requestAttrs(ChainMITM, "api.example.com", "443"), hdrs: hdrs("POST", "api.example.com", "/v1/admin?/v1/messages"),
			setup: withAPIRoutes(messagesRoute), reason: "route_not_matched"},
		{name: "route: non-canonical path", attrs: requestAttrs(ChainMITM, "api.example.com", "443"), hdrs: hdrs("POST", "api.example.com", "/v1/x/%2E%2E/messages"),
			setup: withAPIRoutes(messagesRoute), reason: "path_not_canonical",
			fields: map[string]any{"verdict": "Inspect", "rule.index": 0, "request.path": "/v1/x/%2E%2E/messages"}},
		{name: "routes: [] allows nothing", attrs: requestAttrs(ChainMITM, "api.example.com", "443"), hdrs: hdrs("GET", "api.example.com", "/"),
			setup: withAPIRoutes(), reason: "route_not_matched"},
		{name: "cleartext route denial", attrs: requestAttrs(ChainCleartext, "", "80"), hdrs: hdrs("DELETE", "plain.example.com", "/p"),
			setup: func(w *world) {
				w.policies.policies[0].Spec.Rules[2].HTTP.Routes = []v1alpha1.Route{{Methods: []v1alpha1.Method{"POST"}}}
			}, reason: "route_not_matched", fields: map[string]any{"rule.type": "http", "rule.index": 2, "destination.transport": "cleartext"}},
		{name: "cleartext route, paths omitted", attrs: requestAttrs(ChainCleartext, "", "80"), hdrs: hdrs("POST", "plain.example.com", "/any/path"),
			setup: func(w *world) {
				w.policies.policies[0].Spec.Rules[2].HTTP.Routes = []v1alpha1.Route{{Methods: []v1alpha1.Method{"POST"}}}
			}, allowed: true, reason: "rule_matched"},
		// Audit.
		{name: "audit: route matched", attrs: requestAttrs(ChainMITM, "api.example.com", "443"), hdrs: hdrs("POST", "api.example.com", "/v1/messages"),
			setup: inAudit(withAPIRoutes(messagesRoute)), allowed: true, reason: "rule_matched",
			fields: map[string]any{"mode": "Audit", "would_deny": nil, "verdict": "Inspect", "rule.index": 0}},
		{name: "audit: route miss is allowed and would deny", attrs: requestAttrs(ChainMITM, "api.example.com", "443"), hdrs: hdrs("POST", "api.example.com", "/v1/admin"),
			setup: inAudit(withAPIRoutes(messagesRoute)), allowed: true, reason: "route_not_matched",
			fields: map[string]any{"mode": "Audit", "would_deny": true, "verdict": "Inspect", "policy.name": "coding", "rule.index": 0, "rule.host": "api.example.com"}},
		{name: "audit: non-canonical path is allowed and would deny", attrs: requestAttrs(ChainMITM, "api.example.com", "443"), hdrs: hdrs("POST", "api.example.com", "/v1/%2e%2e/messages"),
			setup: inAudit(withAPIRoutes(messagesRoute)), allowed: true, reason: "path_not_canonical",
			fields: map[string]any{"mode": "Audit", "would_deny": true}},
		{name: "audit: routes: [] would deny", attrs: requestAttrs(ChainCleartext, "", "80"), hdrs: hdrs("GET", "plain.example.com", "/p"),
			setup: inAudit(func(w *world) { w.policies.policies[0].Spec.Rules[2].HTTP.Routes = []v1alpha1.Route{} }), allowed: true, reason: "route_not_matched",
			fields: map[string]any{"mode": "Audit", "would_deny": true, "rule.type": "http"}},
		{name: "audit: unnamed host stays denied", attrs: requestAttrs(ChainCleartext, "", "80"), hdrs: hdrs("GET", "other.example.com", "/"),
			setup: inAudit(nil), reason: "not_covered", fields: map[string]any{"mode": "Enforce", "would_deny": nil}},
		{name: "audit: Host differs from the server name stays denied", attrs: requestAttrs(ChainMITM, "api.example.com", "443"), hdrs: hdrs("GET", "plain.example.com", "/"),
			setup: inAudit(nil), reason: "host_sni_mismatch", fields: map[string]any{"would_deny": nil}},
		{name: "audit: an Enforce policy on the host takes precedence", attrs: requestAttrs(ChainMITM, "api.example.com", "443"), hdrs: hdrs("GET", "api.example.com", "/v1/messages"),
			setup:  withEnforce(inAudit(nil), v1alpha1.EgressRule{HTTPS: &v1alpha1.HTTPSRule{Hosts: hosts("api.example.com"), Routes: []v1alpha1.Route{messagesRoute}}}),
			reason: "route_not_matched", fields: map[string]any{"mode": "Enforce", "would_deny": nil, "policy.name": "zz-enforce"}},
		{name: "audit: an Enforce wildcard takes precedence over an Audit exact name", attrs: requestAttrs(ChainMITM, "api.example.com", "443"), hdrs: hdrs("GET", "api.example.com", "/"),
			setup:  withEnforce(inAudit(nil), v1alpha1.EgressRule{HTTPS: &v1alpha1.HTTPSRule{Hosts: hosts("*.example.com"), Routes: []v1alpha1.Route{}}}),
			reason: "route_not_matched", fields: map[string]any{"mode": "Enforce", "rule.host": "*.example.com"}},
		{name: "audit: a rejected Audit policy denies", attrs: requestAttrs(ChainMITM, "api.example.com", "443"), hdrs: hdrs("GET", "api.example.com", "/"),
			setup:  withEnforce(inAudit(nil), passRule([]v1alpha1.Port{443}, "api.example.com")),
			reason: "policy_rejected", fields: map[string]any{"policy.rejected": true, "would_deny": nil}},
		{name: "no identity in filter state", attrs: func() map[string]string {
			a := requestAttrs(ChainMITM, "api.example.com", "443")
			delete(a, "filter_state['dev.boxe.identity']")
			return a
		}(), hdrs: hdrs("GET", "api.example.com", "/"), reason: "policy_unknown"},
		{name: "unknown chain", attrs: requestAttrs("egress_passthrough", "api.example.com", "443"), hdrs: hdrs("GET", "api.example.com", "/"), reason: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, true)
			if tc.setup != nil {
				tc.setup(h.w)
			}
			resp := h.srv.handle(context.Background(), tc.attrs, tc.hdrs)
			if tc.reason == "" {
				if resp.GetImmediateResponse().GetStatus().GetCode() != 403 {
					t.Fatalf("%v", resp)
				}
				return
			}
			ir := resp.GetImmediateResponse()
			if tc.allowed {
				if ir != nil {
					t.Fatalf("refused: %v", ir)
				}
				host := resp.GetDynamicMetadata().GetFields()[MetadataNamespace].GetStructValue().GetFields()["host"].GetStringValue()
				if host == "" || strings.ToLower(host) != host {
					t.Fatalf("dial host %q", host)
				}
			} else if ir.GetStatus().GetCode() != 403 || string(ir.GetHeaders().GetSetHeaders()[0].GetHeader().GetRawValue()) != tc.reason {
				t.Fatalf("response %v", resp)
			}
			evs := h.events(t)
			if len(evs) != 1 {
				t.Fatalf("%d events", len(evs))
			}
			want := map[string]any{"reason": tc.reason, "decision": map[bool]string{true: "allow", false: "deny"}[tc.allowed], "stage": "request"}
			for k, v := range tc.fields {
				want[k] = v
			}
			expectFields(t, evs[0], want)
			// Header values never appear in an event.
			if b, _ := json.Marshal(evs[0]); strings.Contains(string(b), "secret") {
				t.Fatalf("event leaks a secret: %s", b)
			}
		})
	}
}

func TestProcessStream(t *testing.T) {
	// Only request headers are configured; anything else fails the stream
	// (so Envoy denies).
	h := newHarness(t, true)
	if err := h.srv.Process(&fakeStream{reqs: []*extprocv3.ProcessingRequest{{
		Request: &extprocv3.ProcessingRequest_RequestBody{RequestBody: &extprocv3.HttpBody{}},
	}}}); err == nil {
		t.Fatal("body message accepted")
	}
}

type fakeStream struct {
	grpc.ServerStream
	reqs []*extprocv3.ProcessingRequest
	sent []*extprocv3.ProcessingResponse
}

func (f *fakeStream) Context() context.Context { return context.Background() }
func (f *fakeStream) Recv() (*extprocv3.ProcessingRequest, error) {
	if len(f.reqs) == 0 {
		return nil, io.EOF
	}
	r := f.reqs[0]
	f.reqs = f.reqs[1:]
	return r, nil
}
func (f *fakeStream) Send(r *extprocv3.ProcessingResponse) error {
	f.sent = append(f.sent, r)
	return nil
}
