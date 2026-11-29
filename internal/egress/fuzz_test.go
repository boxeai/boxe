package egress

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/samueltorres/boxe/internal/decisionlog"
	"github.com/samueltorres/boxe/internal/policy"
)

// fuzzEvents decodes the decision events in out, failing on a line that is
// not a JSON object or a Guest-derived field that is not bounded UTF-8.
func fuzzEvents(t *testing.T, out *bytes.Buffer) []map[string]any {
	t.Helper()
	var evs []map[string]any
	for l := range strings.SplitSeq(strings.TrimSpace(out.String()), "\n") {
		if l == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("event %q: %v", l, err)
		}
		for path, max := range map[string]int{
			"destination.host": maxName, "destination.sni": maxName, "destination.authority": maxName,
			"request.method": maxName, "request.path": maxPath, "request.upgrade": maxName,
		} {
			if s, ok := evField(m, path).(string); ok && (len(s) > max || !utf8.ValidString(s)) {
				t.Fatalf("%s is %d bytes (max %d), valid UTF-8 %v", path, len(s), max, utf8.ValidString(s))
			}
		}
		evs = append(evs, m)
	}
	out.Reset()
	return evs
}

// FuzzConnLogLine feeds arbitrary lines of Envoy's connection log (whose
// fields carry the Guest's server name and dialed authority) to the reader.
// A line yields at most one decision event, which is well formed; a deny
// chain is never reported as an allow.
func FuzzConnLogLine(f *testing.F) {
	p := samplePolicy()
	table := NewTable(p)
	for _, r := range []string{
		record(table.Key, "listener", ChainMITM, "api.example.com", "443", ""),
		record(table.Key, "listener", ChainMITM, "x.svc.example.com", "443", ""),
		record(table.Key, "listener", ChainDenyTLS, "evil.example.com", "443", ""),
		record(table.Key, "listener", ChainSNIMissing, "", "443", ""),
		record(table.Key, "listener", ChainProtocol, "", "22", ""),
		record(table.Key, "listener", ChainPolicyUnknown, "api.example.com", "443", ""),
		record(table.Key, "listener", ChainPassthrough, "pinned.example.com", "443", ""),
		record(table.Key, "connected", ChainPassthrough, "pinned.example.com", "443", "203.0.113.10:443"),
		record(table.Key, "ended", ChainPassthrough, "pinned.example.com", "443", ""),
		record("unknown-key", "listener", ChainMITM, "API.Example.com.", "443", ""),
		`{"src":"extproc_unavailable","stage":"request"}`,
		`{"src":"listener","chain":"bogus"}`,
		`{"src":"listener","chain":"` + ChainMITM + `","sni":"` + strings.Repeat("\xff", 300) + `","port":"99999","start":"x"}`,
		`{"src":"listener","chain":"` + ChainMITM + `","sandbox":"{\"spiffe_id\":3}"}`,
		`not json`, `null`, `[]`,
	} {
		f.Add([]byte(r))
	}
	out := &bytes.Buffer{}
	tables := &Tables{Recent: time.Minute, Retain: time.Hour}
	tables.SetLive(map[string]Table{table.Key: table}, map[string]*policy.Policy{table.Key: p})
	reg := prometheus.NewRegistry()
	c := &ConnLog{Tables: tables, Events: &Events{W: out, Instance: "i", Metrics: decisionlog.NewMetrics(reg, "egress-gateway")},
		Metrics: NewConnLogMetrics(reg), Log: slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil))}
	f.Fuzz(func(t *testing.T, line []byte) {
		out.Reset()
		c.line(line)
		evs := fuzzEvents(t, out)
		if len(evs) > 1 {
			t.Fatalf("one record gave %d events", len(evs))
		}
		var r connRecord
		if len(evs) == 0 || json.Unmarshal(line, &r) != nil {
			return
		}
		ev := evs[0]
		if ev["stage"] != StageConnection {
			t.Fatalf("stage %v", ev["stage"])
		}
		if ev["decision"] == "allow" && r.Chain != ChainMITM && r.Chain != ChainPassthrough {
			t.Fatalf("chain %q reported as an allow", r.Chain)
		}
	})
}

// FuzzRequest decides arbitrary requests inside a tunnel (the Guest's
// method, Host, path, Upgrade and server name) on the inspected and the
// cleartext leg. Every request gives exactly one well-formed decision event
// that agrees with the response; an allowed request was allowed by the
// engine for the Host the event names, which on TLS is the server name.
func FuzzRequest(f *testing.F) {
	for _, s := range []struct {
		tls                                 bool
		sni, port, method, host, path, upgr string
	}{
		{true, "api.example.com", "443", "GET", "api.example.com", "/v1/x?token=s3cret#frag", ""},
		{true, "api.example.com", "443", "GET", "API.Example.com:443", "/", "WebSocket"},
		{true, "api.example.com", "443", "GET", "plain.example.com", "/", ""},
		{true, "pinned.example.com", "443", "GET", "pinned.example.com", "/", ""},
		{true, "api.example.com", "8443", "GET", "api.example.com", "/", ""},
		{false, "", "80", "POST", "plain.example.com", "/p", ""},
		{false, "", "80", "GET", "203.0.113.10", "/", ""},
		{false, "", "80", "GET", "[::1]:80", "/", ""},
		{false, "", "80", "CONNECT", "plain.example.com:80", "", ""},
		{false, "", "0", "GET", "plain.example.com", "/", ""},
		{true, "api.example.com.", "443", "GET", "api.example.com.", "/" + strings.Repeat("é", 1500), ""},
		{false, "", "80", "GET", "plain.example.com", "/\xff\xfe", "\xff"},
	} {
		f.Add(s.tls, s.sni, s.port, s.method, s.host, s.path, s.upgr)
	}
	h := newHarness(&testing.T{}, false)
	pol, _ := h.w.policies.Policy("research", h.w.cluster.pods["research/build-7"].Labels)
	f.Fuzz(func(t *testing.T, isTLS bool, sni, port, method, authority, path, upgrade string) {
		chain := ChainCleartext
		if isTLS {
			chain = ChainMITM
		}
		attrs := requestAttrs(chain, sni, port)
		attrs["filter_state['dev.boxe.connect.port']"] = port
		hd := hdrs(method, authority, path)
		if upgrade != "" {
			hd["upgrade"] = upgrade
		}
		h.out.Reset()
		resp := h.srv.handle(context.Background(), attrs, hd)
		evs := fuzzEvents(t, h.out)
		if len(evs) != 1 {
			t.Fatalf("%d events", len(evs))
		}
		ev := evs[0]
		if ev["stage"] != StageRequest {
			t.Fatalf("stage %v", ev["stage"])
		}
		switch r := resp.Response.(type) {
		case *extprocv3.ProcessingResponse_ImmediateResponse:
			hv := r.ImmediateResponse.GetHeaders().GetSetHeaders()
			if ev["decision"] != "deny" || len(hv) != 1 || string(hv[0].GetHeader().GetRawValue()) != ev["reason"] {
				t.Fatalf("refusal %v disagrees with event %v", hv, ev)
			}
		case *extprocv3.ProcessingResponse_RequestHeaders:
			if ev["decision"] != "allow" {
				t.Fatalf("forwarded, event decision %v", ev["decision"])
			}
			host := hostOf(authority)
			norm := strings.ToLower(strings.TrimSuffix(host, "."))
			md := resp.GetDynamicMetadata().GetFields()[MetadataNamespace].GetStructValue().GetFields()["host"].GetStringValue()
			if md != norm || ev["destination"].(map[string]any)["host"] != norm {
				t.Fatalf("forwarded to %q, event host %v, Host %q", md, evField(ev, "destination.host"), authority)
			}
			if isTLS && norm != strings.TrimSuffix(strings.ToLower(sni), ".") {
				t.Fatalf("forwarded Host %q on server name %q", authority, sni)
			}
			p, _ := parsePort(port)
			leg := policy.LegCleartext
			if isTLS {
				leg = policy.LegTLS
			}
			d := pol.DecideRequest(policy.Request{Input: policy.Input{Leg: leg, Host: host, Port: p}, Method: method, Path: path})
			if d.Verdict != policy.Inspect || method == "" || method == "CONNECT" {
				t.Fatalf("forwarded %s %q to %q:%s, engine says %+v", method, path, authority, port, d)
			}
		default:
			t.Fatalf("response %T", resp.Response)
		}
	})
}

// FuzzParseAuthority holds the CONNECT authority check (tunnel step 2) to
// its contract: an accepted authority is exactly a canonical IPv4 address
// and a canonical port 1-65535.
func FuzzParseAuthority(f *testing.F) {
	for _, s := range []string{"203.0.113.10:443", "203.0.113.10:0", "203.0.113.10:0443", "203.0.113.10:+443", "[::1]:443",
		"::ffff:203.0.113.10:443", "203.0.113.010:443", "a.example.com:443", "203.0.113.10", "203.0.113.10:65536", ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, authority string) {
		port, ok := parseAuthority(authority)
		if !ok {
			return
		}
		host, ps, found := strings.Cut(authority, ":")
		addr, err := netip.ParseAddr(host)
		if !found || err != nil || !addr.Is4() || addr.String() != host || port == 0 || strconv.Itoa(int(port)) != ps {
			t.Fatalf("accepted %q as port %d", authority, port)
		}
	})
}

// FuzzParsePeer decodes arbitrary %DOWNSTREAM_PEER_CERT% values: no panic,
// a certificate only with its event claims, and those bounded.
func FuzzParsePeer(f *testing.F) {
	w := newWorld(&testing.T{})
	good := w.leaf(&testing.T{}, w.id, nil)
	f.Add(good)
	f.Add(good + "%0A%0A")
	f.Add(good + good)
	f.Add(good[:len(good)/2])
	f.Add("%zz")
	f.Add("-----BEGIN CERTIFICATE-----%0AAAAA%0A-----END CERTIFICATE-----%0A")
	f.Fuzz(func(t *testing.T, encoded string) {
		cert, peer := parsePeer(encoded)
		if cert != nil && peer == nil {
			t.Fatal("certificate without event claims")
		}
		if peer != nil && (len(peer.CertSHA256) != 64 || len(peer.URISAN) > maxName || !utf8.ValidString(peer.URISAN)) {
			t.Fatalf("peer %+v", peer)
		}
	})
}
