package dnsrelay

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/boxeai/boxe/api/v1alpha1"
	"github.com/boxeai/boxe/internal/policy"
	"github.com/boxeai/boxe/internal/sandboxbinding"
)

const testNS = "team"

type fakePolicies struct {
	mu   sync.Mutex
	pols []*v1alpha1.EgressPolicy
	err  error
}

func (f *fakePolicies) Policy(ns string, labels map[string]string) (*policy.Policy, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	sel, _ := policy.Select(f.pols, ns, labels)
	return policy.Compile(sel), nil
}

func (f *fakePolicies) set(pols ...*v1alpha1.EgressPolicy) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pols, f.err = pols, nil
}

func egress(name string, rules ...v1alpha1.EgressRule) *v1alpha1.EgressPolicy {
	return &v1alpha1.EgressPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: testNS, Name: name},
		Spec:       v1alpha1.EgressPolicySpec{Rules: rules},
	}
}

func https(hosts ...string) v1alpha1.EgressRule {
	var hs []v1alpha1.HostPattern
	for _, h := range hosts {
		hs = append(hs, v1alpha1.HostPattern(h))
	}
	return v1alpha1.EgressRule{HTTPS: &v1alpha1.HTTPSRule{Hosts: hs}}
}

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
			t.Fatalf("event %q: %v", l, err)
		}
		out = append(out, m)
	}
	return out
}

type upstream struct {
	addr    netip.AddrPort
	mu      sync.Mutex
	handler func(q []byte) [][]byte
	queries [][]byte
}

func newUpstream(t testing.TB, h func(q []byte) [][]byte) *upstream {
	t.Helper()
	u := &upstream{handler: h}
	var udp net.PacketConn
	var tcp net.Listener
	for range 20 {
		var err error
		if udp, err = net.ListenPacket("udp4", "127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		ap := udp.LocalAddr().(*net.UDPAddr).AddrPort()
		if tcp, err = net.Listen("tcp4", ap.String()); err == nil {
			u.addr = ap
			break
		}
		_ = udp.Close()
	}
	if tcp == nil {
		t.Fatal("no matching UDP+TCP port")
	}
	t.Cleanup(func() { _ = udp.Close(); _ = tcp.Close() })
	go func() {
		buf := make([]byte, maxMessage)
		for {
			n, from, err := udp.ReadFrom(buf)
			if err != nil {
				return
			}
			q := append([]byte(nil), buf[:n]...)
			u.mu.Lock()
			u.queries = append(u.queries, q)
			u.mu.Unlock()
			for _, resp := range u.handler(q) {
				_, _ = udp.WriteTo(resp, from)
			}
		}
	}()
	go func() {
		for {
			c, err := tcp.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				var l [2]byte
				if _, err := io.ReadFull(c, l[:]); err != nil {
					return
				}
				q := make([]byte, binary.BigEndian.Uint16(l[:]))
				if _, err := io.ReadFull(c, q); err != nil {
					return
				}
				u.mu.Lock()
				u.queries = append(u.queries, q)
				u.mu.Unlock()
				for _, resp := range u.handler(q) {
					frame := make([]byte, 2+len(resp))
					binary.BigEndian.PutUint16(frame, uint16(len(resp)))
					copy(frame[2:], resp)
					_, _ = c.Write(frame)
				}
			}()
		}
	}()
	return u
}

func makeQuery(t *testing.T, id uint16, name string, typ dnsmessage.Type) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, RecursionDesired: true})
	if err := b.StartQuestions(); err != nil {
		t.Fatal(err)
	}
	if err := b.Question(dnsmessage.Question{
		Name:  dnsmessage.MustNewName(name),
		Type:  typ,
		Class: dnsmessage.ClassINET,
	}); err != nil {
		t.Fatal(err)
	}
	out, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func aReply(q []byte, ip [4]byte) []byte {
	var p dnsmessage.Parser
	hdr, _ := p.Start(q)
	qs, _ := p.AllQuestions()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{
		ID: hdr.ID, Response: true, RecursionDesired: true, RecursionAvailable: true,
	})
	_ = b.StartQuestions()
	_ = b.Question(qs[0])
	_ = b.StartAnswers()
	_ = b.AResource(dnsmessage.ResourceHeader{Name: qs[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.AResource{A: ip})
	out, _ := b.Finish()
	return out
}

func testBinding() sandboxbinding.Binding {
	return sandboxbinding.Binding{
		State:           sandboxbinding.Bound,
		Namespace:       testNS,
		SandboxName:     "alice",
		SandboxUID:      "sbx-uid",
		PodName:         "alice",
		PodUID:          "pod-uid",
		IdentityName:    "alice",
		SPIFFEID:        "spiffe://boxe.local/ns/team/sandbox/alice",
		SelectionLabels: map[string]string{"boxe.ai/sandbox": "alice"},
	}
}

func TestRelayPolicyAndForwarding(t *testing.T) {
	up := newUpstream(t, func(q []byte) [][]byte {
		return [][]byte{aReply(q, [4]byte{198, 51, 100, 1})}
	})
	pols := &fakePolicies{}
	pols.set(egress("allow-example", https("example.com")))
	buf := &syncBuffer{}
	ev := &Events{W: buf, Instance: "boxe-egress-0", Now: func() time.Time { return time.Unix(1700000000, 0).UTC() }}
	r := New(Config{Upstreams: []netip.AddrPort{up.addr}, Policies: pols, Events: ev})
	b := testBinding()

	// Allowed UDP query: forwarded, Guest ID restored.
	q := makeQuery(t, 0x1234, "example.com.", dnsmessage.TypeA)
	ans := r.Handle(context.Background(), b, q, "udp")
	var p dnsmessage.Parser
	hdr, err := p.Start(ans)
	if err != nil || hdr.ID != 0x1234 || hdr.RCode != dnsmessage.RCodeSuccess {
		t.Fatalf("allowed UDP: hdr=%+v err=%v", hdr, err)
	}

	// Allowed TCP query.
	ansTCP := r.Handle(context.Background(), b, makeQuery(t, 0x5678, "example.com.", dnsmessage.TypeA), "tcp")
	hdr, err = p.Start(ansTCP)
	if err != nil || hdr.ID != 0x5678 || hdr.RCode != dnsmessage.RCodeSuccess {
		t.Fatalf("allowed TCP: hdr=%+v err=%v", hdr, err)
	}

	// Denied name: NXDOMAIN with TTL-0 root SOA, never hits upstream.
	before := len(up.queries)
	denied := r.Handle(context.Background(), b, makeQuery(t, 0x2222, "evil.example.", dnsmessage.TypeA), "udp")
	if len(up.queries) != before {
		t.Fatal("denied query reached upstream")
	}
	hdr, err = p.Start(denied)
	if err != nil || hdr.RCode != dnsmessage.RCodeNameError {
		t.Fatalf("denied: hdr=%+v err=%v", hdr, err)
	}
	_, _ = p.AllQuestions()
	_, _ = p.AllAnswers()
	auths, err := p.AllAuthorities()
	if err != nil || len(auths) != 1 || auths[0].Header.TTL != 0 || auths[0].Header.Type != dnsmessage.TypeSOA {
		t.Fatalf("expected TTL-0 SOA, got %+v err=%v", auths, err)
	}

	// Policy error: SERVFAIL.
	pols.err = errors.New("stale")
	sf := r.Handle(context.Background(), b, q, "udp")
	hdr, err = p.Start(sf)
	if err != nil || hdr.RCode != dnsmessage.RCodeServerFailure {
		t.Fatalf("policy error: hdr=%+v err=%v", hdr, err)
	}

	// Check emitted decision events.
	evs := buf.events(t)
	if len(evs) != 4 {
		t.Fatalf("got %d events, want 4", len(evs))
	}
	if evs[0]["component"] != "dns-relay" || evs[0]["stage"] != "dns" || evs[0]["decision"] != "allow" || evs[0]["reason"] != "name_covered" {
		t.Fatalf("event[0] = %+v", evs[0])
	}
	if evs[2]["decision"] != "deny" || evs[2]["reason"] != "name_not_covered" {
		t.Fatalf("event[2] = %+v", evs[2])
	}
	if evs[3]["decision"] != "deny" || evs[3]["reason"] != "policy_unknown" {
		t.Fatalf("event[3] = %+v", evs[3])
	}
}

func TestRelayMalformedAndRefused(t *testing.T) {
	r := New(Config{Policies: &fakePolicies{}})
	b := testBinding()

	// Too short: nil reply.
	if out := r.Handle(context.Background(), b, []byte{1, 2, 3}, "udp"); out != nil {
		t.Fatalf("short query got %x, want nil", out)
	}
	// AXFR: REFUSED.
	out := r.Handle(context.Background(), b, makeQuery(t, 0x3333, "example.com.", dnsmessage.TypeAXFR), "udp")
	var p dnsmessage.Parser
	hdr, err := p.Start(out)
	if err != nil || hdr.RCode != dnsmessage.RCodeRefused {
		t.Fatalf("AXFR: hdr=%+v err=%v", hdr, err)
	}
}

func TestResolvConfUpstreams(t *testing.T) {
	rc := ResolvConfUpstreams(strings.NewReader("# comment\nnameserver 10.96.0.10\nnameserver ::1\nnameserver 8.8.8.8\n"))
	if len(rc) != 2 || rc[0] != netip.MustParseAddrPort("10.96.0.10:53") || rc[1] != netip.MustParseAddrPort("8.8.8.8:53") {
		t.Fatalf("ResolvConfUpstreams: %v", rc)
	}
}

type qopt struct {
	id     uint16
	typ    dnsmessage.Type
	class  dnsmessage.Class
	opcode dnsmessage.OpCode
	edns   uint16
}

func buildQuery(t testing.TB, name string, o qopt) []byte {
	t.Helper()
	if !strings.HasSuffix(name, ".") {
		name += "."
	}
	if o.typ == 0 {
		o.typ = dnsmessage.TypeA
	}
	if o.class == 0 {
		o.class = dnsmessage.ClassINET
	}
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: o.id, OpCode: o.opcode, RecursionDesired: true})
	if err := b.StartQuestions(); err != nil {
		t.Fatal(err)
	}
	if err := b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: o.typ, Class: o.class}); err != nil {
		t.Fatal(err)
	}
	if o.edns > 0 {
		_ = b.StartAdditionals()
		var h dnsmessage.ResourceHeader
		_ = h.SetEDNS0(int(o.edns), dnsmessage.RCodeSuccess, false)
		_ = b.OPTResource(h, dnsmessage.OPTResource{})
	}
	out, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func answerA(q []byte, ttl uint32) []byte {
	var p dnsmessage.Parser
	hdr, _ := p.Start(q)
	qs, _ := p.AllQuestions()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: hdr.ID, Response: true, RecursionDesired: true, RecursionAvailable: true})
	_ = b.StartQuestions()
	_ = b.Question(qs[0])
	_ = b.StartAnswers()
	_ = b.AResource(dnsmessage.ResourceHeader{Name: qs[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: ttl}, dnsmessage.AResource{A: [4]byte{198, 51, 100, 1}})
	out, _ := b.Finish()
	return out
}

func rcodeAnswer(q []byte, rcode dnsmessage.RCode) []byte {
	var p dnsmessage.Parser
	hdr, _ := p.Start(q)
	qs, _ := p.AllQuestions()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: hdr.ID, Response: true, RecursionDesired: true, RecursionAvailable: true, RCode: rcode})
	_ = b.StartQuestions()
	_ = b.Question(qs[0])
	out, _ := b.Finish()
	return out
}

func echoA(q []byte) [][]byte { return [][]byte{answerA(q, 60)} }

func (u *upstream) count() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return len(u.queries)
}

func (s *syncBuffer) reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.b.Reset()
}

type harness struct {
	up     *upstream
	relay  *Relay
	events *syncBuffer
}

func newHarness(t testing.TB, h func([]byte) [][]byte, pols ...*v1alpha1.EgressPolicy) *harness {
	t.Helper()
	up := newUpstream(t, h)
	ps := &fakePolicies{}
	ps.set(pols...)
	buf := &syncBuffer{}
	ev := &Events{W: buf, Instance: "boxe-egress-0"}
	return &harness{up: up, relay: New(Config{Upstreams: []netip.AddrPort{up.addr}, Policies: ps, Events: ev}), events: buf}
}

func TestRelayLocalhostBlocked(t *testing.T) {
	h := newHarness(t, echoA, egress("wild", https("*")))
	b := testBinding()
	for _, qname := range []string{"localhost.", "LOCALHOST.", "api.localhost."} {
		ans := h.relay.Handle(context.Background(), b, makeQuery(t, 0x1111, qname, dnsmessage.TypeA), "udp")
		var p dnsmessage.Parser
		hdr, err := p.Start(ans)
		if err != nil || hdr.RCode != dnsmessage.RCodeNameError {
			t.Fatalf("%s: got hdr=%+v err=%v, want NXDOMAIN", qname, hdr, err)
		}
	}
	if h.up.count() != 0 {
		t.Fatalf("localhost query reached upstream %d times", h.up.count())
	}
}
