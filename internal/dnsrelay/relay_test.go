package dnsrelay

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/samueltorres/boxe/api/v1alpha1"
	"github.com/samueltorres/boxe/internal/nodeagent"
	"github.com/samueltorres/boxe/internal/policy"
	"github.com/samueltorres/boxe/internal/sandboxbinding"
)

const testNS = "team"

// fakePolicies is a PolicySource over a fixed set of policies, or an error.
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

func passthrough(host string, port int32) v1alpha1.EgressRule {
	return v1alpha1.EgressRule{TLSPassthrough: &v1alpha1.TLSPassthroughRule{
		Hosts: []v1alpha1.HostPattern{v1alpha1.HostPattern(host)}, Ports: []v1alpha1.Port{v1alpha1.Port(port)}}}
}

// syncBuffer collects event lines.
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

func (s *syncBuffer) reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.b.Reset()
}

// upstream is a fake resolver on 127.0.0.1, UDP and TCP on one port. Its
// handler returns the messages to send back for a query, in order.
type upstream struct {
	addr    netip.AddrPort
	mu      sync.Mutex
	handler func(q []byte) [][]byte
	queries [][]byte
}

func newUpstream(t testing.TB, h func(q []byte) [][]byte) *upstream {
	t.Helper()
	u := &upstream{handler: h}
	// The upstream serves UDP and TCP on one port. A free UDP port may be
	// taken on TCP (another test's connection), so try a few.
	var pc net.PacketConn
	var ln net.Listener
	for attempt := 0; ; attempt++ {
		var err error
		if pc, err = net.ListenPacket("udp4", "127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		u.addr = pc.LocalAddr().(*net.UDPAddr).AddrPort()
		if ln, err = net.Listen("tcp4", u.addr.String()); err == nil {
			break
		}
		_ = pc.Close()
		if attempt == 20 {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { _ = pc.Close(); _ = ln.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			for _, r := range u.answer(buf[:n]) {
				_, _ = pc.WriteTo(r, from)
			}
		}
	}()
	go func() {
		for {
			c, err := ln.Accept()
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
				for _, r := range u.answer(q) {
					f := binary.BigEndian.AppendUint16(nil, uint16(len(r)))
					_, _ = c.Write(append(f, r...))
				}
			}()
		}
	}()
	return u
}

func (u *upstream) answer(q []byte) [][]byte {
	u.mu.Lock()
	u.queries = append(u.queries, append([]byte(nil), q...))
	h := u.handler
	u.mu.Unlock()
	return h(q)
}

func (u *upstream) count() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return len(u.queries)
}

func (u *upstream) lastQuery() []byte {
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(u.queries) == 0 {
		return nil
	}
	return u.queries[len(u.queries)-1]
}

// answerA answers a query with one A record of 192.0.2.1 for its name, and
// pad extra TXT bytes in additional (to make large answers).
func answerA(q []byte, pad int) []byte {
	var p dnsmessage.Parser
	h, err := p.Start(q)
	if err != nil {
		return nil
	}
	qs, _ := p.AllQuestions()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, RecursionDesired: h.RecursionDesired, RecursionAvailable: true})
	_ = b.StartQuestions()
	for _, qq := range qs {
		_ = b.Question(qq)
	}
	_ = b.StartAnswers()
	if len(qs) == 1 {
		_ = b.AResource(dnsmessage.ResourceHeader{Name: qs[0].Name, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}})
		for pad > 0 {
			n := min(pad, 255)
			_ = b.TXTResource(dnsmessage.ResourceHeader{Name: qs[0].Name, Class: dnsmessage.ClassINET, TTL: 60},
				dnsmessage.TXTResource{TXT: []string{strings.Repeat("x", n)}})
			pad -= n
		}
	}
	out, _ := b.Finish()
	return out
}

func rcodeAnswer(q []byte, rcode dnsmessage.RCode) []byte {
	out := answerA(q, 0)
	var p dnsmessage.Parser
	h, _ := p.Start(out)
	qs, _ := p.AllQuestions()
	h.RCode = rcode
	b := dnsmessage.NewBuilder(nil, h)
	_ = b.StartQuestions()
	for _, qq := range qs {
		_ = b.Question(qq)
	}
	out, _ = b.Finish()
	return out
}

type qopt struct {
	id     uint16
	typ    dnsmessage.Type
	class  dnsmessage.Class
	opcode dnsmessage.OpCode
	edns   uint16 // UDP size; 0: no OPT
}

func buildQuery(t testing.TB, name string, o qopt) []byte {
	t.Helper()
	if o.typ == 0 {
		o.typ = dnsmessage.TypeA
	}
	if o.class == 0 {
		o.class = dnsmessage.ClassINET
	}
	if !strings.HasSuffix(name, ".") {
		name += "."
	}
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: o.id, RecursionDesired: true, OpCode: o.opcode})
	_ = b.StartQuestions()
	if err := b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: o.typ, Class: o.class}); err != nil {
		t.Fatal(err)
	}
	if o.edns > 0 {
		_ = b.StartAdditionals()
		var h dnsmessage.ResourceHeader
		_ = h.SetEDNS0(int(o.edns), 0, false)
		_ = b.OPTResource(h, dnsmessage.OPTResource{Options: []dnsmessage.Option{{Code: 10, Data: []byte("cookie12")}}})
	}
	out, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func parseAnswer(t testing.TB, b []byte) (dnsmessage.Header, []dnsmessage.Question, []dnsmessage.Resource, []dnsmessage.Resource) {
	t.Helper()
	var p dnsmessage.Parser
	h, err := p.Start(b)
	if err != nil {
		t.Fatalf("answer: %v", err)
	}
	qs, err := p.AllQuestions()
	if err != nil {
		t.Fatalf("answer questions: %v", err)
	}
	ans, err := p.AllAnswers()
	if err != nil {
		t.Fatalf("answer answers: %v", err)
	}
	auth, err := p.AllAuthorities()
	if err != nil {
		t.Fatalf("answer authorities: %v", err)
	}
	return h, qs, ans, auth
}

var testBinding = sandboxbinding.Binding{
	State: sandboxbinding.Claimed, Namespace: testNS, SandboxName: "sbx-1", SandboxUID: "sbx-uid",
	PodName: "sbx-1", PodUID: "pod-uid", ClaimName: "alice", ClaimUID: "claim-uid", IdentityName: "alice",
	SPIFFEID: "spiffe://boxe.local/ns/team/sandbox/alice", SelectionLabels: map[string]string{"boxe.dev/profile": "x"},
}

type harness struct {
	// notRedirected makes OriginalDst fail.
	notRedirected atomic.Bool
	relay         *Relay
	srv           *server
	pols          *fakePolicies
	events        *syncBuffer
	up            *upstream
}

func newHarness(t testing.TB, h func(q []byte) [][]byte, pols ...*v1alpha1.EgressPolicy) *harness {
	t.Helper()
	hs := &harness{pols: &fakePolicies{pols: pols}, events: &syncBuffer{}}
	var ups []netip.AddrPort
	if h != nil {
		hs.up = newUpstream(t, h)
		ups = append(ups, hs.up.addr)
	}
	hs.relay = New(Config{
		Upstreams: ups, Policies: hs.pols, ListenAddr: netip.MustParseAddr("127.0.0.1"),
		AttemptTimeout: 300 * time.Millisecond,
		Events:         &Events{W: hs.events, Instance: "boxe-node-x", Node: "node-1"},
		OriginalDst: func(*net.TCPConn) (netip.AddrPort, error) {
			if hs.notRedirected.Load() {
				return netip.AddrPort{}, errors.New("no NAT entry")
			}
			return netip.MustParseAddrPort("10.96.0.10:53"), nil
		},
	})
	reg := nodeagent.Registration{Interface: loopback(t), PodIP: netip.MustParseAddr("127.0.0.1"), Binding: testBinding}
	hs.srv = hs.relay.newServer(reg)
	t.Cleanup(hs.srv.cancel)
	return hs
}

func loopback(t testing.TB) string {
	t.Helper()
	ifs, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range ifs {
		if i.Flags&net.FlagLoopback != 0 {
			return i.Name
		}
	}
	t.Skip("no loopback interface")
	return ""
}

func echoA(q []byte) [][]byte { return [][]byte{answerA(q, 0)} }

// one asserts exactly one event was emitted and returns it.
func (h *harness) one(t *testing.T) map[string]any {
	t.Helper()
	evs := h.events.events(t)
	if len(evs) != 1 {
		t.Fatalf("want exactly one event, got %d: %v", len(evs), evs)
	}
	h.events.reset()
	return evs[0]
}

func field(ev map[string]any, path string) any {
	var cur any = ev
	for _, k := range strings.Split(path, ".") {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = m[k]
	}
	return cur
}

func wantEvent(t *testing.T, ev map[string]any, want map[string]any) {
	t.Helper()
	for k, v := range want {
		got := field(ev, k)
		if v == nil {
			if got != nil {
				t.Errorf("event %s = %v, want absent", k, got)
			}
			continue
		}
		if got != v {
			t.Errorf("event %s = %v (%T), want %v", k, got, got, v)
		}
	}
}

func TestAllowForwards(t *testing.T) {
	h := newHarness(t, echoA, egress("p", https("api.example.com")))
	q := buildQuery(t, "API.example.com.", qopt{id: 0x4242, edns: 4096})
	out := h.srv.handle(q, "udp")
	hdr, qs, ans, _ := parseAnswer(t, out)
	if hdr.ID != 0x4242 || hdr.RCode != dnsmessage.RCodeSuccess || len(ans) != 1 || len(qs) != 1 || qs[0].Name.String() != "API.example.com." {
		t.Fatalf("answer: %+v %v %v", hdr, qs, ans)
	}
	// The upstream saw a rebuilt query: a different ID, our OPT size, and
	// none of the Guest's EDNS options.
	uq := h.up.lastQuery()
	var p dnsmessage.Parser
	uh, _ := p.Start(uq)
	_ = p.SkipAllQuestions()
	_ = p.SkipAllAnswers()
	_ = p.SkipAllAuthorities()
	add, _ := p.AllAdditionals()
	if uh.ID == 0x4242 && binary.BigEndian.Uint16(uq) == 0x4242 {
		t.Log("upstream ID happened to equal the Guest's (1 in 65536)")
	}
	if len(add) != 1 || add[0].Header.Class != UpstreamUDPSize || len(add[0].Body.(*dnsmessage.OPTResource).Options) != 0 {
		t.Errorf("upstream OPT = %+v", add)
	}
	wantEvent(t, h.one(t), map[string]any{
		"msg": "boxe.decision", "schema": 1.0, "component": "dns-relay", "instance": "boxe-node-x", "stage": "dns",
		"decision": "allow", "reason": "name_covered", "mode": "Enforce", "node": "node-1",
		"sandbox.spiffe_id": testBinding.SPIFFEID, "sandbox.namespace": testNS, "sandbox.name": "alice",
		"sandbox.sandbox_name": "sbx-1", "sandbox.sandbox_uid": "sbx-uid", "sandbox.pod_uid": "pod-uid", "sandbox.claim_uid": "claim-uid",
		"policy.namespace": testNS, "policy.name": "p", "policy.rejected": nil, "rule.index": 0.0, "rule.type": "https", "rule.host": "api.example.com",
		"destination.host": "api.example.com", "dns.qname": "api.example.com", "dns.qtype": "A", "dns.qclass": "IN",
		"dns.transport": "udp", "dns.rcode": "NOERROR",
	})
}

func TestDeny(t *testing.T) {
	h := newHarness(t, echoA,
		egress("p", https("api.example.com", "*.cdn.example")),
		egress("x", https("bad.example.com")), egress("y", passthrough("bad.example.com", 443)))
	for _, tc := range []struct {
		name, reason string
		extra        map[string]any
	}{
		{"evil.example.com", "name_not_covered", map[string]any{"policy.name": nil, "rule.index": nil}},
		{"a.b.cdn.example", "name_not_covered", nil},
		{"_dmarc.example.com", "name_not_covered", nil},
		{"bad.example.com", "policy_rejected", map[string]any{"policy.name": "x", "policy.rejected": true, "rule.host": "bad.example.com"}},
		{".", "name_not_covered", map[string]any{"dns.qname": nil, "destination.host": nil}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := h.srv.handle(buildQuery(t, tc.name, qopt{id: 7}), "tcp")
			hdr, qs, ans, auth := parseAnswer(t, out)
			if hdr.ID != 7 || hdr.RCode != dnsmessage.RCodeNameError || len(qs) != 1 || len(ans) != 0 {
				t.Fatalf("answer %+v %v %v", hdr, qs, ans)
			}
			if len(auth) != 1 || auth[0].Header.Type != dnsmessage.TypeSOA || auth[0].Header.TTL != 0 ||
				auth[0].Header.Name.String() != "." || auth[0].Body.(*dnsmessage.SOAResource).MinTTL != 0 {
				t.Fatalf("authority %+v", auth)
			}
			want := map[string]any{"decision": "deny", "reason": tc.reason, "dns.rcode": "NXDOMAIN", "dns.transport": "tcp"}
			for k, v := range tc.extra {
				want[k] = v
			}
			wantEvent(t, h.one(t), want)
		})
	}
	if n := h.up.count(); n != 0 {
		t.Errorf("denied names reached the upstream %d times", n)
	}
}

func TestNoPolicyAndUnknownPolicy(t *testing.T) {
	h := newHarness(t, echoA)
	out := h.srv.handle(buildQuery(t, "api.example.com", qopt{id: 1}), "udp")
	if hdr, _, _, _ := parseAnswer(t, out); hdr.RCode != dnsmessage.RCodeNameError {
		t.Fatalf("no policy: %v", hdr.RCode)
	}
	wantEvent(t, h.one(t), map[string]any{"decision": "deny", "reason": "no_egress_policy", "dns.rcode": "NXDOMAIN"})

	h.pols.err = errors.New("cache not synced")
	out = h.srv.handle(buildQuery(t, "api.example.com", qopt{id: 2}), "udp")
	if hdr, _, _, _ := parseAnswer(t, out); hdr.RCode != dnsmessage.RCodeServerFailure {
		t.Fatalf("unknown policy: %v", hdr.RCode)
	}
	wantEvent(t, h.one(t), map[string]any{"decision": "deny", "reason": "policy_unknown", "dns.rcode": "SERVFAIL"})
	if h.up.count() != 0 {
		t.Error("upstream asked without a policy")
	}
}

func TestPolicyChangeIsImmediate(t *testing.T) {
	h := newHarness(t, echoA, egress("p", https("a.example.com")))
	ask := func() dnsmessage.RCode {
		hdr, _, _, _ := parseAnswer(t, h.srv.handle(buildQuery(t, "b.example.com", qopt{}), "udp"))
		return hdr.RCode
	}
	if ask() != dnsmessage.RCodeNameError {
		t.Fatal("b not denied")
	}
	h.pols.set(egress("p", https("a.example.com", "b.example.com")))
	if ask() != dnsmessage.RCodeSuccess {
		t.Fatal("b not allowed after the edit")
	}
	// Labels: a binding update takes effect without reopening anything.
	h.pols.set(&v1alpha1.EgressPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: testNS, Name: "sel"},
		Spec: v1alpha1.EgressPolicySpec{SandboxSelector: metav1.LabelSelector{MatchLabels: map[string]string{"boxe.dev/profile": "y"}},
			Rules: []v1alpha1.EgressRule{https("b.example.com")}}})
	if ask() != dnsmessage.RCodeNameError {
		t.Fatal("policy for other labels applied")
	}
	reg := *h.srv.reg.Load()
	b := reg.Binding
	b.SelectionLabels = map[string]string{"boxe.dev/profile": "y"}
	reg.Binding = b
	h.srv.reg.Store(&reg)
	if ask() != dnsmessage.RCodeSuccess {
		t.Fatal("new labels not applied")
	}
}

func TestRefusedAndMalformed(t *testing.T) {
	h := newHarness(t, echoA, egress("p", https("*")))
	for _, tc := range []struct {
		name   string
		q      []byte
		rcode  dnsmessage.RCode
		reason string
		answer bool
	}{
		{"axfr", buildQuery(t, "example.com", qopt{typ: dnsmessage.TypeAXFR}), dnsmessage.RCodeRefused, "query_refused", true},
		{"ixfr", buildQuery(t, "example.com", qopt{typ: 251}), dnsmessage.RCodeRefused, "query_refused", true},
		{"chaos", buildQuery(t, "version.bind", qopt{typ: dnsmessage.TypeTXT, class: dnsmessage.ClassCHAOS}), dnsmessage.RCodeRefused, "query_refused", true},
		{"any-class", buildQuery(t, "example.com", qopt{class: dnsmessage.ClassANY}), dnsmessage.RCodeRefused, "query_refused", true},
		{"notify", buildQuery(t, "example.com", qopt{opcode: 4}), dnsmessage.RCodeRefused, "query_refused", true},
		{"update", buildQuery(t, "example.com", qopt{opcode: 5}), dnsmessage.RCodeRefused, "query_refused", true},
		{"two-questions", twoQuestions(t), dnsmessage.RCodeFormatError, "query_malformed", true},
		{"no-question", buildQuery(t, "example.com", qopt{})[:12], dnsmessage.RCodeFormatError, "query_malformed", true},
		{"truncated-question", buildQuery(t, "example.com", qopt{})[:20], dnsmessage.RCodeFormatError, "query_malformed", true},
		{"answer-in-query", withAnswer(t), dnsmessage.RCodeFormatError, "query_malformed", true},
		{"oversized", append(buildQuery(t, "example.com", qopt{}), make([]byte, MaxQuerySize)...), dnsmessage.RCodeFormatError, "query_malformed", true},
		{"short", []byte{1, 2, 3}, 0, "query_malformed", false},
		{"response-bit", func() []byte { q := buildQuery(t, "example.com", qopt{}); q[2] |= 0x80; return q }(), 0, "query_malformed", false},
		{"pointer-loop", func() []byte {
			q := buildQuery(t, "example.com", qopt{})
			return append(q[:12:12], 0xc0, 12, 0, 1, 0, 1)
		}(), dnsmessage.RCodeFormatError, "query_malformed", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := h.srv.handle(tc.q, "udp")
			ev := h.one(t)
			if !tc.answer {
				if out != nil {
					t.Fatalf("answered %x", out)
				}
				wantEvent(t, ev, map[string]any{"decision": "deny", "reason": tc.reason, "dns.rcode": nil})
				return
			}
			hdr, _, ans, _ := parseAnswer(t, out)
			if hdr.RCode != tc.rcode || !hdr.Response || len(ans) != 0 || hdr.ID != binary.BigEndian.Uint16(tc.q) {
				t.Fatalf("answer %+v", hdr)
			}
			wantEvent(t, ev, map[string]any{"decision": "deny", "reason": tc.reason, "dns.rcode": rcodeName(tc.rcode)})
		})
	}
	if h.up.count() != 0 {
		t.Errorf("refused queries reached the upstream")
	}
	// The class and type are logged as the contract spells them.
	h.srv.handle(buildQuery(t, "x.example", qopt{typ: 251, class: 3}), "udp")
	wantEvent(t, h.one(t), map[string]any{"dns.qtype": "IXFR", "dns.qclass": "CLASS3"})
	h.srv.handle(buildQuery(t, "x.example", qopt{typ: 9999}), "udp")
	wantEvent(t, h.one(t), map[string]any{"dns.qtype": "TYPE9999", "reason": "name_covered"})
}

func twoQuestions(t *testing.T) []byte {
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 9})
	_ = b.StartQuestions()
	for _, n := range []string{"a.example.", "b.example."} {
		_ = b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(n), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
	}
	out, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func withAnswer(t *testing.T) []byte {
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 10})
	_ = b.StartQuestions()
	n := dnsmessage.MustNewName("a.example.")
	_ = b.Question(dnsmessage.Question{Name: n, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
	_ = b.StartAnswers()
	_ = b.AResource(dnsmessage.ResourceHeader{Name: n, Class: dnsmessage.ClassINET}, dnsmessage.AResource{})
	out, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestUpstreamValidation(t *testing.T) {
	// Each handler sends bad messages first, then (maybe) the real answer.
	mutate := func(f func(q, a []byte) []byte) func(q []byte) []byte {
		return func(q []byte) []byte { return f(q, answerA(q, 0)) }
	}
	wrongID := mutate(func(q, a []byte) []byte { a[0] ^= 0xff; return a })
	notResponse := mutate(func(q, a []byte) []byte { a[2] &^= 0x80; return a })
	wrongName := func(q []byte) []byte {
		var p dnsmessage.Parser
		h, _ := p.Start(q)
		return answerA(buildQuery(t, "evil.example.", qopt{id: h.ID}), 0)
	}
	wrongType := func(q []byte) []byte {
		var p dnsmessage.Parser
		h, _ := p.Start(q)
		return answerA(buildQuery(t, "api.example.com.", qopt{id: h.ID, typ: dnsmessage.TypeAAAA}), 0)
	}
	garbled := mutate(func(q, a []byte) []byte { return a[:len(a)-3] })
	short := func([]byte) []byte { return []byte{0, 1} }

	for _, tc := range []struct {
		name  string
		bad   func(q []byte) []byte
		thenG bool
	}{
		{"wrong-id-then-good", wrongID, true},
		{"not-a-response-then-good", notResponse, true},
		{"wrong-name-then-good", wrongName, true},
		{"wrong-type-then-good", wrongType, true},
		{"garbled-then-good", garbled, true},
		{"short-then-good", short, true},
		{"only-wrong-id", wrongID, false},
		{"only-wrong-name", wrongName, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, func(q []byte) [][]byte {
				out := [][]byte{tc.bad(q)}
				if tc.thenG {
					out = append(out, answerA(q, 0))
				}
				return out
			}, egress("p", https("api.example.com")))
			out := h.srv.handle(buildQuery(t, "api.example.com", qopt{id: 77}), "udp")
			hdr, _, ans, _ := parseAnswer(t, out)
			ev := h.one(t)
			if tc.thenG {
				if hdr.ID != 77 || hdr.RCode != dnsmessage.RCodeSuccess || len(ans) != 1 {
					t.Fatalf("answer %+v %v", hdr, ans)
				}
				wantEvent(t, ev, map[string]any{"decision": "allow", "dns.rcode": "NOERROR"})
				return
			}
			if hdr.ID != 77 || hdr.RCode != dnsmessage.RCodeServerFailure || len(ans) != 0 {
				t.Fatalf("a mismatched answer was accepted: %+v %v", hdr, ans)
			}
			wantEvent(t, ev, map[string]any{"decision": "allow", "reason": "name_covered", "dns.rcode": "SERVFAIL"})
		})
	}

	t.Run("tcp-mismatch", func(t *testing.T) {
		h := newHarness(t, func(q []byte) [][]byte { return [][]byte{wrongID(q)} }, egress("p", https("api.example.com")))
		hdr, _, _, _ := parseAnswer(t, h.srv.handle(buildQuery(t, "api.example.com", qopt{id: 5}), "tcp"))
		if hdr.RCode != dnsmessage.RCodeServerFailure {
			t.Fatalf("rcode %v", hdr.RCode)
		}
	})
}

func TestUpstreamFailover(t *testing.T) {
	bad := newUpstream(t, func(q []byte) [][]byte { return [][]byte{rcodeAnswer(q, dnsmessage.RCodeServerFailure)} })
	silent := newUpstream(t, func([]byte) [][]byte { return nil })
	good := newUpstream(t, echoA)
	h := newHarness(t, nil, egress("p", https("api.example.com")))
	h.srv.cfg.Upstreams = []netip.AddrPort{bad.addr, silent.addr, good.addr}
	hdr, _, ans, _ := parseAnswer(t, h.srv.handle(buildQuery(t, "api.example.com", qopt{id: 3}), "udp"))
	if hdr.RCode != dnsmessage.RCodeSuccess || len(ans) != 1 {
		t.Fatalf("answer %+v", hdr)
	}
	h.srv.cfg.Upstreams = []netip.AddrPort{silent.addr, bad.addr}
	hdr, _, _, _ = parseAnswer(t, h.srv.handle(buildQuery(t, "api.example.com", qopt{id: 4}), "udp"))
	if hdr.RCode != dnsmessage.RCodeServerFailure || hdr.ID != 4 {
		t.Fatalf("answer %+v", hdr)
	}
}

func TestTruncation(t *testing.T) {
	h := newHarness(t, func(q []byte) [][]byte { return [][]byte{answerA(q, 1500)} }, egress("p", https("big.example.com")))
	for _, tc := range []struct {
		name  string
		edns  uint16
		trunc bool
	}{
		{"no-edns", 0, true},
		{"edns-1232", 1232, true},
		{"edns-4096", 4096, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := h.srv.handle(buildQuery(t, "big.example.com", qopt{id: 11, edns: tc.edns}), "udp")
			hdr, qs, ans, _ := parseAnswer(t, out)
			limit := 512
			if tc.edns > 0 {
				limit = int(tc.edns)
			}
			if len(out) > limit {
				t.Fatalf("UDP answer of %d bytes over the Guest's %d", len(out), limit)
			}
			if hdr.Truncated != tc.trunc || hdr.ID != 11 || len(qs) != 1 {
				t.Fatalf("answer %+v", hdr)
			}
			if tc.trunc && len(ans) != 0 {
				t.Fatal("truncated answer carries records")
			}
			h.one(t)
		})
	}
	// Over TCP the whole answer comes through.
	out := h.srv.handle(buildQuery(t, "big.example.com", qopt{id: 12}), "tcp")
	hdr, _, ans, _ := parseAnswer(t, out)
	if hdr.Truncated || len(ans) < 2 {
		t.Fatalf("TCP answer %+v, %d records", hdr, len(ans))
	}
	h.one(t)

	// An upstream TC answer is passed on for the Guest to retry over TCP.
	h2 := newHarness(t, func(q []byte) [][]byte {
		a := rcodeAnswer(q, 0)
		a[2] |= 0x02
		return [][]byte{a}
	}, egress("p", https("big.example.com")))
	hdr, _, _, _ = parseAnswer(t, h2.srv.handle(buildQuery(t, "big.example.com", qopt{id: 13}), "udp"))
	if !hdr.Truncated || hdr.ID != 13 {
		t.Fatalf("upstream TC not passed on: %+v", hdr)
	}
}

// TestListeners exercises the sockets: UDP and TCP through the listener,
// the peer and redirect checks, and Remove closing both.
func TestListeners(t *testing.T) {
	h := newHarness(t, echoA, egress("p", https("api.example.com")))
	port := freePort(t)
	reg := *h.srv.reg.Load()
	reg.DNSPort = port
	h.relay.Add(reg)
	t.Cleanup(h.relay.Close)
	addr := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port).String()

	var c net.Conn
	waitFor(t, func() bool {
		var err error
		c, err = net.Dial("tcp", addr)
		return err == nil
	})
	_ = c.Close()

	t.Run("udp", func(t *testing.T) {
		u, err := net.Dial("udp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer u.Close()
		_ = u.SetDeadline(time.Now().Add(3 * time.Second))
		_, _ = u.Write(buildQuery(t, "api.example.com", qopt{id: 21}))
		buf := make([]byte, 512)
		n, err := u.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		if hdr, _, ans, _ := parseAnswer(t, buf[:n]); hdr.ID != 21 || len(ans) != 1 {
			t.Fatalf("answer %+v", hdr)
		}
	})

	t.Run("tcp-pipelined", func(t *testing.T) {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		for _, id := range []uint16{31, 32} {
			name := "api.example.com"
			if id == 32 {
				name = "no.example.com"
			}
			q := buildQuery(t, name, qopt{id: id})
			_, _ = c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...))
		}
		for _, want := range []struct {
			id    uint16
			rcode dnsmessage.RCode
		}{{31, dnsmessage.RCodeSuccess}, {32, dnsmessage.RCodeNameError}} {
			var l [2]byte
			if _, err := io.ReadFull(c, l[:]); err != nil {
				t.Fatal(err)
			}
			msg := make([]byte, binary.BigEndian.Uint16(l[:]))
			if _, err := io.ReadFull(c, msg); err != nil {
				t.Fatal(err)
			}
			if hdr, _, _, _ := parseAnswer(t, msg); hdr.ID != want.id || hdr.RCode != want.rcode {
				t.Fatalf("answer %+v, want %+v", hdr, want)
			}
		}
	})

	t.Run("tcp-not-redirected-is-closed", func(t *testing.T) {
		h.notRedirected.Store(true)
		defer h.notRedirected.Store(false)
		before := len(h.events.events(t))
		if answered(t, addr) {
			t.Fatal("a connection with no original destination was answered")
		}
		if len(h.events.events(t)) != before {
			t.Fatal("event for a connection that is not the Sandbox's")
		}
	})

	t.Run("wrong-peer-is-dropped", func(t *testing.T) {
		r := *h.relay.servers[reg.PodUID()].reg.Load()
		r.PodIP = netip.MustParseAddr("127.0.0.2")
		h.relay.servers[reg.PodUID()].reg.Store(&r)
		defer h.relay.servers[reg.PodUID()].reg.Store(&reg)
		u, _ := net.Dial("udp", addr)
		defer u.Close()
		_ = u.SetDeadline(time.Now().Add(500 * time.Millisecond))
		_, _ = u.Write(buildQuery(t, "api.example.com", qopt{id: 22}))
		if _, err := u.Read(make([]byte, 512)); err == nil {
			t.Fatal("UDP query from another address answered")
		}
		if answered(t, addr) {
			t.Fatal("TCP query from another address answered")
		}
	})

	t.Run("remove-closes", func(t *testing.T) {
		h.relay.Remove(reg)
		if _, err := net.Dial("tcp", addr); err == nil {
			t.Fatal("TCP listener still open")
		}
		pc, err := net.ListenPacket("udp4", addr)
		if err != nil {
			t.Fatalf("UDP port still bound: %v", err)
		}
		_ = pc.Close()
	})
}

func answered(t *testing.T, addr string) bool {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		return false
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(time.Second))
	q := buildQuery(t, "api.example.com", qopt{id: 1})
	_, _ = c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...))
	var l [2]byte
	_, err = io.ReadFull(c, l[:])
	return err == nil
}

func freePort(t *testing.T) uint16 {
	t.Helper()
	for range 20 {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		p := ln.Addr().(*net.TCPAddr).AddrPort().Port()
		_ = ln.Close()
		pc, err := net.ListenPacket("udp4", netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), p).String())
		if err == nil {
			_ = pc.Close()
			return p
		}
	}
	t.Fatal("no free port")
	return 0
}

func waitFor(t *testing.T, f func() bool) {
	t.Helper()
	for range 100 {
		if f() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("timed out")
}

func TestUpstreamsConfig(t *testing.T) {
	got, err := ParseUpstreams(" 10.96.0.10, 1.1.1.1:5353 ,")
	if err != nil || len(got) != 2 || got[0].String() != "10.96.0.10:53" || got[1].String() != "1.1.1.1:5353" {
		t.Fatalf("%v %v", got, err)
	}
	for _, bad := range []string{"::1", "example.com", "1.2.3.4:0"} {
		if _, err := ParseUpstreams(bad); err == nil {
			t.Errorf("ParseUpstreams(%q) accepted", bad)
		}
	}
	rc := "search a.svc.cluster.local svc.cluster.local\nnameserver 10.96.0.10\nnameserver fd00::10\noptions ndots:5\nnameserver 10.96.0.11\n"
	ups := ResolvConfUpstreams(strings.NewReader(rc))
	if len(ups) != 2 || ups[0].String() != "10.96.0.10:53" || ups[1].String() != "10.96.0.11:53" {
		t.Fatalf("%v", ups)
	}
}

func TestLogName(t *testing.T) {
	for in, want := range map[string]string{
		"API.Example.COM.": "api.example.com",
		".":                "",
	} {
		if got := logName(dnsmessage.MustNewName(in)); got != want {
			t.Errorf("logName(%q) = %q, want %q", in, got, want)
		}
	}
	var n dnsmessage.Name
	copy(n.Data[:], "\xff\xfe.x.")
	n.Length = 5
	if got := logName(n); got != "�.x" {
		t.Errorf("invalid UTF-8: %q", got)
	}
}
