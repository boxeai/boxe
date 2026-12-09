package dnsrelay

import (
	"context"
	"encoding/binary"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func fuzzSeeds(f *testing.F) {
	for _, q := range [][]byte{
		buildQuery(f, "api.example.com", qopt{id: 1}),
		buildQuery(f, "api.example.com", qopt{id: 2, edns: 1232}),
		buildQuery(f, "x.example", qopt{typ: dnsmessage.TypeAXFR}),
		buildQuery(f, "x.example", qopt{class: dnsmessage.ClassCHAOS}),
		buildQuery(f, "x.example", qopt{opcode: 2}),
		{0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 12, 0, 1, 0, 1},
		{},
		make([]byte, 12),
	} {
		f.Add(q)
	}
}

// FuzzHandle: whatever the Guest sends, the relay emits exactly one event
// and either answers nothing or answers a well-formed response with the
// Guest's transaction ID. Covered names are forwarded to an upstream that
// echoes an answer; nothing uncovered is forwarded.
func FuzzHandle(f *testing.F) {
	fuzzSeeds(f)
	h := newHarness(f, echoA, egress("p", https("api.example.com")))
	b := testBinding()
	f.Fuzz(func(t *testing.T, raw []byte) {
		before := h.up.count()
		out := h.relay.Handle(context.Background(), b, append([]byte(nil), raw...), "udp")
		evs := h.events.events(t)
		h.events.reset()
		if len(evs) != 1 {
			t.Fatalf("%d events for one query", len(evs))
		}
		forwarded := h.up.count() > before
		if forwarded && evs[0]["reason"] != string(ReasonNameCovered) {
			t.Fatalf("forwarded with reason %v", evs[0]["reason"])
		}
		if evs[0]["decision"] == "allow" && evs[0]["dns"].(map[string]any)["qname"] != "api.example.com" {
			t.Fatalf("allowed %v", evs[0]["dns"])
		}
		if out == nil {
			return
		}
		if len(out) > 512 {
			t.Fatalf("UDP answer of %d bytes to a query without EDNS limit check", len(out))
		}
		var p dnsmessage.Parser
		hdr, err := p.Start(out)
		if err != nil || !hdr.Response {
			t.Fatalf("answer not a response: %v", err)
		}
		if len(raw) < 2 || hdr.ID != binary.BigEndian.Uint16(raw) {
			t.Fatalf("answer ID %d", hdr.ID)
		}
	})
}

// FuzzCheckResponse: an upstream message is accepted only if it is a
// well-formed response with the query's ID and question.
func FuzzCheckResponse(f *testing.F) {
	q := buildQuery(f, "api.example.com", qopt{id: 0x1234})
	f.Add(answerA(q, 0))
	f.Add(answerA(q, 300))
	f.Add(rcodeAnswer(q, dnsmessage.RCodeNameError))
	f.Add([]byte{0x12, 0x34, 0x80, 0, 0, 1})
	question := dnsmessage.Question{Name: dnsmessage.MustNewName("api.example.com."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
	f.Fuzz(func(t *testing.T, raw []byte) {
		hdr, err := checkResponse(raw, 0x1234, question)
		if err != nil {
			return
		}
		var p dnsmessage.Parser
		if _, err := p.Start(raw); err != nil {
			t.Fatal("accepted an unparsable header")
		}
		qs, err := p.AllQuestions()
		if err != nil || len(qs) != 1 || qs[0].Type != question.Type || qs[0].Class != question.Class {
			t.Fatalf("accepted question %v %v", qs, err)
		}
		if hdr.ID != 0x1234 || !hdr.Response || hdr.OpCode != 0 {
			t.Fatalf("accepted header %+v", hdr)
		}
	})
}

// FuzzParseQuery: parsing never panics, and a query it accepts rebuilds
// into an upstream query that parses back to the same question.
func FuzzParseQuery(f *testing.F) {
	fuzzSeeds(f)
	f.Fuzz(func(t *testing.T, raw []byte) {
		qr, _, qerr := parseQuery(raw)
		if qerr != nil {
			_ = reply(qr, false, qerr.rcode)
			return
		}
		up, err := qr.upstreamQuery(99)
		if err != nil {
			t.Fatalf("accepted query does not rebuild: %v", err)
		}
		if _, err := checkResponse(func() []byte { a := answerA(up, 0); return a }(), 99, qr.q); err != nil {
			t.Fatalf("answer to the rebuilt query rejected: %v", err)
		}
	})
}
