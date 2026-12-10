package dnsrelay

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
)

// Sizes.
const (
	headerLen = 12
	// MaxQuerySize is the largest query the relay accepts. A query carries
	// one question and at most an OPT record, so anything bigger is refused
	// as malformed.
	MaxQuerySize = 1024
	// UpstreamUDPSize is the EDNS UDP payload size the relay advertises
	// upstream (the DNS flag day 2020 value), whatever the Guest asked for.
	UpstreamUDPSize = 1232
	// maxUDPResponse caps a UDP answer to the Guest whatever it advertised.
	maxUDPResponse = 4096
	// maxMessage is the DNS message limit over TCP (16-bit length prefix).
	maxMessage = 65535
)

// Types refused outright: zone transfers, the obsolete mailbox meta types,
// and OPT, which is not a question.
const (
	typeIXFR  dnsmessage.Type = 251
	typeMAILB dnsmessage.Type = 253
	typeMAILA dnsmessage.Type = 254
)

func refusedType(t dnsmessage.Type) bool {
	switch t {
	case dnsmessage.TypeAXFR, typeIXFR, typeMAILB, typeMAILA, dnsmessage.TypeOPT:
		return true
	default:
		return false
	}
}

// query is a parsed Guest query: one question and, optionally, EDNS.
type query struct {
	hdr dnsmessage.Header
	q   dnsmessage.Question
	// edns: the query carried an OPT record; size and do are its UDP payload
	// size and DNSSEC OK bit.
	edns bool
	size uint16
	do   bool
}

// errQuery is why a query is not forwarded; it maps to a reason and rcode.
type errQuery struct {
	reason Reason
	rcode  dnsmessage.RCode
	msg    string
}

func (e *errQuery) Error() string { return e.msg }

func malformed(msg string) *errQuery {
	return &errQuery{reason: ReasonQueryMalformed, rcode: dnsmessage.RCodeFormatError, msg: msg}
}

func refused(msg string) *errQuery {
	return &errQuery{reason: ReasonQueryRefused, rcode: dnsmessage.RCodeRefused, msg: msg}
}

// parseQuery parses and checks a Guest query. It returns the parsed parts it
// got as far as (hdr always, when raw has a header; q when hasQ) so a
// refusal can echo them. A nil error means the query may be decided by
// policy: opcode QUERY, exactly one question of class IN and a type the
// relay forwards, no answer or authority records, and at most one
// additional record, which is a well-formed OPT.
func parseQuery(raw []byte) (qr query, hasQ bool, err *errQuery) {
	var p dnsmessage.Parser
	hdr, perr := p.Start(raw)
	if perr != nil {
		return qr, false, malformed("no header")
	}
	qr.hdr = hdr
	if hdr.Response {
		return qr, false, malformed("response bit set")
	}
	if len(raw) > MaxQuerySize {
		return qr, false, malformed(fmt.Sprintf("query of %d bytes", len(raw)))
	}
	qs, perr := p.AllQuestions()
	if perr != nil {
		return qr, false, malformed("question: " + perr.Error())
	}
	if len(qs) == 1 {
		qr.q, hasQ = qs[0], true
	}
	if hdr.OpCode != 0 {
		return qr, hasQ, refused(fmt.Sprintf("opcode %d", hdr.OpCode))
	}
	if len(qs) != 1 {
		return qr, false, malformed(fmt.Sprintf("%d questions", len(qs)))
	}
	if _, perr := p.AnswerHeader(); !errors.Is(perr, dnsmessage.ErrSectionDone) {
		return qr, hasQ, malformed("answer records in a query")
	}
	if _, perr := p.AuthorityHeader(); !errors.Is(perr, dnsmessage.ErrSectionDone) {
		return qr, hasQ, malformed("authority records in a query")
	}
	for {
		h, perr := p.AdditionalHeader()
		if errors.Is(perr, dnsmessage.ErrSectionDone) {
			break
		}
		if perr != nil {
			return qr, hasQ, malformed("additional: " + perr.Error())
		}
		if h.Type != dnsmessage.TypeOPT || qr.edns || h.Name.String() != "." {
			return qr, hasQ, malformed("additional record other than one OPT")
		}
		if _, perr := p.OPTResource(); perr != nil {
			return qr, hasQ, malformed("OPT: " + perr.Error())
		}
		qr.edns, qr.size, qr.do = true, uint16(h.Class), h.DNSSECAllowed()
	}
	if qr.q.Class != dnsmessage.ClassINET {
		return qr, hasQ, refused("class " + className(qr.q.Class))
	}
	if refusedType(qr.q.Type) {
		return qr, hasQ, refused("type " + typeName(qr.q.Type))
	}
	return qr, hasQ, nil
}

// udpLimit is the largest UDP answer the Guest said it accepts.
func (qr query) udpLimit() int {
	if !qr.edns || qr.size < 512 {
		return 512
	}
	return min(int(qr.size), maxUDPResponse)
}

// upstreamQuery rebuilds the query for the upstream with transaction ID id:
// the Guest's question and flags, and an OPT record with the relay's own
// payload size if the Guest sent one. Nothing else from the Guest's message
// (EDNS options, other records) is passed on.
func (qr query) upstreamQuery(id uint16) ([]byte, error) {
	b := dnsmessage.NewBuilder(make([]byte, 0, 128), dnsmessage.Header{
		ID: id, RecursionDesired: qr.hdr.RecursionDesired,
		AuthenticData: qr.hdr.AuthenticData, CheckingDisabled: qr.hdr.CheckingDisabled,
	})
	if err := b.StartQuestions(); err != nil {
		return nil, err
	}
	if err := b.Question(qr.q); err != nil {
		return nil, err
	}
	if qr.edns {
		if err := addOPT(&b, qr.do); err != nil {
			return nil, err
		}
	}
	return b.Finish()
}

func addOPT(b *dnsmessage.Builder, do bool) error {
	if err := b.StartAdditionals(); err != nil {
		return err
	}
	var h dnsmessage.ResourceHeader
	if err := h.SetEDNS0(UpstreamUDPSize, dnsmessage.RCodeSuccess, do); err != nil {
		return err
	}
	return b.OPTResource(h, dnsmessage.OPTResource{})
}

// reply synthesizes the relay's own answer to the Guest. NXDOMAIN carries a
// root SOA with TTL and MINIMUM 0 in the authority section, so no resolver
// caches the denial past a policy change (RFC 2308 section 5).
func reply(qr query, hasQ bool, rcode dnsmessage.RCode) []byte {
	b := dnsmessage.NewBuilder(make([]byte, 0, 128), dnsmessage.Header{
		ID: qr.hdr.ID, Response: true, OpCode: qr.hdr.OpCode,
		RecursionDesired: qr.hdr.RecursionDesired, RecursionAvailable: true, RCode: rcode,
	})
	out, err := func() ([]byte, error) {
		if hasQ {
			if err := b.StartQuestions(); err != nil {
				return nil, err
			}
			if err := b.Question(qr.q); err != nil {
				return nil, err
			}
		}
		if rcode == dnsmessage.RCodeNameError {
			if err := b.StartAuthorities(); err != nil {
				return nil, err
			}
			root := dnsmessage.MustNewName(".")
			if err := b.SOAResource(dnsmessage.ResourceHeader{Name: root, Class: dnsmessage.ClassINET},
				dnsmessage.SOAResource{NS: root, MBox: root}); err != nil {
				return nil, err
			}
		}
		if qr.edns {
			if err := addOPT(&b, qr.do); err != nil {
				return nil, err
			}
		}
		return b.Finish()
	}()
	if err == nil {
		return out
	}
	// A header alone always builds; this is a backstop.
	h := make([]byte, headerLen)
	binary.BigEndian.PutUint16(h, qr.hdr.ID)
	h[2] = 0x80 | byte(qr.hdr.OpCode&0x0f)<<3
	if qr.hdr.RecursionDesired {
		h[2] |= 0x01
	}
	h[3] = 0x80 | byte(rcode&0x0f)
	return h
}

// errResponse: an upstream message that is not the answer to our query.
var errResponse = errors.New("response does not match the query")

// checkResponse validates an upstream message against the query it answers
// (RFC 5452 section 9.1): a well-formed response to opcode QUERY with our
// transaction ID and exactly our question (name compared without case).
// It returns the response's header.
func checkResponse(raw []byte, id uint16, q dnsmessage.Question) (dnsmessage.Header, error) {
	var p dnsmessage.Parser
	hdr, err := p.Start(raw)
	if err != nil {
		return hdr, fmt.Errorf("%w: %w", errResponse, err)
	}
	if !hdr.Response || hdr.OpCode != 0 || hdr.ID != id {
		return hdr, fmt.Errorf("%w: header (qr=%v opcode=%d id match=%v)", errResponse, hdr.Response, hdr.OpCode, hdr.ID == id)
	}
	qs, err := p.AllQuestions()
	if err != nil {
		return hdr, fmt.Errorf("%w: %w", errResponse, err)
	}
	if len(qs) != 1 || qs[0].Type != q.Type || qs[0].Class != q.Class || !strings.EqualFold(qs[0].Name.String(), q.Name.String()) {
		return hdr, fmt.Errorf("%w: question", errResponse)
	}
	if err := p.SkipAllAnswers(); err != nil {
		return hdr, fmt.Errorf("%w: answers: %w", errResponse, err)
	}
	if err := p.SkipAllAuthorities(); err != nil {
		return hdr, fmt.Errorf("%w: authorities: %w", errResponse, err)
	}
	if err := p.SkipAllAdditionals(); err != nil {
		return hdr, fmt.Errorf("%w: additionals: %w", errResponse, err)
	}
	return hdr, nil
}

// truncated is the TC answer the Guest gets over UDP when the upstream's
// answer does not fit what it accepts: header with TC set, the question, and
// OPT if the query had one. The Guest retries over TCP.
func truncated(qr query, rcode dnsmessage.RCode) []byte {
	b := dnsmessage.NewBuilder(make([]byte, 0, 128), dnsmessage.Header{
		ID: qr.hdr.ID, Response: true, Truncated: true,
		RecursionDesired: qr.hdr.RecursionDesired, RecursionAvailable: true, RCode: rcode,
	})
	_ = b.StartQuestions()
	_ = b.Question(qr.q)
	if qr.edns {
		_ = addOPT(&b, qr.do)
	}
	out, err := b.Finish()
	if err != nil {
		return reply(qr, true, dnsmessage.RCodeServerFailure)
	}
	return out
}

// randomID is an unpredictable transaction ID for the upstream query.
func randomID() uint16 {
	var b [2]byte
	_, _ = rand.Read(b[:])
	return binary.BigEndian.Uint16(b[:])
}

func setID(msg []byte, id uint16) { binary.BigEndian.PutUint16(msg, id) }

var typeNames = map[dnsmessage.Type]string{
	1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 13: "HINFO", 15: "MX", 16: "TXT", 28: "AAAA",
	33: "SRV", 35: "NAPTR", 39: "DNAME", 41: "OPT", 43: "DS", 46: "RRSIG", 47: "NSEC", 48: "DNSKEY",
	50: "NSEC3", 52: "TLSA", 64: "SVCB", 65: "HTTPS", 99: "SPF", 251: "IXFR", 252: "AXFR",
	253: "MAILB", 254: "MAILA", 255: "ANY", 257: "CAA",
}

// typeName is the mnemonic of a query type, or TYPE<n>.
func typeName(t dnsmessage.Type) string {
	if s, ok := typeNames[t]; ok {
		return s
	}
	return fmt.Sprintf("TYPE%d", uint16(t))
}

// className is IN or CLASS<n>.
func className(c dnsmessage.Class) string {
	if c == dnsmessage.ClassINET {
		return "IN"
	}
	return fmt.Sprintf("CLASS%d", uint16(c))
}

var rcodeNames = map[dnsmessage.RCode]string{
	0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED",
	6: "YXDOMAIN", 7: "YXRRSET", 8: "NXRRSET", 9: "NOTAUTH", 10: "NOTZONE",
}

// rcodeName is the mnemonic of a header rcode, or RCODE<n>.
func rcodeName(r dnsmessage.RCode) string {
	if s, ok := rcodeNames[r]; ok {
		return s
	}
	return fmt.Sprintf("RCODE%d", uint16(r))
}

// logName is a query name as the decision event records it: ASCII lower
// case, no trailing dot, invalid UTF-8 replaced, at most 253 bytes.
func logName(n dnsmessage.Name) string {
	s := n.String()
	s = strings.TrimSuffix(s, ".")
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	s = strings.ToValidUTF8(string(b), "�")
	if len(s) > 253 {
		s = s[:253]
		s = strings.ToValidUTF8(s, "")
	}
	return s
}
