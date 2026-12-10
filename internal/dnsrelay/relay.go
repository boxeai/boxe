// Package dnsrelay is boxe-egress's in-process DNS relay. boxe-forwarder
// sends each Sandbox's DNS queries to boxe-egress over HTTP/2 POST /dns-query;
// after authenticating the Sandbox, boxe-egress passes each query to
// Relay.Handle.
//
// For each query the relay:
//
//   - answers FORMERR for a malformed query (not exactly one question,
//     answer or authority records, anything but one OPT in additional) and
//     REFUSED for an opcode other than QUERY, a class other than IN, and
//     zone transfers (AXFR, IXFR) and the other meta types;
//   - asks the PolicySource for the Sandbox's effective policy, and answers
//     SERVFAIL when it cannot be determined;
//   - answers NXDOMAIN, with a root SOA of TTL 0, unless the policy covers
//     the name (policy.DecideName);
//   - otherwise rebuilds the query (its question, flags and an OPT if the
//     Guest sent one; nothing else) with a random transaction ID, sends it
//     to boxe-egress's upstream resolvers in order from a fresh socket, accepts
//     only a well-formed response with that ID and question, restores the
//     Guest's ID and answers; SERVFAIL if no upstream gives such a response.
//     Over UDP, an answer bigger than the Guest accepts becomes a TC answer,
//     and the Guest retries over TCP.
//
// Every query produces exactly one decision event (stage dns), allowed or
// denied.
//
// The design follows Agent Substrate's internal/atunnel/dns (NXDOMAIN with
// a TTL-0 root SOA, transaction ID rewriting, response validation); the code
// is boxe's own.
package dnsrelay

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/boxeai/boxe/internal/policy"
	"github.com/boxeai/boxe/internal/sandboxbinding"
)

// PolicySource gives a Sandbox's current effective policy.
type PolicySource interface {
	// Policy compiles the effective policy of a Sandbox in namespace with
	// the given selection labels. An error means the policy cannot be
	// determined, and the relay denies.
	Policy(namespace string, selectionLabels map[string]string) (*policy.Policy, error)
}

// DefaultAttemptTimeout bounds each upstream resolver attempt.
const DefaultAttemptTimeout = 2 * time.Second

// Config configures a Relay.
type Config struct {
	// Upstreams are boxe-egress's upstream resolvers, tried in order.
	Upstreams []netip.AddrPort
	Policies  PolicySource
	Events    *Events
	Log       *slog.Logger
	// AttemptTimeout bounds each upstream attempt (default DefaultAttemptTimeout).
	AttemptTimeout time.Duration
}

// Relay decides and forwards DNS queries for authenticated Sandboxes.
type Relay struct {
	cfg Config
}

// New returns a Relay.
func New(cfg Config) *Relay {
	if cfg.AttemptTimeout <= 0 {
		cfg.AttemptTimeout = DefaultAttemptTimeout
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return &Relay{cfg: cfg}
}

// RecordRateLimited emits a dns-relay deny decision event when boxe-egress
// refuses a Sandbox's DNS query at its rate or connection limiter before
// forwarding to Handle, so no refused query is dropped silently.
func (r *Relay) RecordRateLimited(b sandboxbinding.Binding, transport string) {
	if r == nil || r.cfg.Events == nil {
		return
	}
	if transport != "tcp" {
		transport = "udp"
	}
	ev := r.cfg.Events.newEvent(b, transport)
	ev.Reason = ReasonRateLimited
	ev.DNS.RCode = rcodeName(dnsmessage.RCodeServerFailure)
	r.cfg.Events.emit(ev)
}

// Handle decides one DNS query for an authenticated Sandbox binding b and
// returns the wire-format DNS answer, or nil when nothing should be sent
// (truncated header or response bit set). transport is "udp" or "tcp" (any
// other value defaults to "udp"). It emits one decision event per call.
func (r *Relay) Handle(ctx context.Context, b sandboxbinding.Binding, raw []byte, transport string) []byte {
	if transport != "tcp" {
		transport = "udp"
	}
	ev := r.cfg.Events.newEvent(b, transport)
	defer r.cfg.Events.emit(ev)

	qr, hasQ, qerr := parseQuery(raw)
	if hasQ {
		ev.DNS.QName = logName(qr.q.Name)
		ev.DNS.QType = typeName(qr.q.Type)
		ev.DNS.QClass = className(qr.q.Class)
		if ev.DNS.QName != "" {
			ev.Destination = &EventDestination{Host: ev.DNS.QName}
		}
	}
	answer := func(reason Reason, rcode dnsmessage.RCode) []byte {
		ev.Reason, ev.DNS.RCode = reason, rcodeName(rcode)
		return reply(qr, hasQ, rcode)
	}
	if qerr != nil {
		if len(raw) < headerLen || qr.hdr.Response {
			ev.Reason = ReasonQueryMalformed
			return nil
		}
		return answer(qerr.reason, qerr.rcode)
	}

	pol, err := r.cfg.Policies.Policy(b.Namespace, b.SelectionLabels)
	if err != nil {
		return answer(ReasonPolicyUnknown, dnsmessage.RCodeServerFailure)
	}
	if qname := strings.TrimSuffix(strings.ToLower(qr.q.Name.String()), "."); qname == "localhost" || strings.HasSuffix(qname, ".localhost") {
		return answer(ReasonNameNotCovered, dnsmessage.RCodeNameError)
	}
	d := pol.DecideName(qr.q.Name.String())
	switch d.Reason {
	case policy.ReasonAllowed:
	case policy.ReasonNoPolicy:
		return answer(ReasonNoEgressPolicy, dnsmessage.RCodeNameError)
	case policy.ReasonPolicyRejected:
		ev.setRule(d.Rule, true)
		return answer(ReasonPolicyRejected, dnsmessage.RCodeNameError)
	default:
		return answer(ReasonNameNotCovered, dnsmessage.RCodeNameError)
	}
	if d.Verdict == policy.Deny {
		return answer(ReasonNameNotCovered, dnsmessage.RCodeNameError)
	}

	ev.Decision, ev.Reason = "allow", ReasonNameCovered
	ev.setRule(d.Rule, false)
	if d.Audit {
		ev.Mode = "Audit"
	}
	resp, rcode, err := r.forward(ctx, qr, transport)
	if err != nil {
		r.cfg.Log.Warn("dns relay: no valid upstream answer", "qname", ev.DNS.QName, "err", err)
		ev.DNS.RCode = rcodeName(dnsmessage.RCodeServerFailure)
		return reply(qr, true, dnsmessage.RCodeServerFailure)
	}
	ev.DNS.RCode = rcodeName(rcode)
	return resp
}

// forward asks the upstreams in order and returns the first valid answer,
// with the Guest's transaction ID. An upstream answering SERVFAIL, NOTIMP
// or REFUSED is passed over while others remain; the last such answer is
// returned if none does better.
func (r *Relay) forward(ctx context.Context, qr query, transport string) ([]byte, dnsmessage.RCode, error) {
	if len(r.cfg.Upstreams) == 0 {
		return nil, 0, errors.New("no upstream resolvers configured")
	}
	var (
		last      []byte
		lastRCode dnsmessage.RCode
		errs      []error
	)
	for i, up := range r.cfg.Upstreams {
		id := randomID()
		q, err := qr.upstreamQuery(id)
		if err != nil {
			return nil, 0, err
		}
		var resp []byte
		if transport == "tcp" {
			resp, err = exchangeTCP(ctx, up, q, id, qr.q, r.cfg.AttemptTimeout)
		} else {
			resp, err = exchangeUDP(ctx, up, q, id, qr.q, r.cfg.AttemptTimeout)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", up, err))
			continue
		}
		hdr, _ := checkResponse(resp, id, qr.q)
		setID(resp, qr.hdr.ID)
		if transport == "udp" && len(resp) > qr.udpLimit() {
			resp = truncated(qr, hdr.RCode)
		}
		last, lastRCode = resp, hdr.RCode
		switch hdr.RCode {
		case dnsmessage.RCodeServerFailure, dnsmessage.RCodeNotImplemented, dnsmessage.RCodeRefused:
			if i+1 < len(r.cfg.Upstreams) {
				continue
			}
		default:
		}
		return resp, hdr.RCode, nil
	}
	if last != nil {
		return last, lastRCode, nil
	}
	return nil, 0, errors.Join(errs...)
}

// exchangeUDP sends q from a fresh connected socket and waits for a valid
// response until the timeout.
func exchangeUDP(ctx context.Context, up netip.AddrPort, q []byte, id uint16, question dnsmessage.Question, timeout time.Duration) ([]byte, error) {
	d := net.Dialer{}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	c, err := d.DialContext(ctx, "udp", up.String())
	if err != nil {
		return nil, err
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Now()) })
	defer stop()
	deadline, _ := ctx.Deadline()
	_ = c.SetDeadline(deadline)
	if _, err := c.Write(q); err != nil {
		return nil, err
	}
	buf := make([]byte, maxMessage)
	var mismatch error
	for {
		n, err := c.Read(buf)
		if err != nil {
			if mismatch != nil {
				return nil, fmt.Errorf("%w (and: %w)", err, mismatch)
			}
			return nil, err
		}
		if _, err := checkResponse(buf[:n], id, question); err != nil {
			mismatch = err
			continue
		}
		return append([]byte(nil), buf[:n]...), nil
	}
}

// exchangeTCP sends q on a fresh TCP connection and reads one response,
// which must match the query.
func exchangeTCP(ctx context.Context, up netip.AddrPort, q []byte, id uint16, question dnsmessage.Question, timeout time.Duration) ([]byte, error) {
	d := net.Dialer{}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	c, err := d.DialContext(ctx, "tcp", up.String())
	if err != nil {
		return nil, err
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Now()) })
	defer stop()
	deadline, _ := ctx.Deadline()
	_ = c.SetDeadline(deadline)
	frame := make([]byte, 2+len(q))
	binary.BigEndian.PutUint16(frame, uint16(len(q)))
	copy(frame[2:], q)
	if _, err := c.Write(frame); err != nil {
		return nil, err
	}
	var l [2]byte
	if _, err := io.ReadFull(c, l[:]); err != nil {
		return nil, err
	}
	resp := make([]byte, binary.BigEndian.Uint16(l[:]))
	if _, err := io.ReadFull(c, resp); err != nil {
		return nil, err
	}
	if _, err := checkResponse(resp, id, question); err != nil {
		return nil, err
	}
	return resp, nil
}
