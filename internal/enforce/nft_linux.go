//go:build linux

package enforce

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"sync/atomic"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"github.com/google/nftables/userdata"
	"golang.org/x/sys/unix"
)

// Chain names, as in hack/enforce-spike/ruleset.nft.
const (
	chainIngress  = "ingress_from_pods"
	chainPod      = "pod_interface"
	chainRedirect = "redirect_sandboxes"
	chainInput    = "input_from_sandboxes"
	chainForward  = "forward_sandboxes"
	chainOutput   = "output_to_sandboxes"
)

// Counter comments the rule set uses; tests read the counters by these.
const (
	CommentUnregistered  = "unregistered pod interface"
	CommentIPv6          = "sandbox ipv6"
	CommentSpoofed       = "spoofed source"
	CommentNonTCPNonDNS  = "sandbox non-tcp, non-dns"
	CommentNotViaRedir   = "sandbox to node, not via redirect"
	CommentForwardFrom   = "forward from sandbox"
	CommentForwardTo     = "forward to sandbox"
	CommentIngressDeliv  = "ingress delivery"
	CommentNodeToSandbox = "node to sandbox"
	CommentListenerTCP   = "listener port, tcp, not from a sandbox"
	CommentListenerUDP   = "listener port, udp, not from a sandbox"
	CommentSandboxSource = "sandbox source address leaving the node"
)

// metaKeyIIFKIND is NFT_META_IIFKIND, missing from x/sys/unix.
const metaKeyIIFKIND expr.MetaKey = 26

// NF_NAT_RANGE_PROTO_SPECIFIED: the redirect sets the destination port.
const natRangeProtoSpecified = 0x2

// IPS_DST_NAT: the connection was destination-NATed (redirected).
const ctStatusDNAT = 1 << 5

// OwnerMode says whether boxe-node takes ownership of the table.
type OwnerMode string

const (
	// OwnerAuto owns the table when the kernel supports owned, persistent
	// tables (6.9 and later), and builds it unowned when the kernel refuses
	// those flags as unsupported.
	OwnerAuto OwnerMode = "auto"
	// OwnerRequire owns the table or does not build it.
	OwnerRequire OwnerMode = "require"
	// OwnerNever builds the table unowned.
	OwnerNever OwnerMode = "never"
)

// ParseOwnerMode parses a -table-owner value.
func ParseOwnerMode(s string) (OwnerMode, error) {
	switch m := OwnerMode(s); m {
	case OwnerAuto, OwnerRequire, OwnerNever:
		return m, nil
	}
	return "", fmt.Errorf("table owner mode %q: want auto, require or never", s)
}

// ownedFlags are the flags of an owned table: only the owning netlink
// socket may change or delete it, and it outlives that socket, so a
// restarting boxe-node leaves it in place for the next one to take over.
const ownedFlags = nftables.TableFlagOwner | nftables.TableFlagPersist

// Table reads and programs the boxe table in the network namespace of the
// calling process. Apply and Delete are called from one goroutine; Read may
// be called concurrently with them.
type Table struct {
	// NetNSFd, when non-zero, programs the namespace behind this file
	// descriptor instead (tests).
	NetNSFd int
	// ListenerPorts is the listener port range the input chain closes to
	// every interface that is not a Sandbox's. Zero means
	// DefaultListenerPorts. It is part of the table's shape: a table built
	// for another range is not current.
	ListenerPorts PortRange
	// ListenerAddr, if set, is the node address a Sandbox's connections and
	// DNS are sent to (dnat), where the listeners accept them. Unset, they
	// are redirected, which sends them to the first address of the
	// interface they arrived on and drops them when it has none, as the
	// host end of a pod's veth has under Cilium and the AWS VPC CNI. It is
	// part of the table's shape.
	ListenerAddr netip.Addr
	// Owner is the ownership mode; empty means OwnerAuto.
	Owner OwnerMode

	// owner is the lasting netlink connection that owns the table.
	owner *nftables.Conn
	// portID is owner's netlink port ID, 0 before it is opened.
	portID atomic.Uint32
	// unowned: the kernel refused owned tables (OwnerAuto only).
	unowned atomic.Bool
	// applied is the elements of the last committed transaction.
	applied atomic.Pointer[Elements]
}

func (t *Table) ports() PortRange {
	if t.ListenerPorts == (PortRange{}) {
		return DefaultListenerPorts
	}
	return t.ListenerPorts
}

func (t *Table) mode() OwnerMode {
	if t.Owner == "" {
		return OwnerAuto
	}
	return t.Owner
}

// Owned reports whether the table is built owned.
func (t *Table) Owned() bool {
	return t.mode() == OwnerRequire || (t.mode() == OwnerAuto && !t.unowned.Load())
}

// wantFlags are the table flags boxe builds.
func (t *Table) wantFlags() nftables.TableFlags {
	if t.Owned() {
		return ownedFlags
	}
	return 0
}

// Applied returns the elements of the last committed transaction, or nil
// before the first.
func (t *Table) Applied() Elements {
	if p := t.applied.Load(); p != nil {
		return *p
	}
	return nil
}

// flagsMismatch checks the table's flags (a dormant table enforces nothing)
// and, for an owned table, that this process's connection owns it.
func (t *Table) flagsMismatch(have *nftables.Table) mismatch {
	want := t.wantFlags()
	if have.Flags != want {
		return mismatch(fmt.Sprintf("table flags %#x, want %#x", uint32(have.Flags), uint32(want)))
	}
	if want&nftables.TableFlagOwner != 0 {
		if id := t.portID.Load(); id == 0 || have.Owner != id {
			return mismatch(fmt.Sprintf("table owned by netlink port %d, not boxe-node's (%d)", have.Owner, id))
		}
	}
	return ""
}

// versionComment marks the table's shape: RulesetVersion and the listener
// range, in the comment of the first rule.
func (t *Table) versionComment() string {
	p := t.ports()
	s := fmt.Sprintf("node uplink; %s; listeners %d-%d", RulesetVersion, p.Min, p.Max)
	if t.ListenerAddr.IsValid() {
		s += " at " + t.ListenerAddr.String()
	}
	return s
}

// conn opens a short-lived connection, for reading.
func (t *Table) conn() (*nftables.Conn, error) {
	if t.NetNSFd != 0 {
		return nftables.New(nftables.WithNetNSFd(t.NetNSFd))
	}
	return nftables.New()
}

// ownerConn returns the lasting connection every change goes through, so
// that it owns the table.
func (t *Table) ownerConn() (*nftables.Conn, error) {
	if t.owner != nil {
		return t.owner, nil
	}
	opts := []nftables.ConnOption{nftables.AsLasting()}
	if t.NetNSFd != 0 {
		opts = append(opts, nftables.WithNetNSFd(t.NetNSFd))
	}
	c, err := nftables.New(opts...)
	if err != nil {
		return nil, err
	}
	id, err := c.GetPortID()
	if err != nil {
		_ = c.CloseLasting()
		return nil, fmt.Errorf("netlink port ID: %w", err)
	}
	t.owner = c
	t.portID.Store(id)
	return c, nil
}

// Close releases the owning connection. An owned table stays in the
// kernel, unowned, for the next boxe-node to take over.
func (t *Table) Close() error {
	if t.owner == nil {
		return nil
	}
	err := t.owner.CloseLasting()
	t.owner = nil
	t.portID.Store(0)
	return err
}

func table() *nftables.Table {
	return &nftables.Table{Family: nftables.TableFamilyINet, Name: TableName}
}

// Read returns the table's state. When it fails after finding the table,
// the Current it returns still has Exists and ForeignOwner set.
func (t *Table) Read() (Current, error) {
	c, err := t.conn()
	if err != nil {
		return Current{}, err
	}
	tables, err := c.ListTablesOfFamily(nftables.TableFamilyINet)
	if err != nil {
		return Current{}, fmt.Errorf("listing tables: %w", err)
	}
	var have *nftables.Table
	for _, tb := range tables {
		if tb.Name == TableName {
			have = tb
		}
	}
	if have == nil {
		return Current{}, nil
	}
	// On an error past this point, Read still returns Exists and
	// ForeignOwner, so that the caller can rebuild the table.
	cur := Current{Exists: true}
	cur.ForeignOwner = have.Flags&nftables.TableFlagOwner != 0 && have.Owner != t.portID.Load()
	tb := table()

	m, err := t.tableMismatch(c, have)
	if err != nil {
		return cur, err
	}
	cur.Mismatch = string(m)
	want := sets(tb)
	have2, err := c.GetSets(tb)
	if err != nil {
		return cur, fmt.Errorf("listing sets: %w", err)
	}
	byName := map[string]*nftables.Set{}
	for _, s := range have2 {
		byName[s.Name] = s
	}
	es := Elements{}
	for _, w := range want {
		s := byName[w.Name]
		if s == nil || s.IsMap != w.IsMap || s.KeyType.Bytes != w.KeyType.Bytes ||
			(w.IsMap && s.DataType.Bytes != w.DataType.Bytes) {
			// A table of an earlier version may lack a set: its other
			// elements are still read, so that the rebuild keeps the
			// registrations' ports.
			if cur.Mismatch == "" {
				cur.Mismatch = "set " + w.Name + " missing or of another type"
			}
			continue
		}
		elems, err := c.GetSetElements(s)
		if err != nil {
			return cur, fmt.Errorf("reading set %s: %w", s.Name, err)
		}
		es[s.Name] = map[string]Element{}
		for _, e := range elems {
			es.add(s.Name, Element{Key: e.Key, Val: e.Val, Comment: e.Comment})
		}
	}
	cur.Current, cur.Elements = cur.Mismatch == "", es
	return cur, nil
}

// Apply turns the table from cur into the state described by to, in one
// transaction. If the table is missing or not current, the transaction
// deletes it (when present) and creates it whole with to's elements.
func (t *Table) Apply(cur Current, to Elements) error {
	if !cur.Exists || !cur.Current {
		return t.rebuild(cur.Exists, to)
	}
	c, err := t.ownerConn()
	if err != nil {
		return err
	}
	ch := Diff(cur.Elements, to)
	if ch.Empty() {
		return nil
	}
	ss := sets(table())
	// Deletes first: an element whose value changes is removed and re-added.
	for _, name := range SetNames {
		if d := ch.Delete[name]; len(d) > 0 {
			if err := c.SetDeleteElements(ss[name], nftElements(d)); err != nil {
				return err
			}
		}
	}
	for _, name := range SetNames {
		if a := ch.Add[name]; len(a) > 0 {
			if err := c.SetAddElements(ss[name], nftElements(a)); err != nil {
				return err
			}
		}
	}
	if err := flush(c, "updating elements"); err != nil {
		return err
	}
	t.applied.Store(&to)
	return nil
}

// rebuild deletes the table (when present) and creates it whole, in one
// transaction from the owning connection, which takes ownership of it.
func (t *Table) rebuild(exists bool, to Elements) error {
	if !t.ports().Valid() {
		return fmt.Errorf("invalid listener port range %d-%d", t.ports().Min, t.ports().Max)
	}
	if a := t.ListenerAddr; a.IsValid() && (!a.Is4() || a.IsUnspecified() || a.IsLoopback()) {
		return fmt.Errorf("invalid listener address %s: want an IPv4 address of the node", a)
	}
	c, err := t.ownerConn()
	if err != nil {
		return err
	}
	if t.mode() == OwnerAuto && t.unowned.Load() && ownedSupported(c) {
		// A refusal seen earlier may have had another cause: try owned
		// again on every rebuild.
		t.unowned.Store(false)
	}
	err = t.build(c, exists, to)
	if err != nil && t.mode() == OwnerAuto && t.Owned() && errors.Is(err, unix.EOPNOTSUPP) && !ownedSupported(c) {
		// The kernel predates owned, persistent tables (6.9). Owning the
		// table without persist would delete it whenever boxe-node exits,
		// so build it unowned. The refusal alone does not tell: the kernel
		// also refuses to add the owner flag to a table someone created
		// meanwhile, hence the probe.
		t.unowned.Store(true)
		err = t.build(c, exists, to)
	}
	if err != nil {
		return err
	}
	t.applied.Store(&to)
	return nil
}

// ownedSupported creates and deletes a scratch owned, persistent table in
// one transaction, which the kernel refuses with EOPNOTSUPP only when it
// does not support those flags. The scratch table has a random name and is
// created exclusively, so that a table of that name made by someone else
// cannot pass for a kernel without owned tables.
func ownedSupported(c *nftables.Conn) bool {
	probe := &nftables.Table{Family: nftables.TableFamilyINet, Name: probeName(), Flags: ownedFlags}
	c.CreateTable(probe)
	c.DelTable(probe)
	return !errors.Is(c.Flush(), unix.EOPNOTSUPP)
}

// probeName is a fresh name for the owned-table probe.
func probeName() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return TableName + "-owner-probe-" + hex.EncodeToString(b[:])
}

func (t *Table) build(c *nftables.Conn, exists bool, to Elements) error {
	if exists {
		c.DelTable(table())
	}
	if err := t.add(c, to); err != nil {
		return err
	}
	return flush(c, "creating table")
}

// Delete removes the table, if present, in one transaction.
func (t *Table) Delete() error {
	// A table Read found but could not read whole is deleted all the same.
	cur, err := t.Read()
	if err != nil && !cur.Exists {
		return err
	}
	if !cur.Exists {
		return nil
	}
	c, err := t.ownerConn()
	if err != nil {
		return err
	}
	c.DelTable(table())
	if err := flush(c, "deleting table"); err != nil {
		return err
	}
	t.applied.Store(nil)
	return nil
}

func flush(c *nftables.Conn, what string) error {
	if err := c.Flush(); err != nil {
		return fmt.Errorf("nftables transaction (%s): %w", what, err)
	}
	return nil
}

func nftElements(es []Element) []nftables.SetElement {
	out := make([]nftables.SetElement, len(es))
	for i, e := range es {
		out[i] = nftables.SetElement{Key: e.Key, Val: e.Val, Comment: e.Comment}
	}
	return out
}

// sets returns the table's sets, with fixed IDs so rules in the same
// transaction can refer to them.
func sets(tb *nftables.Table) map[string]*nftables.Set {
	addrConcat := nftables.MustConcatSetType(nftables.TypeIFName, nftables.TypeIPAddr)
	listenerConcat := nftables.MustConcatSetType(nftables.TypeIFName, nftables.TypeInetService)
	all := []*nftables.Set{
		{Name: SetSandboxSrc, IsMap: true, KeyType: nftables.TypeIFName, DataType: nftables.TypeIPAddr,
			Comment: "Sandbox interface : the pod IP it may send from; element comment = pod UID"},
		{Name: SetTunnelPort, IsMap: true, KeyType: nftables.TypeIFName, DataType: nftables.TypeInetService,
			Comment: "Sandbox interface : its Tunnel port"},
		{Name: SetDNSPort, IsMap: true, KeyType: nftables.TypeIFName, DataType: nftables.TypeInetService,
			Comment: "Sandbox interface : its DNS relay port"},
		{Name: SetSandboxAddr, KeyType: addrConcat, Concatenation: true,
			Comment: "(interface, pod IP) pairs a Sandbox may send from"},
		{Name: SetSandboxIP, KeyType: nftables.TypeIPAddr,
			Comment: "Sandbox pod IPs: no packet the node sends carries one as its source"},
		{Name: SetSandboxListener, KeyType: listenerConcat, Concatenation: true,
			Comment: "(interface, port): the listeners a Sandbox may reach after redirection"},
		{Name: SetNodeIface, KeyType: nftables.TypeIFName, Comment: "the node's own uplink interfaces"},
		{Name: SetExempt, KeyType: nftables.TypeIFName, Comment: "pod interfaces of exempt (system) namespaces"},
	}
	out := map[string]*nftables.Set{}
	for i, s := range all {
		s.Table = tb
		s.ID = uint32(i + 1)
		s.KeyByteOrder = binaryutil.NativeEndian
		out[s.Name] = s
	}
	return out
}

func chains(tb *nftables.Table) []*nftables.Chain {
	accept := nftables.ChainPolicyAccept
	return []*nftables.Chain{
		// Before conntrack: everything a pod interface sends is checked here.
		{Name: chainIngress, Table: tb, Type: nftables.ChainTypeFilter, Hooknum: nftables.ChainHookPrerouting,
			Priority: nftables.ChainPriorityRaw, Policy: &accept},
		{Name: chainPod, Table: tb},
		// Before kube-proxy's DNAT (dstnat = -100), so Service IPs are redirected too.
		{Name: chainRedirect, Table: tb, Type: nftables.ChainTypeNAT, Hooknum: nftables.ChainHookPrerouting,
			Priority: nftables.ChainPriorityRef(-110), Policy: &accept},
		{Name: chainInput, Table: tb, Type: nftables.ChainTypeFilter, Hooknum: nftables.ChainHookInput,
			Priority: nftables.ChainPriorityRef(-10), Policy: &accept},
		{Name: chainForward, Table: tb, Type: nftables.ChainTypeFilter, Hooknum: nftables.ChainHookForward,
			Priority: nftables.ChainPriorityRef(-10), Policy: &accept},
		{Name: chainOutput, Table: tb, Type: nftables.ChainTypeFilter, Hooknum: nftables.ChainHookOutput,
			Priority: nftables.ChainPriorityRef(-10), Policy: &accept},
	}
}

// add adds the whole table, its sets with the given elements, its chains
// and rules to the transaction.
func (t *Table) add(c *nftables.Conn, es Elements) error {
	want := table()
	want.Flags = t.wantFlags()
	tb := c.AddTable(want)
	ss := sets(tb)
	for _, name := range SetNames {
		var elems []Element
		for _, k := range sortedKeys(es[name]) {
			elems = append(elems, es[name][k])
		}
		if err := c.AddSet(ss[name], nftElements(elems)); err != nil {
			return fmt.Errorf("set %s: %w", name, err)
		}
	}
	rs := t.rules(tb, ss)
	// All chains before any rule: a jump must name an existing chain.
	chs := chains(tb)
	for _, ch := range chs {
		c.AddChain(ch)
	}
	for _, ch := range chs {
		for _, r := range rs[ch.Name] {
			r.Chain = ch
			c.AddRule(r)
		}
	}
	return nil
}

// rules returns each chain's rules, in order. Chain is left for build to set.
func (t *Table) rules(tb *nftables.Table, ss map[string]*nftables.Set) map[string][]*nftables.Rule {
	lp := t.ports()
	r := func(comment string, parts ...any) *nftables.Rule {
		rule := &nftables.Rule{Table: tb, Exprs: flatten(parts)}
		if comment != "" {
			rule.UserData = userdata.AppendString(nil, userdata.TypeComment, comment)
		}
		return rule
	}
	return map[string][]*nftables.Rule{
		chainIngress: {
			// The node's uplink is accepted: on kind it is itself a veth.
			r(t.versionComment(), iif(), in(ss[SetNodeIface]), accept()),
			// Only a positive match enters the checks: interfaces with no kind
			// (lo) make a negated test fail to match.
			r("", meta(metaKeyIIFKIND, 1), &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: ifname("veth")},
				&expr.Verdict{Kind: expr.VerdictJump, Chain: chainPod}),
		},
		chainPod: {
			r("", iif(), in(ss[SetExempt]), accept()),
			// Standing drop: a pod interface nobody registered gets nothing.
			r(CommentUnregistered, iif(), notIn(ss[SetSandboxSrc]), counter(), drop()),
			r(CommentIPv6, nfproto(unix.NFPROTO_IPV6), counter(), drop()),
			r(CommentSpoofed, nfproto(unix.NFPROTO_IPV4), iif(),
				&expr.Payload{DestRegister: 2, Base: expr.PayloadBaseNetworkHeader, Offset: 12, Len: 4},
				notIn(ss[SetSandboxAddr]), counter(), drop()),
			r("", l4proto(unix.IPPROTO_TCP), accept()),
			r("", l4proto(unix.IPPROTO_UDP), dport(1), eq(1, port(53)), accept()),
			r(CommentNonTCPNonDNS, counter(), drop()),
		},
		chainRedirect: {
			r("", iif(), in(ss[SetSandboxSrc]), l4proto(unix.IPPROTO_UDP), dport(1), eq(1, port(53)),
				iif(), mapTo(ss[SetDNSPort]), t.toListener()),
			r("", iif(), in(ss[SetSandboxSrc]), l4proto(unix.IPPROTO_TCP), dport(1), eq(1, port(53)),
				iif(), mapTo(ss[SetDNSPort]), t.toListener()),
			r("", iif(), in(ss[SetSandboxSrc]), l4proto(unix.IPPROTO_TCP),
				iif(), mapTo(ss[SetTunnelPort]), t.toListener()),
		},
		chainInput: {
			// From a Sandbox, never by connection state alone: another
			// table's conntrack helper or expectation, or a packet rewritten
			// after the redirect, must not reach the node. Replies to
			// connections the node opened to the Sandbox (ingress delivery).
			r("", iif(), in(ss[SetSandboxSrc]), &expr.Ct{Register: 1, Key: expr.CtKeyDIRECTION},
				eq(1, []byte{1}), accept()),
			// Connections redirected to its own listeners, every packet.
			r("", iif(), in(ss[SetSandboxSrc]), &expr.Ct{Register: 1, Key: expr.CtKeySTATUS}, mask(1, ctStatusDNAT), neq0(1),
				iif(), dport(2), in(ss[SetSandboxListener]), accept()),
			r(CommentNotViaRedir, iif(), in(ss[SetSandboxSrc]), counter(), drop()),
			// Replies to connections the node (or a host-network pod) opened,
			// whatever their source port, and the rest of every connection
			// admitted below.
			r("", ctEstablishedRelated(), accept()),
			// From anywhere else (other pods, the node itself on lo or its
			// uplink, other nodes): nothing new reaches the listener range.
			// Everything else on those interfaces is not boxe's.
			r(CommentListenerTCP, l4proto(unix.IPPROTO_TCP), dport(1), inRange(1, lp), counter(), drop()),
			r(CommentListenerUDP, l4proto(unix.IPPROTO_UDP), dport(1), inRange(1, lp), counter(), drop()),
		},
		chainForward: {
			r(CommentForwardFrom, iif(), in(ss[SetSandboxSrc]), counter(), drop()),
			r(CommentForwardTo, oif(), in(ss[SetSandboxSrc]), counter(), drop()),
		},
		chainOutput: {
			// Nothing the node sends carries a Sandbox's address as its
			// source: the node answers a redirected connection from its own
			// address. What does is a copy of a Sandbox's packet another
			// table made (dup, TEE) or a packet forwarded on its behalf.
			r(CommentSandboxSource, nfproto(unix.NFPROTO_IPV4),
				&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: 12, Len: 4},
				in(ss[SetSandboxIP]), counter(), drop()),
			r("", oif(), notIn(ss[SetSandboxSrc]), accept()),
			// Every packet accepted from here on leaves by a Sandbox
			// interface and is stamped for the to-Guest check on it.
			r("", ctEstablishedRelated(), stamp(), accept()),
			// Ingress delivery, only to the pod IP of the Sandbox whose
			// interface the packet leaves by.
			r(CommentIngressDeliv, meta(expr.MetaKeyMARK, 1), eq(1, binaryutil.NativeEndian.PutUint32(IngressDeliveryMark)),
				nfproto(unix.NFPROTO_IPV4), oif(),
				&expr.Payload{DestRegister: 2, Base: expr.PayloadBaseNetworkHeader, Offset: 16, Len: 4},
				in(ss[SetSandboxAddr]), stamp(), accept()),
			r(CommentNodeToSandbox, counter(), drop()),
		},
	}
}

func meta(k expr.MetaKey, reg uint32) *expr.Meta { return &expr.Meta{Key: k, Register: reg} }
func iif() *expr.Meta                            { return meta(expr.MetaKeyIIFNAME, 1) }
func oif() *expr.Meta                            { return meta(expr.MetaKeyOIFNAME, 1) }
func accept() *expr.Verdict                      { return &expr.Verdict{Kind: expr.VerdictAccept} }
func drop() *expr.Verdict                        { return &expr.Verdict{Kind: expr.VerdictDrop} }
func counter() *expr.Counter                     { return &expr.Counter{} }

func in(s *nftables.Set) *expr.Lookup {
	return &expr.Lookup{SourceRegister: 1, SetName: s.Name, SetID: s.ID}
}

func notIn(s *nftables.Set) *expr.Lookup {
	l := in(s)
	l.Invert = true
	return l
}

func mapTo(s *nftables.Set) *expr.Lookup {
	l := in(s)
	l.DestRegister, l.IsDestRegSet = 1, true
	return l
}

func eq(reg uint32, data []byte) *expr.Cmp {
	return &expr.Cmp{Op: expr.CmpOpEq, Register: reg, Data: data}
}

func inRange(reg uint32, r PortRange) *expr.Range {
	return &expr.Range{Op: expr.CmpOpEq, Register: reg, FromData: port(r.Min), ToData: port(r.Max)}
}

func neq0(reg uint32) *expr.Cmp {
	return &expr.Cmp{Op: expr.CmpOpNeq, Register: reg, Data: []byte{0, 0, 0, 0}}
}

func mask(reg uint32, bits uint32) *expr.Bitwise {
	return &expr.Bitwise{SourceRegister: reg, DestRegister: reg, Len: 4,
		Mask: binaryutil.NativeEndian.PutUint32(bits), Xor: []byte{0, 0, 0, 0}}
}

// flatten turns a list of expressions and expression slices into one list.
func flatten(parts []any) []expr.Any {
	var out []expr.Any
	for _, p := range parts {
		switch v := p.(type) {
		case []expr.Any:
			out = append(out, v...)
		case expr.Any:
			out = append(out, v)
		default:
			panic(fmt.Sprintf("enforce: not an expression: %T", p))
		}
	}
	return out
}

func nfproto(p byte) []expr.Any {
	return []expr.Any{meta(expr.MetaKeyNFPROTO, 1), eq(1, []byte{p})}
}

func l4proto(p byte) []expr.Any {
	return []expr.Any{meta(expr.MetaKeyL4PROTO, 1), eq(1, []byte{p})}
}

func dport(reg uint32) *expr.Payload {
	return &expr.Payload{DestRegister: reg, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2}
}

// stamp sets the packet's priority to ToGuestPriority.
func stamp() []expr.Any {
	return []expr.Any{
		&expr.Immediate{Register: 1, Data: binaryutil.NativeEndian.PutUint32(ToGuestPriority)},
		&expr.Meta{Key: expr.MetaKeyPRIORITY, SourceRegister: true, Register: 1},
	}
}

// toListener sends the packet to the port in register 1: at ListenerAddr
// when it is set, else at the receiving interface's address.
func (t *Table) toListener() []expr.Any {
	if !t.ListenerAddr.IsValid() {
		return []expr.Any{redirect()}
	}
	a := t.ListenerAddr.As4()
	return []expr.Any{
		&expr.Immediate{Register: 2, Data: a[:]},
		&expr.NAT{Type: expr.NATTypeDestNAT, Family: unix.NFPROTO_IPV4, RegAddrMin: 2, RegAddrMax: 2, RegProtoMin: 1, RegProtoMax: 1, Specified: true},
	}
}

func redirect() *expr.Redir {
	return &expr.Redir{RegisterProtoMin: 1, RegisterProtoMax: 1, Flags: natRangeProtoSpecified}
}

func ctEstablishedRelated() []expr.Any {
	return []expr.Any{&expr.Ct{Register: 1, Key: expr.CtKeySTATE},
		mask(1, expr.CtStateBitESTABLISHED|expr.CtStateBitRELATED), neq0(1)}
}
