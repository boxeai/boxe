//go:build linux

package enforce

import (
	"errors"
	"fmt"
	"os"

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
)

// metaKeyIIFKIND is NFT_META_IIFKIND, missing from x/sys/unix.
const metaKeyIIFKIND expr.MetaKey = 26

// NF_NAT_RANGE_PROTO_SPECIFIED: the redirect sets the destination port.
const natRangeProtoSpecified = 0x2

// IPS_DST_NAT: the connection was destination-NATed (redirected).
const ctStatusDNAT = 1 << 5

// Table reads and programs the boxe table in the network namespace of the
// calling process.
type Table struct {
	// NetNSFd, when non-zero, programs the namespace behind this file
	// descriptor instead (tests).
	NetNSFd int
	// ListenerPorts is the listener port range the input chain closes to
	// every interface that is not a Sandbox's. Zero means
	// DefaultListenerPorts. It is part of the table's shape: a table built
	// for another range is not current.
	ListenerPorts PortRange
}

func (t *Table) ports() PortRange {
	if t.ListenerPorts == (PortRange{}) {
		return DefaultListenerPorts
	}
	return t.ListenerPorts
}

// versionComment marks the table's shape: RulesetVersion and the listener
// range, in the comment of the first rule.
func (t *Table) versionComment() string {
	p := t.ports()
	return fmt.Sprintf("node uplink; %s; listeners %d-%d", RulesetVersion, p.Min, p.Max)
}

func (t *Table) conn() (*nftables.Conn, error) {
	if t.NetNSFd != 0 {
		return nftables.New(nftables.WithNetNSFd(t.NetNSFd))
	}
	return nftables.New()
}

func table() *nftables.Table {
	return &nftables.Table{Family: nftables.TableFamilyINet, Name: TableName}
}

// Read returns the table's state.
func (t *Table) Read() (Current, error) {
	c, err := t.conn()
	if err != nil {
		return Current{}, err
	}
	tables, err := c.ListTablesOfFamily(nftables.TableFamilyINet)
	if err != nil {
		return Current{}, fmt.Errorf("listing tables: %w", err)
	}
	found := false
	for _, tb := range tables {
		found = found || tb.Name == TableName
	}
	if !found {
		return Current{}, nil
	}
	cur := Current{Exists: true}
	tb := table()

	chainsOK, err := t.chainsCurrent(c, tb)
	if err != nil {
		return cur, err
	}
	want := sets(tb)
	have, err := c.GetSets(tb)
	if err != nil {
		return cur, fmt.Errorf("listing sets: %w", err)
	}
	byName := map[string]*nftables.Set{}
	for _, s := range have {
		byName[s.Name] = s
	}
	es := Elements{}
	for _, w := range want {
		s := byName[w.Name]
		if s == nil || s.IsMap != w.IsMap || s.KeyType.Bytes != w.KeyType.Bytes ||
			(w.IsMap && s.DataType.Bytes != w.DataType.Bytes) {
			return cur, nil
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
	cur.Current, cur.Elements = chainsOK, es
	return cur, nil
}

// chainsCurrent checks every chain exists with the expected number of rules
// and the first rule carries RulesetVersion.
func (t *Table) chainsCurrent(c *nftables.Conn, tb *nftables.Table) (bool, error) {
	ss := sets(tb)
	want := t.rules(tb, ss)
	for _, ch := range chains(tb) {
		rs, err := c.GetRules(tb, ch)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ENOENT) {
				return false, nil
			}
			return false, fmt.Errorf("reading chain %s: %w", ch.Name, err)
		}
		if len(rs) != len(want[ch.Name]) {
			return false, nil
		}
		if ch.Name == chainIngress {
			v, _ := userdata.GetString(rs[0].UserData, userdata.TypeComment)
			if v != t.versionComment() {
				return false, nil
			}
		}
	}
	return true, nil
}

// Apply turns the table from cur into the state described by to, in one
// transaction. If the table is missing or not current, the transaction
// deletes it (when present) and creates it whole with to's elements.
func (t *Table) Apply(cur Current, to Elements) error {
	c, err := t.conn()
	if err != nil {
		return err
	}
	tb := table()
	if !cur.Exists || !cur.Current {
		if cur.Exists {
			c.DelTable(tb)
		}
		if !t.ports().Valid() {
			return fmt.Errorf("invalid listener port range %d-%d", t.ports().Min, t.ports().Max)
		}
		if err := t.build(c, to); err != nil {
			return err
		}
		return flush(c, "creating table")
	}
	ch := Diff(cur.Elements, to)
	if ch.Empty() {
		return nil
	}
	ss := sets(tb)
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
	return flush(c, "updating elements")
}

// Delete removes the table, if present, in one transaction.
func (t *Table) Delete() error {
	cur, err := t.Read()
	if err != nil || !cur.Exists {
		return err
	}
	c, err := t.conn()
	if err != nil {
		return err
	}
	c.DelTable(table())
	return flush(c, "deleting table")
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

// build adds the whole table, its sets with the given elements, its chains
// and rules to the transaction.
func (t *Table) build(c *nftables.Conn, es Elements) error {
	tb := c.AddTable(table())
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
			// (lo) make a negated test fail to match (P0.4 trap 2).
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
				iif(), mapTo(ss[SetDNSPort]), redirect()),
			r("", iif(), in(ss[SetSandboxSrc]), l4proto(unix.IPPROTO_TCP), dport(1), eq(1, port(53)),
				iif(), mapTo(ss[SetDNSPort]), redirect()),
			r("", iif(), in(ss[SetSandboxSrc]), l4proto(unix.IPPROTO_TCP),
				iif(), mapTo(ss[SetTunnelPort]), redirect()),
		},
		chainInput: {
			// Replies to connections the node (or a host-network pod) opened,
			// whatever their source port, and the rest of every connection
			// admitted below.
			r("", ctEstablishedRelated(), accept()),
			// From a Sandbox: only connections redirected to its own listeners.
			r("", iif(), in(ss[SetSandboxSrc]), &expr.Ct{Register: 1, Key: expr.CtKeySTATUS}, mask(1, ctStatusDNAT), neq0(1),
				iif(), dport(2), in(ss[SetSandboxListener]), accept()),
			r(CommentNotViaRedir, iif(), in(ss[SetSandboxSrc]), counter(), drop()),
			// From anywhere else (other pods, the node itself on lo or its
			// uplink, other nodes): nothing new reaches the listener range
			// (P1.8 finding). Everything else on those interfaces is not boxe's.
			r(CommentListenerTCP, l4proto(unix.IPPROTO_TCP), dport(1), inRange(1, lp), counter(), drop()),
			r(CommentListenerUDP, l4proto(unix.IPPROTO_UDP), dport(1), inRange(1, lp), counter(), drop()),
		},
		chainForward: {
			r(CommentForwardFrom, iif(), in(ss[SetSandboxSrc]), counter(), drop()),
			r(CommentForwardTo, oif(), in(ss[SetSandboxSrc]), counter(), drop()),
		},
		chainOutput: {
			r("", oif(), notIn(ss[SetSandboxSrc]), accept()),
			r("", ctEstablishedRelated(), accept()),
			r(CommentIngressDeliv, meta(expr.MetaKeyMARK, 1), eq(1, binaryutil.NativeEndian.PutUint32(IngressDeliveryMark)), accept()),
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

func redirect() *expr.Redir {
	return &expr.Redir{RegisterProtoMin: 1, RegisterProtoMax: 1, Flags: natRangeProtoSpecified}
}

func ctEstablishedRelated() []expr.Any {
	return []expr.Any{&expr.Ct{Register: 1, Key: expr.CtKeySTATE},
		mask(1, expr.CtStateBitESTABLISHED|expr.CtStateBitRELATED), neq0(1)}
}
