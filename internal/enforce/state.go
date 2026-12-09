// Package enforce programs boxe's node confinement rule set
// (docs/dev/architecture.md section 4) as nftables table "inet boxe" in the node's root
// network namespace, and reads it back.
//
// The rule set's chains are fixed; everything that varies per node lives in
// its sets and maps, which State describes. Every change is one nftables
// transaction: the kernel applies all of it or none of it, so a packet never
// sees a half-applied state.
package enforce

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// TableName is the nftables table boxe owns, in family inet.
const TableName = "boxe"

// IngressDeliveryMark is the socket mark that lets the node open a new
// connection to a Sandbox (docs/dev/contracts/node-listeners.md).
const IngressDeliveryMark = 0x0b0e

// ToGuestPriority is the packet priority (skb->priority, tc class b0e:1)
// the output chain sets on every packet it accepts towards a Sandbox
// interface. The to-Guest check on the interface's TCX egress hook passes
// only packets that carry it, so what reaches the veth some other way than
// through that chain is dropped (docs/dev/contracts/node-listeners.md).
const ToGuestPriority = 0x0b0e0001

// RulesetVersion names the shape of the chains. It is stored in the comment
// of the table's first rule, together with the listener port range. Read
// compares the whole table with what this build creates, so any other
// version or range is rebuilt (in one transaction, keeping the elements);
// the version tells an operator which build wrote a table. Bump it whenever
// the chains change.
//
// v2: the input chain also drops new TCP and UDP to the listener
// port range from every interface that is not a Sandbox's.
//
// v3: the input chain admits from a Sandbox only replies to connections the
// node opened and redirected packets to its own listeners, never by
// connection state alone; the output chain drops every packet with a
// Sandbox's source address, and admits the ingress-delivery mark only
// towards the Sandbox's own (interface, pod IP) pair.
//
// v4: the output chain stamps every packet it accepts towards a Sandbox
// interface with ToGuestPriority.
//
// v5: with a listener address, a Sandbox's connections and DNS are sent to
// that node address (dnat) instead of redirected.
const RulesetVersion = "boxe-ruleset/v5"

// PortRange is the inclusive listener port range the rule set protects.
type PortRange struct{ Min, Max uint16 }

// DefaultListenerPorts is the contract's default listener range
// (docs/dev/contracts/node-listeners.md).
var DefaultListenerPorts = PortRange{Min: 20000, Max: 29999}

// Valid reports whether the range is non-empty and excludes port 0.
func (r PortRange) Valid() bool { return r.Min > 0 && r.Min <= r.Max }

// Contains reports whether p is in the range.
func (r PortRange) Contains(p uint16) bool { return p >= r.Min && p <= r.Max }

// Set and map names, as in hack/enforce-spike/ruleset.nft.
const (
	SetSandboxSrc      = "sandbox_src"      // map ifname : ipv4_addr, comment = pod UID
	SetTunnelPort      = "tunnel_port"      // map ifname : inet_service
	SetDNSPort         = "dns_port"         // map ifname : inet_service
	SetSandboxAddr     = "sandbox_addr"     // set ifname . ipv4_addr
	SetSandboxIP       = "sandbox_ip"       // set ipv4_addr
	SetSandboxListener = "sandbox_listener" // set ifname . inet_service
	SetNodeIface       = "node_iface"       // set ifname
	SetExempt          = "exempt"           // set ifname
)

// SetNames lists every set and map of the table.
var SetNames = []string{SetSandboxSrc, SetTunnelPort, SetDNSPort, SetSandboxAddr, SetSandboxIP, SetSandboxListener, SetNodeIface, SetExempt}

// ifNameSize is IFNAMSIZ: interface names are at most 15 bytes plus a NUL.
const ifNameSize = 16

// Sandbox is one registered Sandbox interface.
type Sandbox struct {
	Interface  string
	PodUID     string
	PodIP      netip.Addr
	TunnelPort uint16
	DNSPort    uint16
}

// State is everything in the table that varies: the node's uplink
// interfaces, the exempt pod interfaces and the registered Sandboxes.
type State struct {
	NodeInterfaces []string
	Exempt         []string
	Sandboxes      []Sandbox
}

// Normalize sorts the state so that equal states compare equal.
func (s *State) Normalize() {
	slices.Sort(s.NodeInterfaces)
	s.NodeInterfaces = slices.Compact(s.NodeInterfaces)
	slices.Sort(s.Exempt)
	s.Exempt = slices.Compact(s.Exempt)
	slices.SortFunc(s.Sandboxes, func(a, b Sandbox) int { return strings.Compare(a.Interface, b.Interface) })
}

// Validate checks the state can be programmed: valid interface names, no
// interface in two roles, IPv4 pod addresses, and non-zero ports used once.
func (s State) Validate() error {
	role := map[string]string{}
	claim := func(name, r string) error {
		if err := validIfName(name); err != nil {
			return fmt.Errorf("%s interface: %w", r, err)
		}
		if prev, ok := role[name]; ok {
			return fmt.Errorf("interface %q is both %s and %s", name, prev, r)
		}
		role[name] = r
		return nil
	}
	for _, n := range s.NodeInterfaces {
		if err := claim(n, "node"); err != nil {
			return err
		}
	}
	for _, n := range s.Exempt {
		if err := claim(n, "exempt"); err != nil {
			return err
		}
	}
	ports := map[uint16]string{}
	for _, sb := range s.Sandboxes {
		if err := claim(sb.Interface, "sandbox"); err != nil {
			return err
		}
		if !sb.PodIP.Is4() {
			return fmt.Errorf("sandbox %s: pod IP %v is not IPv4", sb.Interface, sb.PodIP)
		}
		if sb.PodUID == "" {
			return fmt.Errorf("sandbox %s: no pod UID", sb.Interface)
		}
		for _, p := range []uint16{sb.TunnelPort, sb.DNSPort} {
			if p == 0 {
				return fmt.Errorf("sandbox %s: zero port", sb.Interface)
			}
			if prev, ok := ports[p]; ok {
				return fmt.Errorf("port %d used by %s and %s", p, prev, sb.Interface)
			}
			ports[p] = sb.Interface
		}
	}
	return nil
}

func validIfName(n string) error {
	if n == "" || len(n) >= ifNameSize || strings.ContainsAny(n, "\x00/ ") {
		return fmt.Errorf("invalid interface name %q", n)
	}
	return nil
}

// Current is the table as read from the kernel.
type Current struct {
	// Exists: a table inet boxe is present.
	Exists bool
	// Current: it is exactly the table boxe builds, but for its elements:
	// flags and owner, chains, rules expression by expression, set
	// definitions, and nothing else. A table that exists but is not current
	// is rebuilt on the next Apply.
	Current bool
	// Mismatch says why a table that exists is not current.
	Mismatch string
	// ForeignOwner: the table is owned by a netlink socket that is not this
	// Table's. Only that socket can change or delete it.
	ForeignOwner bool
	// Elements of its sets, when it exists and its sets have the expected
	// shape, even if its chains are not current: a rebuild after a
	// RulesetVersion bump can then keep the registrations' ports.
	Elements Elements
}

// Bypass is a hook on a pod interface that lets the pod's packets skip
// table inet boxe: they are redirected, bridged or claimed by another
// device before the inet hooks see them with the pod's interface as iif.
type Bypass struct {
	Interface string
	What      string
}

func (b Bypass) String() string { return b.Interface + ": " + b.What }

// Element is one set or map element in kernel encoding.
type Element struct {
	Key     []byte
	Val     []byte
	Comment string
}

func (e Element) equal(o Element) bool {
	return bytes.Equal(e.Key, o.Key) && bytes.Equal(e.Val, o.Val) && e.Comment == o.Comment
}

// Elements maps a set name to its elements, keyed by string(Key).
type Elements map[string]map[string]Element

func (es Elements) add(set string, e Element) {
	if es[set] == nil {
		es[set] = map[string]Element{}
	}
	es[set][string(e.Key)] = e
}

// Len counts all elements.
func (es Elements) Len() int {
	n := 0
	for _, m := range es {
		n += len(m)
	}
	return n
}

// ElementsOf encodes a state into the elements of each set.
func ElementsOf(s State) Elements {
	es := Elements{}
	for _, set := range SetNames {
		es[set] = map[string]Element{}
	}
	for _, n := range s.NodeInterfaces {
		es.add(SetNodeIface, Element{Key: ifname(n)})
	}
	for _, n := range s.Exempt {
		es.add(SetExempt, Element{Key: ifname(n)})
	}
	for _, sb := range s.Sandboxes {
		ip := sb.PodIP.As4()
		es.add(SetSandboxSrc, Element{Key: ifname(sb.Interface), Val: ip[:], Comment: sb.PodUID})
		es.add(SetTunnelPort, Element{Key: ifname(sb.Interface), Val: port(sb.TunnelPort)})
		es.add(SetDNSPort, Element{Key: ifname(sb.Interface), Val: port(sb.DNSPort)})
		es.add(SetSandboxAddr, Element{Key: concat(ifname(sb.Interface), ip[:])})
		es.add(SetSandboxIP, Element{Key: ip[:]})
		es.add(SetSandboxListener, Element{Key: concat(ifname(sb.Interface), port(sb.TunnelPort))})
		es.add(SetSandboxListener, Element{Key: concat(ifname(sb.Interface), port(sb.DNSPort))})
	}
	return es
}

// StateOf decodes the state from the maps that define it (sandbox_src,
// tunnel_port, dns_port, node_iface, exempt). A Sandbox missing from any of
// the three maps is left out; the derived sets are not consulted.
func StateOf(es Elements) State {
	var s State
	for _, e := range es[SetNodeIface] {
		s.NodeInterfaces = append(s.NodeInterfaces, ifnameString(e.Key))
	}
	for _, e := range es[SetExempt] {
		s.Exempt = append(s.Exempt, ifnameString(e.Key))
	}
	for k, src := range es[SetSandboxSrc] {
		t, okT := es[SetTunnelPort][k]
		d, okD := es[SetDNSPort][k]
		ip, okIP := netip.AddrFromSlice(src.Val)
		if !okT || !okD || !okIP || len(t.Val) != 2 || len(d.Val) != 2 {
			continue
		}
		s.Sandboxes = append(s.Sandboxes, Sandbox{
			Interface:  ifnameString(src.Key),
			PodUID:     src.Comment,
			PodIP:      ip,
			TunnelPort: binary.BigEndian.Uint16(t.Val),
			DNSPort:    binary.BigEndian.Uint16(d.Val),
		})
	}
	s.Normalize()
	return s
}

// Change is the element difference between two Elements, per set.
type Change struct {
	Delete map[string][]Element
	Add    map[string][]Element
}

// Empty reports whether nothing changes.
func (c Change) Empty() bool {
	for _, v := range c.Delete {
		if len(v) > 0 {
			return false
		}
	}
	for _, v := range c.Add {
		if len(v) > 0 {
			return false
		}
	}
	return true
}

// Diff returns what turns from into to. An element whose value or comment
// changes is deleted and added again; both happen in one transaction.
func Diff(from, to Elements) Change {
	c := Change{Delete: map[string][]Element{}, Add: map[string][]Element{}}
	for _, set := range SetNames {
		for _, k := range sortedKeys(from[set]) {
			if n, ok := to[set][k]; !ok || !n.equal(from[set][k]) {
				c.Delete[set] = append(c.Delete[set], from[set][k])
			}
		}
		for _, k := range sortedKeys(to[set]) {
			if o, ok := from[set][k]; !ok || !o.equal(to[set][k]) {
				c.Add[set] = append(c.Add[set], to[set][k])
			}
		}
	}
	return c
}

func sortedKeys(m map[string]Element) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	slices.Sort(ks)
	return ks
}

func ifname(n string) []byte {
	b := make([]byte, ifNameSize)
	copy(b, n)
	return b
}

func ifnameString(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}

func port(p uint16) []byte { return binary.BigEndian.AppendUint16(nil, p) }

// concat builds a concatenated key: each field padded to a multiple of 4
// bytes, the way nftables lays concatenations out in registers.
func concat(fields ...[]byte) []byte {
	var out []byte
	for _, f := range fields {
		out = append(out, f...)
		if r := len(f) % 4; r != 0 {
			out = append(out, make([]byte, 4-r)...)
		}
	}
	return out
}
