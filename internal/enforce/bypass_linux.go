//go:build linux

package enforce

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"

	mnl "github.com/mdlayher/netlink"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/boxeai/boxe/internal/tcx"
)

// ScanBypasses checks every veth in the calling process's network namespace
// whose name skip does not claim (the node's uplinks and exempt pods) for
// the hooks that act before the inet prerouting hook: an XDP program, a
// TCX program ahead of boxe's head program, a tc ingress or clsact qdisc
// unless boxe's programs run first on both TCX hooks, a master device
// (bridge, bond, VRF), an upper device (macvlan, ipvlan, VLAN, which take
// the packet under their own name), MPLS input (MPLS forwarding passes no
// netfilter hook), and a netdev-family or inet ingress chain or flowtable
// bound to it. On a kernel with TCX, an egress hook without boxe's
// to-Guest check first is reported as well. An interface that cannot be
// checked is reported too: the scan fails closed. It changes nothing.
func ScanBypasses(skip func(name string) bool) ([]Bypass, error) {
	found, _, err := scanBypasses(skip, false)
	return found, err
}

// AttachAndScan attaches boxe's head programs first on the TCX hooks of
// each veth skip does not claim that lacks them (the pass-only program on
// ingress, the to-Guest check on egress), then scans as ScanBypasses.
// Programs already on a hook stay, behind it. It also returns the attaches
// that failed (a kernel without TCX is not one): the scan judges those
// veths without the program, and one without the to-Guest check is a
// bypass.
func AttachAndScan(skip func(name string) bool) ([]Bypass, []error, error) {
	return scanBypasses(skip, true)
}

func scanBypasses(skip func(name string) bool, attach bool) ([]Bypass, []error, error) {
	var attachErrs []error
	links, err := netlink.LinkList()
	if err != nil {
		return nil, nil, fmt.Errorf("listing links: %w", err)
	}
	byIndex := map[int]netlink.Link{}
	for _, l := range links {
		byIndex[l.Attrs().Index] = l
	}
	pods := map[int]string{}
	for _, l := range links {
		a := l.Attrs()
		if l.Type() == "veth" && !skip(a.Name) {
			pods[a.Index] = a.Name
		}
	}
	var out []Bypass
	add := func(name, what string, args ...any) {
		out = append(out, Bypass{Interface: name, What: fmt.Sprintf(what, args...)})
	}
	for _, l := range links {
		a := l.Attrs()
		// An upper device in this namespace on top of a pod veth. A veth's
		// own parent index is its peer's, in the pod's namespace.
		if p, ok := pods[a.ParentIndex]; ok && l.Type() != "veth" && a.NetNsID < 0 {
			add(p, "upper device %s (%s)", a.Name, l.Type())
		}
		name, ok := pods[a.Index]
		if !ok {
			continue
		}
		if a.MasterIndex != 0 {
			m := strconv.Itoa(a.MasterIndex)
			if ml := byIndex[a.MasterIndex]; ml != nil {
				m = ml.Attrs().Name + " (" + ml.Type() + ")"
			}
			add(name, "enslaved to %s", m)
		}
		if a.Xdp != nil && a.Xdp.Attached {
			add(name, "XDP program %d attached", a.Xdp.ProgId)
		}
		idx := a.Index
		if m := mplsBypass(mplsSysctl, name, func() bool { return linkExists(idx) }); m != "" {
			add(name, "%s", m)
		}
		heads := true
		for _, dir := range []tcx.Direction{tcx.Ingress, tcx.Egress} {
			h := checkHook(a.Index, dir, attach)
			heads = heads && h.headFirst
			if h.bypass != "" {
				add(name, "%s", h.bypass)
			}
			if h.attachErr != nil {
				attachErrs = append(attachErrs, fmt.Errorf("%s %s: %w", name, dir, h.attachErr))
			}
		}
		qs, err := netlink.QdiscList(l)
		if err != nil && !gone(err) {
			add(name, "tc qdiscs unreadable: %v", err)
		}
		for _, q := range qs {
			// boxe's head program, first on both TCX hooks, keeps every
			// packet from the legacy tc hook.
			if t := q.Type(); (t == "ingress" || t == "clsact") && !heads {
				add(name, "tc %s qdisc", t)
			}
		}
	}

	names := make([]string, 0, len(pods))
	for _, n := range pods {
		names = append(names, n)
	}
	hooks, err := deviceHooks()
	if err != nil {
		for _, n := range names {
			add(n, "nftables device hooks unreadable: %v", err)
		}
	}
	for _, h := range hooks {
		for _, n := range names {
			if slices.ContainsFunc(h.devices, func(d string) bool { return deviceMatches(d, n) }) {
				add(n, "%s", h.what)
			}
		}
	}
	slices.SortFunc(out, func(a, b Bypass) int { return strings.Compare(a.String(), b.String()) })
	return slices.Compact(out), attachErrs, nil
}

// linkExists is false only when the kernel says the link is gone.
func linkExists(index int) bool {
	_, err := netlink.LinkByIndex(index)
	var nf netlink.LinkNotFoundError
	return !errors.As(err, &nf) && !gone(err)
}

// gone: the link went away during the scan.
func gone(err error) bool {
	return errors.Is(err, unix.ENODEV) || errors.Is(err, unix.ENOENT)
}

// deviceMatches reports whether a hook's device spec names dev. Recent
// kernels accept a trailing "*" as a name prefix.
func deviceMatches(spec, dev string) bool {
	if p, ok := strings.CutSuffix(spec, "*"); ok {
		return strings.HasPrefix(dev, p)
	}
	return spec == dev
}

// deviceHook is an nftables object bound to network devices.
type deviceHook struct {
	what    string
	devices []string
}

// NF_INET_INGRESS: the inet family's ingress hook (Linux 5.10).
const nfInetIngress = 5

// NFTA_HOOK_DEVS, missing from x/sys/unix: a nested list of device names.
const nftaHookDevs = 4

// deviceHooks returns every netdev-family base chain, inet ingress chain
// and flowtable with the devices it is bound to. google/nftables decodes
// neither a chain's devices nor a device prefix, so both are dumped here.
func deviceHooks() ([]deviceHook, error) {
	var out []deviceHook
	chains, err := nftDump(unix.NFT_MSG_GETCHAIN, unix.AF_UNSPEC, nil)
	if err != nil {
		return nil, fmt.Errorf("dumping chains: %w", err)
	}
	for _, m := range chains {
		family := m.Data[0]
		var tableName, chainName string
		var hook uint32
		var devs []string
		hasHook := false
		err := decodeAttrs(m.Data[4:], func(ad *mnl.AttributeDecoder) {
			switch ad.Type() {
			case unix.NFTA_CHAIN_TABLE:
				tableName = ad.String()
			case unix.NFTA_CHAIN_NAME:
				chainName = ad.String()
			case unix.NFTA_CHAIN_HOOK:
				hasHook = true
				ad.Nested(func(nd *mnl.AttributeDecoder) error {
					nd.ByteOrder = binary.BigEndian
					for nd.Next() {
						switch nd.Type() {
						case unix.NFTA_HOOK_HOOKNUM:
							hook = nd.Uint32()
						case unix.NFTA_HOOK_DEV:
							devs = append(devs, nd.String())
						case nftaHookDevs:
							nd.Nested(deviceList(&devs))
						}
					}
					return nil
				})
			}
		})
		if err != nil {
			return nil, fmt.Errorf("decoding chain: %w", err)
		}
		if !hasHook || !(family == unix.NFPROTO_NETDEV || (family == unix.NFPROTO_INET && hook == nfInetIngress)) {
			continue
		}
		fam := map[byte]string{unix.NFPROTO_NETDEV: "netdev", unix.NFPROTO_INET: "inet"}[family]
		out = append(out, deviceHook{what: fmt.Sprintf("nftables %s chain %s %s bound to it", fam, tableName, chainName), devices: devs})
	}

	fts, err := nftDump(unix.NFT_MSG_GETFLOWTABLE, unix.AF_UNSPEC, nil)
	if err != nil {
		return nil, fmt.Errorf("dumping flowtables: %w", err)
	}
	for _, m := range fts {
		var tableName, name string
		var devs []string
		err := decodeAttrs(m.Data[4:], func(ad *mnl.AttributeDecoder) {
			switch ad.Type() {
			case nftaFlowtableTable:
				tableName = ad.String()
			case nftaFlowtableName:
				name = ad.String()
			case nftaFlowtableHook:
				ad.Nested(func(nd *mnl.AttributeDecoder) error {
					for nd.Next() {
						if nd.Type() == nftaFlowtableHookDevs {
							nd.Nested(deviceList(&devs))
						}
					}
					return nil
				})
			}
		})
		if err != nil {
			return nil, fmt.Errorf("decoding flowtable: %w", err)
		}
		out = append(out, deviceHook{what: "nftables flowtable " + tableName + " " + name + " bound to it", devices: devs})
	}
	return out, nil
}

// Flowtable attributes (include/uapi/linux/netfilter/nf_tables.h), missing
// from x/sys/unix.
const (
	nftaFlowtableTable    = 1
	nftaFlowtableName     = 2
	nftaFlowtableHook     = 3
	nftaFlowtableHookDevs = 3 // inside nftaFlowtableHook
)

// NFTA_DEVICE_NAME and NFTA_DEVICE_PREFIX: the members of a device list. A
// prefix (Linux 6.16) is a wildcard spec such as "veth*", dumped without
// its "*".
const (
	nftaDeviceName   = 1
	nftaDevicePrefix = 2
)

// deviceList appends each device of a nested device list to devs, a prefix
// with a trailing "*".
func deviceList(devs *[]string) func(*mnl.AttributeDecoder) error {
	return func(dd *mnl.AttributeDecoder) error {
		for dd.Next() {
			switch dd.Type() {
			case nftaDevicePrefix:
				*devs = append(*devs, strings.TrimSuffix(dd.String(), "*")+"*")
			default:
				*devs = append(*devs, dd.String())
			}
		}
		return nil
	}
}

// quarantineAlias starts the ifalias of a pod interface boxe-node set down.
// It is the mark Quarantined lists. The rest of the alias holds the routes
// the kernel removed with the link, for a boxe-node that restarts before
// releasing it; since any process with CAP_NET_ADMIN can write an alias,
// Release takes only host routes to the pod's own address from it.
const quarantineAlias = "boxe-quarantine"

func isQuarantined(l netlink.Link) bool {
	f := strings.Fields(l.Attrs().Alias)
	return len(f) > 0 && f[0] == quarantineAlias
}

// ifAliasMax is IFALIASZ less the NUL.
const ifAliasMax = 255

// Quarantine sets a pod interface down, so that no packet crosses it
// whatever is hooked on it, and marks it as boxe-node's, with its routes.
// It is a no-op on an interface already quarantined.
func Quarantine(name string) error {
	_, err := quarantine(name)
	return err
}

// quarantined is a link Quarantine set down and the routes the kernel
// removed with it, as boxe-node saw them.
type quarantined struct {
	index  int
	routes []string // encodeRoute's form
}

// quarantine sets the link down and returns its routes; nil when it was
// already quarantined, and its routes are then gone.
func quarantine(name string) (*quarantined, error) {
	l, err := netlink.LinkByName(name)
	if err != nil {
		return nil, err
	}
	if isQuarantined(l) {
		return nil, netlink.LinkSetDown(l)
	}
	routes, err := netlink.RouteListFiltered(netlink.FAMILY_ALL,
		&netlink.Route{LinkIndex: l.Attrs().Index, Table: unix.RT_TABLE_UNSPEC},
		netlink.RT_FILTER_OIF|netlink.RT_FILTER_TABLE)
	if err != nil {
		return nil, fmt.Errorf("listing routes: %w", err)
	}
	q := &quarantined{index: l.Attrs().Index}
	alias := quarantineAlias
	for _, r := range routes {
		e, ok := encodeRoute(r)
		if !ok {
			continue
		}
		q.routes = append(q.routes, e)
		if len(alias)+1+len(e) <= ifAliasMax {
			alias += " " + e
		}
	}
	if err := netlink.LinkSetAlias(l, alias); err != nil {
		return nil, fmt.Errorf("marking: %w", err)
	}
	return q, netlink.LinkSetDown(l)
}

// Release sets an interface boxe-node quarantined up again, puts back the
// routes recorded in its alias that are host routes in the main table to
// an address podIP accepts, and removes the mark. It leaves any other
// interface alone. Other recorded routes are reported in a
// *RoutesRefusedError.
func Release(name string, podIP func(netip.Addr) bool) error {
	return release(name, nil, podIP)
}

// release puts back saved's routes when it is the same link, and otherwise
// the ones from the alias that restorableAliasRoute accepts.
func release(name string, saved *quarantined, podIP func(netip.Addr) bool) error {
	l, err := netlink.LinkByName(name)
	if err != nil {
		return err
	}
	// Only a pod veth: an alias is writable by anyone with CAP_NET_ADMIN.
	if !isQuarantined(l) || l.Type() != "veth" {
		return nil
	}
	index := l.Attrs().Index
	var routes []*netlink.Route
	var refused []string
	if saved != nil && saved.index == index {
		for _, e := range saved.routes {
			r, err := decodeRoute(e, index)
			if err != nil {
				return fmt.Errorf("route %q: %w", e, err)
			}
			routes = append(routes, r)
		}
	} else {
		for _, e := range strings.Fields(l.Attrs().Alias)[1:] {
			r, err := decodeRoute(e, index)
			if err != nil || !restorableAliasRoute(r, podIP) {
				refused = append(refused, e)
				continue
			}
			routes = append(routes, r)
		}
	}
	if err := netlink.LinkSetUp(l); err != nil {
		return err
	}
	for _, r := range routes {
		if err := netlink.RouteReplace(r); err != nil {
			return fmt.Errorf("restoring route %s: %w", r.Dst, err)
		}
	}
	if err := netlink.LinkSetAlias(l, ""); err != nil {
		return err
	}
	if len(refused) > 0 {
		return &RoutesRefusedError{Routes: refused}
	}
	return nil
}

// restorableAliasRoute: a route read from a quarantine alias may be put
// back only if it is a host route in the main table, without a gateway, to
// an address podIP accepts (the pod's own).
func restorableAliasRoute(r *netlink.Route, podIP func(netip.Addr) bool) bool {
	if r.Dst == nil {
		return false
	}
	dst, ok := netipx(r.Dst)
	return ok && HostRouteToPod(dst, r.Table, r.Gw != nil, podIP)
}

func netipx(n *net.IPNet) (netip.Prefix, bool) {
	a, ok := netip.AddrFromSlice(n.IP)
	if !ok {
		return netip.Prefix{}, false
	}
	ones, _ := n.Mask.Size()
	return netip.PrefixFrom(a.Unmap(), ones), true
}

// Quarantined returns the interfaces boxe-node quarantined.
func Quarantined() ([]string, error) {
	links, err := netlink.LinkList()
	if err != nil {
		return nil, err
	}
	var out []string
	for _, l := range links {
		if isQuarantined(l) {
			out = append(out, l.Attrs().Name)
		}
	}
	slices.Sort(out)
	return out, nil
}

// encodeRoute writes a unicast route through the link as
// dst,table,scope,protocol[,src][,gw]. Routes the kernel recreates itself
// (local table, IPv6 link-local) are skipped.
func encodeRoute(r netlink.Route) (string, bool) {
	if r.Dst == nil || r.Table == unix.RT_TABLE_LOCAL || r.Type != unix.RTN_UNICAST {
		return "", false
	}
	if r.Dst.IP.To4() == nil && r.Dst.IP.IsLinkLocalUnicast() {
		return "", false
	}
	s := fmt.Sprintf("%s,%d,%d,%d", r.Dst, r.Table, r.Scope, r.Protocol)
	if r.Src != nil || r.Gw != nil {
		s += "," + ipString(r.Src)
	}
	if r.Gw != nil {
		s += "," + r.Gw.String()
	}
	return s, true
}

func ipString(ip net.IP) string {
	if ip == nil {
		return ""
	}
	return ip.String()
}

func decodeRoute(s string, ifindex int) (*netlink.Route, error) {
	f := strings.Split(s, ",")
	if len(f) < 4 || len(f) > 6 {
		return nil, errors.New("malformed")
	}
	_, dst, err := net.ParseCIDR(f[0])
	if err != nil {
		return nil, err
	}
	var n [3]int
	for i := range n {
		if n[i], err = strconv.Atoi(f[i+1]); err != nil {
			return nil, err
		}
	}
	r := &netlink.Route{LinkIndex: ifindex, Dst: dst, Table: n[0], Scope: netlink.Scope(n[1]),
		Protocol: netlink.RouteProtocol(n[2]), Type: unix.RTN_UNICAST}
	if len(f) > 4 && f[4] != "" {
		r.Src = net.ParseIP(f[4])
	}
	if len(f) > 5 {
		r.Gw = net.ParseIP(f[5])
	}
	return r, nil
}

// LinkGuard is the node's Guard: AttachAndScan, Quarantine, Release and
// Quarantined on the calling process's network namespace. It keeps the
// routes of each interface it quarantines, so that Release puts back
// exactly those; the alias is read only for an interface quarantined by an
// earlier boxe-node.
type LinkGuard struct {
	// AttachFailed, if set, is told of each failed attach of the head
	// program.
	AttachFailed func(error)

	mu    sync.Mutex
	saved map[string]*quarantined
}

// Scan attaches the head program where it is missing, and lists the pod
// veths skip does not claim and their bypasses.
func (g *LinkGuard) Scan(skip func(string) bool) ([]string, []Bypass, error) {
	links, err := netlink.LinkList()
	if err != nil {
		return nil, nil, fmt.Errorf("listing links: %w", err)
	}
	var pods []string
	for _, l := range links {
		if l.Type() == "veth" && !skip(l.Attrs().Name) {
			pods = append(pods, l.Attrs().Name)
		}
	}
	slices.Sort(pods)
	found, attachErrs, err := AttachAndScan(skip)
	if g.AttachFailed != nil {
		for _, e := range attachErrs {
			g.AttachFailed(e)
		}
	}
	return pods, found, err
}

func (g *LinkGuard) Quarantine(name string) error {
	q, err := quarantine(name)
	if q != nil {
		g.mu.Lock()
		if g.saved == nil {
			g.saved = map[string]*quarantined{}
		}
		g.saved[name] = q
		g.mu.Unlock()
	}
	return err
}

func (g *LinkGuard) Release(name string, podIP func(netip.Addr) bool) error {
	g.mu.Lock()
	saved := g.saved[name]
	g.mu.Unlock()
	err := release(name, saved, podIP)
	if err == nil || errors.As(err, new(*RoutesRefusedError)) {
		g.mu.Lock()
		delete(g.saved, name)
		g.mu.Unlock()
	}
	return err
}

func (*LinkGuard) Quarantined() ([]string, error) { return Quarantined() }

func (*LinkGuard) DetachHeads(names []string) error { return DetachHeads(names) }
