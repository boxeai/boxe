//go:build linux

package fence

import (
	"fmt"
	"net"
	"os"
	"runtime"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// Setup creates an isolated host network namespace for vmID in pure Go (no
// bash/ip/nft binaries required inside distroless boxe-runner) with:
//   - tap0 (10.200.0.1/30) and lo up,
//   - permanent ARP neighbor 10.200.0.2 -> 02:fc:00:00:00:02,
//   - ip_forward=0 and IPv6 disabled,
//   - default-deny inet nftables table allowing ONLY ARP for the gateway pair,
//     TCP 10.200.0.2 -> 10.200.0.1:8443, and UDP/TCP 10.200.0.2 -> 10.200.0.1:53.
func Setup(vmID string, uid, gid uint32) (Info, error) {
	ns, err := NetNSName(vmID)
	if err != nil {
		return Info{}, err
	}
	nsPath, err := NetNSPath(vmID)
	if err != nil {
		return Info{}, err
	}
	_ = Cleanup(vmID)

	if err := os.MkdirAll(NetNSRunDir, 0o755); err != nil {
		return Info{}, fmt.Errorf("mkdir %s: %w", NetNSRunDir, err)
	}
	f, err := os.OpenFile(nsPath, os.O_CREATE|os.O_RDONLY, 0o444)
	if err != nil {
		return Info{}, fmt.Errorf("create netns mountpoint %s: %w", nsPath, err)
	}
	_ = f.Close()

	var tapMAC string
	errCh := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()

		origFD, oerr := unix.Open("/proc/self/ns/net", unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if oerr != nil {
			errCh <- fmt.Errorf("open original netns: %w", oerr)
			return
		}
		defer func() {
			_ = unix.Setns(origFD, unix.CLONE_NEWNET)
			_ = unix.Close(origFD)
		}()

		if uerr := unix.Unshare(unix.CLONE_NEWNET); uerr != nil {
			errCh <- fmt.Errorf("unshare CLONE_NEWNET: %w", uerr)
			return
		}
		if merr := unix.Mount("/proc/thread-self/ns/net", nsPath, "none", unix.MS_BIND, ""); merr != nil {
			errCh <- fmt.Errorf("bind-mount netns %s: %w", nsPath, merr)
			return
		}
		mac, serr := configureCurrentNetNS(uid, gid)
		if serr != nil {
			errCh <- serr
			return
		}
		tapMAC = mac
		errCh <- nil
	}()

	if err := <-errCh; err != nil {
		_ = Cleanup(vmID)
		return Info{}, err
	}
	return Info{
		NetNSName: ns,
		NetNSPath: nsPath,
		TapName:   TapName,
		TapMAC:    tapMAC,
		GuestIP:   GuestIP,
		GatewayIP: GatewayIP,
		GuestMAC:  GuestMAC,
	}, nil
}

// Cleanup unmounts and removes the named host network namespace for vmID.
func Cleanup(vmID string) error {
	nsPath, err := NetNSPath(vmID)
	if err != nil {
		return err
	}
	_ = unix.Unmount(nsPath, unix.MNT_DETACH)
	_ = os.Remove(nsPath)
	return nil
}

func configureCurrentNetNS(uid, gid uint32) (string, error) {
	// Disable forwarding and IPv6 inside the VM's netns.
	for path, val := range map[string]string{
		"/proc/sys/net/ipv4/ip_forward":                "0",
		"/proc/sys/net/ipv6/conf/all/disable_ipv6":     "1",
		"/proc/sys/net/ipv6/conf/default/disable_ipv6": "1",
	} {
		_ = os.WriteFile(path, []byte(val), 0o644)
	}

	if lo, err := netlink.LinkByName("lo"); err == nil {
		if err := netlink.LinkSetUp(lo); err != nil {
			return "", fmt.Errorf("bring up lo: %w", err)
		}
	}

	tap := &netlink.Tuntap{
		LinkAttrs: netlink.LinkAttrs{Name: TapName},
		Mode:      netlink.TUNTAP_MODE_TAP,
		Flags:     netlink.TUNTAP_NO_PI | netlink.TUNTAP_ONE_QUEUE,
		Owner:     uid,
		Group:     gid,
	}
	if err := netlink.LinkAdd(tap); err != nil {
		return "", fmt.Errorf("add %s: %w", TapName, err)
	}
	link, err := netlink.LinkByName(TapName)
	if err != nil {
		return "", fmt.Errorf("lookup %s: %w", TapName, err)
	}
	gwHW, err := net.ParseMAC(GatewayMAC)
	if err != nil {
		return "", err
	}
	if err := netlink.LinkSetHardwareAddr(link, gwHW); err != nil {
		return "", fmt.Errorf("set mac %s on %s: %w", GatewayMAC, TapName, err)
	}
	addr, err := netlink.ParseAddr(GatewayIP + "/30")
	if err != nil {
		return "", err
	}
	if err := netlink.AddrAdd(link, addr); err != nil {
		return "", fmt.Errorf("addr add %s: %w", GatewayIP, err)
	}
	if err := netlink.LinkSetUp(link); err != nil {
		return "", fmt.Errorf("link up %s: %w", TapName, err)
	}

	guestHW, err := net.ParseMAC(GuestMAC)
	if err != nil {
		return "", err
	}
	neigh := &netlink.Neigh{
		LinkIndex:    link.Attrs().Index,
		State:        netlink.NUD_PERMANENT,
		IP:           net.ParseIP(GuestIP).To4(),
		HardwareAddr: guestHW,
	}
	if err := netlink.NeighSet(neigh); err != nil {
		return "", fmt.Errorf("set static neighbor: %w", err)
	}

	if err := installNFTFence(guestHW); err != nil {
		return "", fmt.Errorf("install nftables fence: %w", err)
	}
	return link.Attrs().HardwareAddr.String(), nil
}

func installNFTFence(guestMAC net.HardwareAddr) error {
	c, err := nftables.New()
	if err != nil {
		return err
	}
	tbl := c.AddTable(&nftables.Table{
		Family: nftables.TableFamilyINet,
		Name:   "boxe_fence",
	})

	dropPolicy := nftables.ChainPolicyDrop
	acceptPolicy := nftables.ChainPolicyAccept
	inChain := c.AddChain(&nftables.Chain{
		Name:     "input",
		Table:    tbl,
		Type:     nftables.ChainTypeFilter,
		Hooknum:  nftables.ChainHookInput,
		Priority: nftables.ChainPriorityFilter,
		Policy:   &dropPolicy,
	})
	fwdChain := c.AddChain(&nftables.Chain{
		Name:     "forward",
		Table:    tbl,
		Type:     nftables.ChainTypeFilter,
		Hooknum:  nftables.ChainHookForward,
		Priority: nftables.ChainPriorityFilter,
		Policy:   &dropPolicy,
	})
	c.AddChain(&nftables.Chain{
		Name:     "output",
		Table:    tbl,
		Type:     nftables.ChainTypeFilter,
		Hooknum:  nftables.ChainHookOutput,
		Priority: nftables.ChainPriorityFilter,
		Policy:   &acceptPolicy,
	})

	// forward: counter drop
	c.AddRule(&nftables.Rule{
		Table: tbl, Chain: fwdChain,
		Exprs: []expr.Any{&expr.Counter{}, &expr.Verdict{Kind: expr.VerdictDrop}},
	})

	// 1. iifname "lo" accept
	c.AddRule(&nftables.Rule{
		Table: tbl, Chain: inChain,
		Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: ifnameBytes("lo")},
			&expr.Verdict{Kind: expr.VerdictAccept},
		},
	})

	tapBytes := ifnameBytes(TapName)
	guestIP4 := net.ParseIP(GuestIP).To4()
	gwIP4 := net.ParseIP(GatewayIP).To4()

	// 2. Drop all IPv6 on tap0 (ethertype 0x86dd).
	c.AddRule(&nftables.Rule{
		Table: tbl, Chain: inChain,
		Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: tapBytes},
			&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseLLHeader, Offset: 12, Len: 2},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.BigEndian.PutUint16(unix.ETH_P_IPV6)},
			&expr.Counter{},
			&expr.Verdict{Kind: expr.VerdictDrop},
		},
	})

	// 3. Source MAC anti-spoofing on tap0 (LL offset 6, len 6 != guestMAC -> drop).
	c.AddRule(&nftables.Rule{
		Table: tbl, Chain: inChain,
		Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: tapBytes},
			&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseLLHeader, Offset: 6, Len: 6},
			&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: []byte(guestMAC)},
			&expr.Counter{},
			&expr.Verdict{Kind: expr.VerdictDrop},
		},
	})

	// 4. Allow ARP (ethertype 0x0806) only for (10.200.0.2 -> 10.200.0.1).
	// ARP header: spa at net offset 14 (4B), tpa at net offset 24 (4B).
	c.AddRule(&nftables.Rule{
		Table: tbl, Chain: inChain,
		Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: tapBytes},
			&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseLLHeader, Offset: 12, Len: 2},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.BigEndian.PutUint16(unix.ETH_P_ARP)},
			&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: 14, Len: 4},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: guestIP4},
			&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: 24, Len: 4},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: gwIP4},
			&expr.Verdict{Kind: expr.VerdictAccept},
		},
	})

	// 5. Drop all other ARP.
	c.AddRule(&nftables.Rule{
		Table: tbl, Chain: inChain,
		Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: tapBytes},
			&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseLLHeader, Offset: 12, Len: 2},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.BigEndian.PutUint16(unix.ETH_P_ARP)},
			&expr.Counter{},
			&expr.Verdict{Kind: expr.VerdictDrop},
		},
	})

	// 6. Allow IPv4 TCP/UDP strictly from GuestIP -> GatewayIP on allowed ports.
	allowL4 := func(proto byte, port uint16) {
		c.AddRule(&nftables.Rule{
			Table: tbl, Chain: inChain,
			Exprs: []expr.Any{
				&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: tapBytes},
				&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.NFPROTO_IPV4}},
				&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: 12, Len: 4},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: guestIP4},
				&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: 16, Len: 4},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: gwIP4},
				&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{proto}},
				&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.BigEndian.PutUint16(port)},
				&expr.Verdict{Kind: expr.VerdictAccept},
			},
		})
	}
	allowL4(unix.IPPROTO_TCP, GatewayPort)
	allowL4(unix.IPPROTO_UDP, DNSPort)
	allowL4(unix.IPPROTO_TCP, DNSPort)

	// 7. Default counter drop.
	c.AddRule(&nftables.Rule{
		Table: tbl, Chain: inChain,
		Exprs: []expr.Any{&expr.Counter{}, &expr.Verdict{Kind: expr.VerdictDrop}},
	})

	return c.Flush()
}

func ifnameBytes(name string) []byte {
	b := make([]byte, 16)
	copy(b, name+"\x00")
	return b
}
