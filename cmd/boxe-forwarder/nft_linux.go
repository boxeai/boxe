//go:build linux

package main

import (
	"fmt"
	"syscall"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
)

const (
	// ForwarderMark is the SO_MARK applied to boxe-forwarder's own egress
	// sockets to BOXE_EGRESS_ADDR so output dstnat never loops them back.
	ForwarderMark uint32 = 0x0b0e

	nftTableName = "boxe_guest"
	// NF_NAT_RANGE_PROTO_SPECIFIED: redirect sets the destination port.
	natRangeProtoSpecified = 0x2
)

// dialControl marks boxe-forwarder's egress sockets with ForwarderMark.
func dialControl(_, _ string, c syscall.RawConn) error {
	var sockErr error
	if err := c.Control(func(fd uintptr) {
		sockErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, int(ForwarderMark))
	}); err != nil {
		return err
	}
	return sockErr
}

// installNFT installs table inet boxe_guest with output and prerouting NAT
// chains redirecting DNS (UDP/TCP 53) to dnsPort and other TCP to tcpPort.
func installNFT(tcpPort, dnsPort uint16) error {
	c, err := nftables.New()
	if err != nil {
		return err
	}
	tb := c.AddTable(&nftables.Table{
		Family: nftables.TableFamilyINet,
		Name:   nftTableName,
	})
	c.FlushTable(tb)

	accept := nftables.ChainPolicyAccept
	outChain := c.AddChain(&nftables.Chain{
		Name:     "output",
		Table:    tb,
		Type:     nftables.ChainTypeNAT,
		Hooknum:  nftables.ChainHookOutput,
		Priority: nftables.ChainPriorityNATDest,
		Policy:   &accept,
	})
	preChain := c.AddChain(&nftables.Chain{
		Name:     "prerouting",
		Table:    tb,
		Type:     nftables.ChainTypeNAT,
		Hooknum:  nftables.ChainHookPrerouting,
		Priority: nftables.ChainPriorityNATDest,
		Policy:   &accept,
	})

	// output: skip our own marked egress sockets, redirect UDP/TCP :53,
	// skip lo, local addresses, and 127.0.0.0/8, then redirect other TCP.
	for _, exprs := range [][]expr.Any{
		markReturn(ForwarderMark),
		redirectPort(unix.IPPROTO_UDP, 53, dnsPort),
		redirectPort(unix.IPPROTO_TCP, 53, dnsPort),
		ifnameReturn(expr.MetaKeyOIFNAME, "lo"),
		fibLocalReturn(),
		loopbackNetReturn(),
		redirectTCP(tcpPort),
	} {
		c.AddRule(&nftables.Rule{Table: tb, Chain: outChain, Exprs: exprs})
	}

	// prerouting (nested Docker bridges): skip eth0, redirect UDP/TCP :53,
	// skip local addresses and 127.0.0.0/8, then redirect other TCP.
	for _, exprs := range [][]expr.Any{
		ifnameReturn(expr.MetaKeyIIFNAME, "eth0"),
		redirectPort(unix.IPPROTO_UDP, 53, dnsPort),
		redirectPort(unix.IPPROTO_TCP, 53, dnsPort),
		fibLocalReturn(),
		loopbackNetReturn(),
		redirectTCP(tcpPort),
	} {
		c.AddRule(&nftables.Rule{Table: tb, Chain: preChain, Exprs: exprs})
	}

	if err := c.Flush(); err != nil {
		return fmt.Errorf("flushing nftables: %w", err)
	}
	return nil
}

func ifname(s string) []byte {
	b := make([]byte, 16)
	copy(b, s+"\x00")
	return b
}

func markReturn(mark uint32) []expr.Any {
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyMARK, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.NativeEndian.PutUint32(mark)},
		&expr.Verdict{Kind: expr.VerdictReturn},
	}
}

func ifnameReturn(key expr.MetaKey, name string) []expr.Any {
	return []expr.Any{
		&expr.Meta{Key: key, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: ifname(name)},
		&expr.Verdict{Kind: expr.VerdictReturn},
	}
}

func fibLocalReturn() []expr.Any {
	return []expr.Any{
		&expr.Fib{Register: 1, FlagDADDR: true, ResultADDRTYPE: true},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.NativeEndian.PutUint32(unix.RTN_LOCAL)},
		&expr.Verdict{Kind: expr.VerdictReturn},
	}
}

func loopbackNetReturn() []expr.Any {
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.NFPROTO_IPV4}},
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: 16, Len: 4},
		&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4, Mask: []byte{0xff, 0x00, 0x00, 0x00}, Xor: []byte{0, 0, 0, 0}},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{127, 0, 0, 0}},
		&expr.Verdict{Kind: expr.VerdictReturn},
	}
}

func redirectPort(proto byte, matchPort, toPort uint16) []expr.Any {
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.NFPROTO_IPV4}},
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{proto}},
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.BigEndian.PutUint16(matchPort)},
		&expr.Immediate{Register: 1, Data: binaryutil.BigEndian.PutUint16(toPort)},
		&expr.Redir{RegisterProtoMin: 1, RegisterProtoMax: 1, Flags: natRangeProtoSpecified},
	}
}

func redirectTCP(toPort uint16) []expr.Any {
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.NFPROTO_IPV4}},
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_TCP}},
		&expr.Immediate{Register: 1, Data: binaryutil.BigEndian.PutUint16(toPort)},
		&expr.Redir{RegisterProtoMin: 1, RegisterProtoMax: 1, Flags: natRangeProtoSpecified},
	}
}
