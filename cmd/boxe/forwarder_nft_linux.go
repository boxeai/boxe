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
	nftTableName = "boxe_guest"
	// NF_NAT_RANGE_PROTO_SPECIFIED: redirect sets the destination port.
	natRangeProtoSpecified = 0x2
)

type nftChainRules struct {
	output     [][]expr.Any
	prerouting [][]expr.Any
}

// buildNFTRules constructs the Guest NAT chains for table inet boxe_guest:
//
//   - output: skip our own marked egress sockets, skip anything whose route
//     does not leave via eth0 (so loopback, docker0, kind bridges, and local
//     services stay inside the VM), skip local/loopback addresses, then
//     redirect UDP/TCP :53 to dnsPort and other TCP to tcpPort.
//   - prerouting (nested Docker / kind bridges): skip inbound eth0 traffic,
//     skip local/loopback addresses and any packet whose FIB output interface
//     is not eth0 (so intra-bridge container-to-container and kind node/API
//     traffic stays inside the VM), then redirect UDP/TCP :53 and other TCP.
func buildNFTRules(tcpPort, dnsPort uint16, mark uint32) nftChainRules {
	return nftChainRules{
		output: [][]expr.Any{
			markReturn(mark),
			ifnameNeqReturn(expr.MetaKeyOIFNAME, "eth0"),
			fibLocalReturn(),
			loopbackNetReturn(),
			redirectPort(unix.IPPROTO_UDP, 53, dnsPort),
			redirectPort(unix.IPPROTO_TCP, 53, dnsPort),
			redirectTCP(tcpPort),
		},
		prerouting: [][]expr.Any{
			ifnameReturn(expr.MetaKeyIIFNAME, "eth0"),
			fibLocalReturn(),
			loopbackNetReturn(),
			fibOIFNeqReturn("eth0"),
			redirectPort(unix.IPPROTO_UDP, 53, dnsPort),
			redirectPort(unix.IPPROTO_TCP, 53, dnsPort),
			redirectTCP(tcpPort),
		},
	}
}

// dialControl marks boxe-forwarder's egress sockets with mark (skipped when 0).
func dialControl(mark uint32, c syscall.RawConn) error {
	if mark == 0 {
		return nil
	}
	var sockErr error
	if err := c.Control(func(fd uintptr) {
		sockErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, int(mark))
	}); err != nil {
		return err
	}
	return sockErr
}

// installNFT installs table inet boxe_guest with output and prerouting NAT
// chains redirecting outbound DNS (UDP/TCP 53) to dnsPort and other TCP to tcpPort.
func installNFT(tcpPort, dnsPort uint16, mark uint32) error {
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

	rules := buildNFTRules(tcpPort, dnsPort, mark)
	for _, exprs := range rules.output {
		c.AddRule(&nftables.Rule{Table: tb, Chain: outChain, Exprs: exprs})
	}
	for _, exprs := range rules.prerouting {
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

func ifnameNeqReturn(key expr.MetaKey, name string) []expr.Any {
	return []expr.Any{
		&expr.Meta{Key: key, Register: 1},
		&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: ifname(name)},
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

func fibOIFNeqReturn(name string) []expr.Any {
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.NFPROTO_IPV4}},
		&expr.Fib{Register: 1, FlagDADDR: true, ResultOIFNAME: true},
		&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: ifname(name)},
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
