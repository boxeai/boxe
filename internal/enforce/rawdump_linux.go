//go:build linux

package enforce

import (
	"encoding/binary"
	"fmt"

	mnl "github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// nftDump dumps nftables objects of one message type and family, with the
// request attributes given (already encoded), for what google/nftables
// does not decode. Every message returned has its nfgenmsg header.
func nftDump(msgType uint16, family byte, attrs []byte) ([]mnl.Message, error) {
	c, err := mnl.Dial(unix.NETLINK_NETFILTER, nil)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	msgs, err := c.Execute(mnl.Message{
		Header: mnl.Header{
			Type:  mnl.HeaderType(unix.NFNL_SUBSYS_NFTABLES<<8 | msgType),
			Flags: mnl.Request | mnl.Dump,
		},
		Data: append([]byte{family, unix.NFNETLINK_V0, 0, 0}, attrs...),
	})
	if err != nil {
		return nil, err
	}
	out := msgs[:0]
	for _, m := range msgs {
		if len(m.Data) >= 4 {
			out = append(out, m)
		}
	}
	return out, nil
}

// decodeAttrs calls fn for each top-level attribute of b, big endian.
func decodeAttrs(b []byte, fn func(*mnl.AttributeDecoder)) error {
	ad, err := mnl.NewAttributeDecoder(b)
	if err != nil {
		return err
	}
	ad.ByteOrder = binary.BigEndian
	for ad.Next() {
		fn(ad)
	}
	return ad.Err()
}

// rawExprCounts returns, for each chain of table inet boxe, how many
// expressions each of its rules holds in the kernel, in rule order.
// google/nftables silently drops expressions it cannot decode, so a rule
// whose decoded expressions look right may hold more.
func rawExprCounts() (map[string][]int, error) {
	ae := mnl.NewAttributeEncoder()
	ae.String(unix.NFTA_RULE_TABLE, TableName)
	attrs, err := ae.Encode()
	if err != nil {
		return nil, err
	}
	msgs, err := nftDump(unix.NFT_MSG_GETRULE, unix.NFPROTO_INET, attrs)
	if err != nil {
		return nil, fmt.Errorf("dumping rules: %w", err)
	}
	out := map[string][]int{}
	for _, m := range msgs {
		var table, chain string
		n := 0
		err := decodeAttrs(m.Data[4:], func(ad *mnl.AttributeDecoder) {
			switch ad.Type() {
			case unix.NFTA_RULE_TABLE:
				table = ad.String()
			case unix.NFTA_RULE_CHAIN:
				chain = ad.String()
			case unix.NFTA_RULE_EXPRESSIONS:
				ad.Nested(func(nd *mnl.AttributeDecoder) error {
					for nd.Next() {
						n++
					}
					return nil
				})
			}
		})
		if err != nil {
			return nil, fmt.Errorf("decoding rule: %w", err)
		}
		if table == TableName {
			out[chain] = append(out[chain], n)
		}
	}
	return out, nil
}
