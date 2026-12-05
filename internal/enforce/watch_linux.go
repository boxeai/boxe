//go:build linux

package enforce

import (
	"context"
	"errors"
	"fmt"

	mnl "github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// nftables message types that create or delete device hooks in any table.
var hookMsgs = map[uint8]bool{
	unix.NFT_MSG_NEWCHAIN: true, unix.NFT_MSG_DELCHAIN: true,
	unix.NFT_MSG_NEWFLOWTABLE: true, unix.NFT_MSG_DELFLOWTABLE: true,
	nftMsgDestroyChain: true, nftMsgDestroyFlowtable: true,
}

// NFT_MSG_DESTROYCHAIN and NFT_MSG_DESTROYFLOWTABLE (Linux 6.3).
const (
	nftMsgDestroyChain     = 28
	nftMsgDestroyFlowtable = 32
)

// WatchKernel calls poke as soon as the kernel reports a change that can
// affect enforcement: anything in table inet boxe, a chain or flowtable
// created or deleted in any table (a device hook), a link changed, or a tc
// qdisc or filter changed. An event lost to a full receive buffer pokes
// too. It returns when ctx ends, or with the error that broke a
// subscription; the periodic check remains the backstop.
func WatchKernel(ctx context.Context, poke func()) error {
	nf, err := mnl.Dial(unix.NETLINK_NETFILTER, &mnl.Config{Groups: 1 << (unix.NFNLGRP_NFTABLES - 1)})
	if err != nil {
		return fmt.Errorf("subscribing to nftables events: %w", err)
	}
	defer nf.Close()
	rt, err := mnl.Dial(unix.NETLINK_ROUTE, &mnl.Config{Groups: unix.RTMGRP_LINK | unix.RTMGRP_TC})
	if err != nil {
		return fmt.Errorf("subscribing to link and tc events: %w", err)
	}
	defer rt.Close()
	go func() {
		<-ctx.Done()
		_ = nf.Close()
		_ = rt.Close()
	}()
	errs := make(chan error, 2)
	recv := func(c *mnl.Conn, relevant func(mnl.Message) bool) {
		for {
			msgs, err := c.Receive()
			if ctx.Err() != nil {
				errs <- nil
				return
			}
			if err != nil {
				if errors.Is(err, unix.ENOBUFS) {
					poke()
					continue
				}
				errs <- err
				return
			}
			for _, m := range msgs {
				if relevant(m) {
					poke()
					break
				}
			}
		}
	}
	go recv(nf, nftRelevant)
	go recv(rt, func(mnl.Message) bool { return true })
	return <-errs
}

// nftRelevant: the event is about table boxe (the first attribute of every
// table, chain, rule, set and element message is the table name), or
// creates or deletes a device hook.
func nftRelevant(m mnl.Message) bool {
	if hookMsgs[uint8(m.Header.Type&0xff)] {
		return true
	}
	if len(m.Data) < 4 {
		return false
	}
	ad, err := mnl.NewAttributeDecoder(m.Data[4:])
	if err != nil {
		return true
	}
	for ad.Next() {
		if ad.Type() == 1 {
			return ad.String() == TableName
		}
	}
	return false
}
