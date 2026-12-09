//go:build !linux

package main

import (
	"errors"
	"net"
	"net/netip"
)

// origDst always fails off Linux.
func origDst(*net.TCPConn) (netip.AddrPort, error) {
	return netip.AddrPort{}, errors.New("SO_ORIGINAL_DST is Linux only")
}
