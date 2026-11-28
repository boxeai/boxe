//go:build !linux

package origdst

import (
	"net"
	"net/netip"
)

// Of always fails off Linux.
func Of(*net.TCPConn) (netip.AddrPort, error) { return netip.AddrPort{}, ErrUnsupported }
