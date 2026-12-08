//go:build linux

package delivery

import (
	"errors"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/boxeai/boxe/internal/enforce"
)

// deliveryControl prepares a delivery socket before it connects: it sets
// the ingress-delivery mark, so the output chain admits the new connection
// to the Sandbox interface, and binds the socket to iface, the
// registration's host-side interface, so that no route or policy-routing
// rule can send the connection out of another interface: with the socket
// bound, the kernel picks only routes through iface, or takes the address
// as on-link there (docs/dev/contracts/node-listeners.md). Setting SO_MARK
// needs CAP_NET_ADMIN; binding an unbound socket needs no capability on
// kernels 5.7 and later. Either failing fails the dial, which is the closed
// outcome.
func deliveryControl(iface string) func(_, _ string, c syscall.RawConn) error {
	return func(_, _ string, c syscall.RawConn) error {
		if iface == "" {
			return errors.New("no interface to bind the delivery socket to")
		}
		var serr error
		if err := c.Control(func(fd uintptr) {
			serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, enforce.IngressDeliveryMark)
			if serr == nil {
				serr = unix.BindToDevice(int(fd), iface)
			}
		}); err != nil {
			return err
		}
		return serr
	}
}
