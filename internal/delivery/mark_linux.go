//go:build linux

package delivery

import (
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/samueltorres/boxe/internal/enforce"
)

// markControl sets the ingress-delivery mark on the socket before it
// connects, so the output chain admits the new connection to the Sandbox
// interface (docs/dev/contracts/node-listeners.md). Setting SO_MARK needs
// CAP_NET_ADMIN; without it the dial fails, which is the closed outcome.
func markControl(_, _ string, c syscall.RawConn) error {
	var serr error
	if err := c.Control(func(fd uintptr) {
		serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, enforce.IngressDeliveryMark)
	}); err != nil {
		return err
	}
	return serr
}
