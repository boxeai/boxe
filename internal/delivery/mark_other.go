//go:build !linux

package delivery

import (
	"errors"
	"syscall"
)

// deliveryControl fails: socket marks and device binding exist only on
// Linux, and delivery without the mark could never pass the output chain
// anyway.
func deliveryControl(string) func(_, _ string, _ syscall.RawConn) error {
	return func(_, _ string, _ syscall.RawConn) error {
		return errors.New("ingress delivery needs SO_MARK and SO_BINDTODEVICE (Linux only)")
	}
}
