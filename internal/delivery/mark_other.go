//go:build !linux

package delivery

import (
	"errors"
	"syscall"
)

// markControl fails: socket marks exist only on Linux, and delivery without
// the mark could never pass the output chain anyway.
func markControl(_, _ string, _ syscall.RawConn) error {
	return errors.New("ingress delivery needs SO_MARK (Linux only)")
}
