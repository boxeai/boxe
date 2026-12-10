//go:build !linux

package firecracker

import "errors"

var errLinuxOnly = errors.New("Firecracker jailer requires Linux")

// PrepareChroot returns an error on non-Linux hosts.
func (JailerSpec) PrepareChroot(string, string) error { return errLinuxOnly }

// CleanupChroot returns an error on non-Linux hosts.
func (JailerSpec) CleanupChroot() error { return errLinuxOnly }
