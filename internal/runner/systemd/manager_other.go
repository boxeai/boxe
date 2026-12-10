//go:build !linux

package systemd

import (
	"context"
	"errors"
)

var errLinuxOnly = errors.New("host systemd VM management requires Linux")

// Manager is a stub on non-Linux hosts.
type Manager struct{}

// NewManager returns an error on non-Linux hosts.
func NewManager(context.Context) (*Manager, error) { return nil, errLinuxOnly }

// Close is a no-op on non-Linux hosts.
func (*Manager) Close() {}

// StartVMService returns an error on non-Linux hosts.
func (*Manager) StartVMService(context.Context, VMUnitSpec) (string, error) {
	return "", errLinuxOnly
}

// StopVMService returns an error on non-Linux hosts.
func (*Manager) StopVMService(context.Context, string) error { return errLinuxOnly }

// ListVMServices returns an error on non-Linux hosts.
func (*Manager) ListVMServices(context.Context) ([]VMUnitStatus, error) { return nil, errLinuxOnly }

// UnitStatus returns an error on non-Linux hosts.
func (*Manager) UnitStatus(context.Context, string) (VMUnitStatus, error) {
	return VMUnitStatus{}, errLinuxOnly
}
