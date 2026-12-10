//go:build !linux

package firecracker

import (
	"errors"
	"os"
)

var errLinuxOnly = errors.New("Firecracker jailer requires Linux")

// PrepareChroot returns an error on non-Linux hosts.
func (JailerSpec) PrepareChroot(string, string) error { return errLinuxOnly }

// StageFile returns an error on non-Linux hosts.
// ReflinkOrCopy returns an error on non-Linux hosts.
func ReflinkOrCopy(string, string, os.FileMode) error { return errLinuxOnly }

func (JailerSpec) StageFile(string, string, os.FileMode) (string, error) { return "", errLinuxOnly }

// CreateSparseFile returns an error on non-Linux hosts.
func (JailerSpec) CreateSparseFile(string, int64, os.FileMode) (string, error) {
	return "", errLinuxOnly
}

// CleanupChroot returns an error on non-Linux hosts.
func (JailerSpec) CleanupChroot() error { return errLinuxOnly }
