//go:build !linux

package fence

import "errors"

var errLinuxOnly = errors.New("host netns/nftables fence requires Linux")

// Setup returns an error on non-Linux hosts.
func Setup(string, uint32, uint32) (Info, error) { return Info{}, errLinuxOnly }

// Cleanup returns an error on non-Linux hosts.
func Cleanup(string) error { return errLinuxOnly }
