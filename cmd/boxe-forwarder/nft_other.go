//go:build !linux

package main

import (
	"errors"
	"syscall"
)

func dialControl(_, _ string, _ syscall.RawConn) error { return nil }

func installNFT(_, _ uint16) error {
	return errors.New("nftables is Linux only")
}
