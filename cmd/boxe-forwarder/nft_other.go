//go:build !linux

package main

import (
	"errors"
	"syscall"
)

func dialControl(_ uint32, _ syscall.RawConn) error { return nil }

func installNFT(_, _ uint16, _ uint32) error {
	return errors.New("nftables is Linux only")
}
