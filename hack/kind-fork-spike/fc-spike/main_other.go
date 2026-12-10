//go:build !linux

package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "fc-spike only runs on Linux with /dev/kvm")
	os.Exit(1)
}
