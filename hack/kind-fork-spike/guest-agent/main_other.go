//go:build !linux

package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "boxe-spike-agent only runs inside a Linux Firecracker Guest")
	os.Exit(1)
}
