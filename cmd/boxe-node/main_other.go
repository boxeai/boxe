//go:build !linux

package main

import (
	"fmt"
	"os"
)

func main() {
	_ = parseFlags(os.Getenv)
	fmt.Fprintln(os.Stderr, "boxe-node runs on Linux only")
	os.Exit(1)
}
