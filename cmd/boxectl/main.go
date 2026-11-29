// Command boxectl checks EgressPolicy files without a cluster: it runs test
// cases through them, explains one decision, and lints them. It decides with
// internal/policy, the code the Egress Gateway decides with, so a policy set
// that passes here behaves the same once applied.
package main

import (
	"os"

	"github.com/samueltorres/boxe/internal/ctl"
	"github.com/samueltorres/boxe/internal/version"
)

func main() {
	os.Exit(ctl.Run(os.Args[1:], ctl.Env{Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr, Version: version.Version}))
}
