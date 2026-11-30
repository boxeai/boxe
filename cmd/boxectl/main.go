// Command boxectl checks EgressPolicy files without a cluster: it runs test
// cases through them, explains one decision, and lints them. It decides with
// internal/policy, the code the Egress Gateway decides with, so a policy set
// that passes here behaves the same once applied.
//
// boxectl sandbox (internal/sandboxcli) creates and inspects Sandboxes on
// the user's own kubeconfig, and boxectl console (internal/console) serves
// a local web UI on the same kubeconfig (docs/dev/design-decisions.md,
// "`boxectl` is the front door, on the user's own credentials" and "The
// console is a local web UI"). They are the only parts that reach a cluster: their clients
// are built only when they run.
package main

import (
	"io"
	"os"

	"github.com/samueltorres/boxe/internal/console"
	"github.com/samueltorres/boxe/internal/ctl"
	"github.com/samueltorres/boxe/internal/sandboxcli"
	"github.com/samueltorres/boxe/internal/version"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, sandboxcli.KubeClients))
}

// run is main with its streams and the sandbox commands' client factory
// passed in, so a test can show which commands build a client.
func run(args []string, stdin io.Reader, stdout, stderr io.Writer, clients sandboxcli.Factory) int {
	return ctl.Run(args, ctl.Env{
		Stdin: stdin, Stdout: stdout, Stderr: stderr, Version: version.Version,
		Sandbox: func(args []string) int {
			return sandboxcli.Run(args, sandboxcli.Env{Stdin: stdin, Stdout: stdout, Stderr: stderr, NewClients: clients})
		},
		Console: func(args []string) int {
			return console.Run(args, console.Env{Stdout: stdout, Stderr: stderr, Version: version.Version})
		},
	})
}
