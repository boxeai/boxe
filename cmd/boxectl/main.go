// Command boxectl checks EgressPolicy files without a cluster: it runs test
// cases through them, explains one decision, and lints them. It decides with
// internal/policy, the code the Egress Gateway decides with, so a policy set
// that passes here behaves the same once applied.
//
// boxectl sandbox (internal/sandboxcli) creates and inspects Sandboxes on
// the user's own kubeconfig (docs/dev/design-decisions.md, "Client-side
// boxectl"). It is the only part that reaches a cluster: its clients are
// built only when it runs.
package main

import (
	"io"
	"os"

	"github.com/boxeai/boxe/internal/ctl"
	"github.com/boxeai/boxe/internal/sandboxcli"
	"github.com/boxeai/boxe/internal/version"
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
	})
}
