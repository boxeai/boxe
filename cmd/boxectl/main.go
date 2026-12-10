// Command boxectl checks EgressPolicy files without a cluster (test, lint,
// and offline explain) and inspects Sandboxes, decision events, live
// Sandbox policies, and the install's health on the user's own kubeconfig
// (sandbox, events, explain --sandbox, doctor). It decides with internal/policy, the code the Egress Gateway
// decides with, so a policy set that passes here behaves the same once
// applied.
//
// Cluster clients are built only when a cluster-facing command runs
// (docs/dev/design-decisions.md, "Client-side `boxectl`").
package main

import (
	"context"
	"io"
	"os"
	"os/signal"

	"github.com/boxeai/boxe/internal/ctl"
	"github.com/boxeai/boxe/internal/sandboxcli"
	"github.com/boxeai/boxe/internal/version"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, sandboxcli.KubeClients))
}

// run is main with its streams and the cluster client factory passed in, so
// a test can show which commands build a client.
func run(args []string, stdin io.Reader, stdout, stderr io.Writer, clients sandboxcli.Factory) int {
	sbEnv := sandboxcli.Env{Stdin: stdin, Stdout: stdout, Stderr: stderr, NewClients: clients}
	return ctl.Run(args, ctl.Env{
		Stdin: stdin, Stdout: stdout, Stderr: stderr, Version: version.Version,
		Sandbox: func(args []string) int {
			return sandboxcli.Run(args, sbEnv)
		},
		Events: func(args []string) int {
			return sandboxcli.RunEvents(args, sbEnv)
		},
		Doctor: func(args []string) int {
			return sandboxcli.RunDoctor(args, sbEnv)
		},
		Advise: func(args []string) int {
			return sandboxcli.RunAdvise(args, sbEnv)
		},
		ExplainLive: func(ctx context.Context, req ctl.LiveExplainRequest) (*ctl.LiveSandbox, error) {
			c, err := clients(sandboxcli.Conn{Kubeconfig: req.Kubeconfig, Context: req.Context})
			if err != nil {
				return nil, err
			}
			sigCtx, cancel := signal.NotifyContext(ctx, os.Interrupt)
			defer cancel()
			sp, err := sandboxcli.ResolveSandboxPolicies(sigCtx, c, req.Namespace, req.Sandbox)
			if err != nil {
				return nil, err
			}
			return &ctl.LiveSandbox{
				Namespace: sp.Namespace,
				Labels:    sp.Labels,
				Policies:  sp.Policies,
				Invalid:   sp.Invalid,
			}, nil
		},
		LintCluster: func(ctx context.Context, req ctl.LiveLintRequest) (*ctl.LiveLintData, error) {
			c, err := clients(sandboxcli.Conn{Kubeconfig: req.Kubeconfig, Context: req.Context})
			if err != nil {
				return nil, err
			}
			sigCtx, cancel := signal.NotifyContext(ctx, os.Interrupt)
			defer cancel()
			res, err := sandboxcli.LoadClusterLint(sigCtx, c, req.Namespace, req.ExtraNamespaces, req.LoadPolicies)
			if err != nil {
				return nil, err
			}
			return &ctl.LiveLintData{Context: res.Context, Policies: res.Policies}, nil
		},
	})
}
