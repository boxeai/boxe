// Copyright (c) 2026 Samuel Torres
// SPDX-License-Identifier: MIT
//
// Derived from ate-gress (https://github.com/ate-tooling/ate-gress),
// internal/ctl/lint.go at v0.1.1, without the Substrate EgressPolicy check.

package ctl

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"slices"
	"text/tabwriter"

	"github.com/boxeai/boxe/internal/lint"
	"github.com/boxeai/boxe/internal/policyfile"
)

type lintReport struct {
	Findings []lint.Finding        `json:"findings"`
	Summary  map[lint.Severity]int `json:"summary"`
}

const lintHelp = `Reports mistakes in an EgressPolicy set that show without a request:
policies the API server or the compiler would refuse, conflicts between
policies that can select one Sandbox (in any mode), rules that add nothing
under the most-specific-pattern rule, Audit rules an Enforce rule shadows
and what switching them would change, and credentials on cleartext rules.
--list prints every check.

Two EgressPolicies can select one Sandbox when they are in one namespace and
no label key's requirements, taken from both selectors, exclude each other.

Exits 1 if there is a finding at or above --fail-on, and 0 otherwise.`

func runLint(args []string, env Env) error {
	var failOn string
	var list bool
	var cluster bool
	var kubeconfig, kubeCtx string
	c := newFlags(env, "lint", "-f <policies>... [--cluster] [--fail-on error|warning|info|never] [--list]", lintHelp, func(fs *flag.FlagSet) {
		fs.StringVar(&failOn, "fail-on", "error", "Lowest `severity` that makes the exit code 1: error, warning, info, or never.")
		fs.BoolVar(&list, "list", false, "Print the checks and exit.")
		fs.BoolVar(&cluster, "cluster", false, "Check against live cluster state (boxe-install providers, SandboxClasses, Sandboxes, namespace fence); without -f, lints EgressPolicies in -n.")
		fs.StringVar(&kubeconfig, "kubeconfig", "", "kubeconfig `file` (for --cluster).")
		fs.StringVar(&kubeCtx, "context", "", "kubeconfig `context` (for --cluster).")
	})
	rest, err := c.parse(args)
	if err != nil {
		return err
	}
	if list {
		return printChecks(env, c.json())
	}
	if len(rest) > 0 {
		return fmt.Errorf("lint: unexpected argument %q; policies are given with -f", rest[0])
	}
	threshold, ok := map[string]int{"error": lint.Error.Rank(), "warning": lint.Warning.Rank(), "info": lint.Info.Rank(), "never": 4}[failOn]
	if !ok {
		return fmt.Errorf("lint: --fail-on %q is not error, warning, info or never", failOn)
	}
	if len(c.policies) == 0 && !cluster {
		return fmt.Errorf("lint: -f <policies> is required (or pass --cluster)")
	}
	if !cluster && (kubeconfig != "" || kubeCtx != "") {
		return fmt.Errorf("lint: --kubeconfig and --context require --cluster")
	}

	var set *policyfile.Set
	var extraNS []string
	if len(c.policies) > 0 {
		var stdin []byte
		if slices.Contains(c.policies, "-") {
			if stdin, err = readAll(env); err != nil {
				return err
			}
		}
		l, err := load(c.policies, bytes.NewReader(stdin), c.namespace)
		if err != nil {
			return err
		}
		set = l.set
		for _, d := range set.Documents {
			if d.Policy != nil && d.Policy.Namespace != "" && !slices.Contains(extraNS, d.Policy.Namespace) {
				extraNS = append(extraNS, d.Policy.Namespace)
			}
		}
	}

	var clusterCtx *lint.ClusterContext
	if cluster {
		if env.LintCluster == nil {
			return fmt.Errorf("lint --cluster: cluster support is not built in")
		}
		data, err := env.LintCluster(context.Background(), LiveLintRequest{
			Kubeconfig:      kubeconfig,
			Context:         kubeCtx,
			Namespace:       c.namespace,
			ExtraNamespaces: extraNS,
			LoadPolicies:    set == nil,
		})
		if err != nil {
			return err
		}
		clusterCtx = data.Context
		if set == nil {
			set = data.Policies
		}
	}

	report := lintReport{Findings: lint.RunWithCluster(set, clusterCtx), Summary: map[lint.Severity]int{lint.Error: 0, lint.Warning: 0, lint.Info: 0}}
	failed := false
	for _, f := range report.Findings {
		report.Summary[f.Severity]++
		failed = failed || f.Severity.Rank() >= threshold
	}
	if report.Findings == nil {
		report.Findings = []lint.Finding{}
	}
	if c.json() {
		if err := writeJSON(env.Stdout, report); err != nil {
			return err
		}
	} else {
		for _, f := range report.Findings {
			fmt.Fprintln(env.Stdout, f)
		}
		if len(report.Findings) > 0 {
			fmt.Fprintln(env.Stdout)
		}
		fmt.Fprintf(env.Stdout, "%d policies: %d errors, %d warnings, %d info\n", len(set.Documents),
			report.Summary[lint.Error], report.Summary[lint.Warning], report.Summary[lint.Info])
	}
	if failed {
		return errFailed{}
	}
	return nil
}

func printChecks(env Env, asJSON bool) error {
	if asJSON {
		type check struct {
			Code     string        `json:"code"`
			Name     string        `json:"name"`
			Severity lint.Severity `json:"severity"`
			Summary  string        `json:"summary"`
		}
		out := make([]check, len(lint.Checks))
		for i, c := range lint.Checks {
			out[i] = check{c.Code, c.Name, c.Severity, c.Summary}
		}
		return writeJSON(env.Stdout, out)
	}
	w := tabwriter.NewWriter(env.Stdout, 0, 0, 2, ' ', 0)
	for _, c := range lint.Checks {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", c.Code, c.Name, c.Severity, c.Summary)
	}
	return w.Flush()
}
