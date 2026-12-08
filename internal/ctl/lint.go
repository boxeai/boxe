// Copyright (c) 2026 Samuel Torres
// SPDX-License-Identifier: MIT
//
// Derived from ate-gress (https://github.com/ate-tooling/ate-gress),
// internal/ctl/lint.go at v0.1.1, without the Substrate EgressPolicy check.

package ctl

import (
	"flag"
	"fmt"
	"slices"
	"text/tabwriter"

	"github.com/boxeai/boxe/internal/lint"
)

type lintReport struct {
	Findings []lint.Finding        `json:"findings"`
	Summary  map[lint.Severity]int `json:"summary"`
}

const lintHelp = `Reports mistakes in a policy set that show without a request. For
EgressPolicies: policies the API server or the compiler would refuse,
conflicts between policies that can select one Sandbox (in any mode), rules
that add nothing under the most-specific-pattern rule, Audit rules an
Enforce rule shadows and what switching them would change, and credentials
on cleartext rules. For IngressPolicies: policies the API server or the
Ingress Gateway would refuse, selectors that match nothing, and from entries
that admit nobody another entry does not already admit. --list prints every
check.

Two EgressPolicies can select one Sandbox when they are in one namespace and
no label key's requirements, taken from both selectors, exclude each other.

Exits 1 if there is a finding at or above --fail-on, and 0 otherwise.`

func runLint(args []string, env Env) error {
	var failOn string
	var list bool
	c := newFlags(env, "lint", "-f <policies>... [--fail-on error|warning|info|never] [--list]", lintHelp, func(fs *flag.FlagSet) {
		fs.StringVar(&failOn, "fail-on", "error", "Lowest `severity` that makes the exit code 1: error, warning, info, or never.")
		fs.BoolVar(&list, "list", false, "Print the checks and exit.")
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
	if len(c.policies) == 0 {
		return fmt.Errorf("lint: -f <policies> is required")
	}
	var stdin []byte
	if slices.Contains(c.policies, "-") {
		if stdin, err = readAll(env); err != nil {
			return err
		}
	}
	l, err := load(c.policies, bytesReader(stdin), c.namespace, c.install)
	if err != nil {
		return err
	}
	report := lintReport{Findings: lint.RunInstall(l.set, c.install), Summary: map[lint.Severity]int{lint.Error: 0, lint.Warning: 0, lint.Info: 0}}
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
		fmt.Fprintf(env.Stdout, "%d policies: %d errors, %d warnings, %d info\n", len(l.set.Documents)+len(l.set.Ingress),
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
