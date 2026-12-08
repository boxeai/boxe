// Copyright (c) 2026 Samuel Torres
// SPDX-License-Identifier: MIT
//
// Derived from ate-gress (https://github.com/ate-tooling/ate-gress),
// internal/ctl/test.go at v0.1.1, adapted to boxe's Sandboxes, verdicts and
// credentials.

package ctl

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"

	"github.com/boxeai/boxe/internal/lint"
)

type testReport struct {
	Passed int              `json:"passed"`
	Failed int              `json:"failed"`
	Files  []testFileReport `json:"files"`
}

type testFileReport struct {
	File     string   `json:"file"`
	Policies []string `json:"policies"`
	// InvalidPolicies lists what a cluster would refuse. When there is
	// any, no case of the file is run and the file fails.
	InvalidPolicies []lint.Finding `json:"invalidPolicies"`
	Cases           []caseReport   `json:"cases"`
}

type caseReport struct {
	ID         string   `json:"id"`
	Group      string   `json:"group,omitempty"`
	Sandbox    sandbox  `json:"sandbox"`
	AsEnforce  bool     `json:"asEnforce,omitempty"`
	Request    string   `json:"request"`
	Want       decision `json:"want"`
	Got        decision `json:"got"`
	Passed     bool     `json:"passed"`
	Mismatches []string `json:"mismatches,omitempty"`
}

const testHelp = `Runs the cases in each test file through the policies and reports the ones
whose decision is not the expected one.

Each group of cases names a Sandbox by namespace and labels; its requests are
decided against the policies that select it, as the Egress Gateway would.
The policies are those the test file lists under "policies", relative to the
test file, unless -f is given. -n replaces the file's default namespace,
for its groups and its policies. If the API server or the compiler would refuse
a policy, the file fails and none of its cases are run.

--as-enforce decides every case as if every Audit policy were Enforce, as
after switching them; a group can ask for the same with asEnforce.

Exits 0 if every case passed, 1 if a case failed or a policy is invalid.`

func runTest(args []string, env Env) error {
	var asEnforce bool
	c := newFlags(env, "test", "[-f <policies>]... [--as-enforce] <test file>...", testHelp, func(fs *flag.FlagSet) {
		fs.BoolVar(&asEnforce, "as-enforce", false, "Decide as if every Audit policy were Enforce.")
	})
	files, err := c.parse(args)
	if err != nil {
		return err
	}
	if len(files) == 0 {
		return errors.New("test: no test file given")
	}
	var stdin []byte
	for _, p := range c.policies {
		if p == "-" {
			if stdin, err = readAll(env); err != nil {
				return err
			}
			break
		}
	}
	report := testReport{Files: []testFileReport{}}
	ok := true
	for _, file := range files {
		fr, err := runTestFile(file, c, stdin, asEnforce)
		if err != nil {
			return fmt.Errorf("%s: %w", file, err)
		}
		for _, cr := range fr.Cases {
			if cr.Passed {
				report.Passed++
			} else {
				report.Failed++
			}
		}
		ok = ok && len(fr.InvalidPolicies) == 0
		report.Files = append(report.Files, fr)
	}
	ok = ok && report.Failed == 0
	if c.json() {
		if err := writeJSON(env.Stdout, report); err != nil {
			return err
		}
	} else {
		printTestReport(env, report)
	}
	if !ok {
		return errFailed{}
	}
	return nil
}

func runTestFile(file string, c *common, stdin []byte, asEnforce bool) (testFileReport, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return testFileReport{}, err
	}
	policyPaths := func(listed []string) ([]string, error) {
		paths := c.policies
		if len(paths) == 0 {
			for _, p := range listed {
				if !filepath.IsAbs(p) {
					p = filepath.Join(filepath.Dir(file), p)
				}
				paths = append(paths, p)
			}
		}
		if len(paths) == 0 {
			return nil, errors.New("no policies: name them under \"policies\" in the test file, or with -f")
		}
		return paths, nil
	}
	if listed, ns, icases, ok, err := parseIngressTestFile(data, c.namespace); ok || err != nil {
		if err != nil {
			return testFileReport{}, err
		}
		paths, err := policyPaths(listed)
		if err != nil {
			return testFileReport{}, err
		}
		l, err := loadIngress(paths, bytesReader(stdin), ns)
		if err != nil {
			return testFileReport{}, err
		}
		fr := testFileReport{File: file, Policies: paths, InvalidPolicies: l.ingressInvalid, Cases: []caseReport{}}
		if len(l.ingressInvalid) > 0 {
			return fr, nil
		}
		fr.InvalidPolicies = []lint.Finding{}
		fr.Cases = runIngressCases(l.set.IngressPolicies(), icases)
		return fr, nil
	}
	listed, ns, cases, err := parseTestFile(data, c.namespace)
	if err != nil {
		return testFileReport{}, err
	}
	paths, err := policyPaths(listed)
	if err != nil {
		return testFileReport{}, err
	}
	l, err := loadEgress(paths, bytesReader(stdin), ns, c.install)
	if err != nil {
		return testFileReport{}, err
	}
	fr := testFileReport{File: file, Policies: paths, InvalidPolicies: l.invalid, Cases: []caseReport{}}
	if len(l.invalid) > 0 {
		return fr, nil
	}
	fr.InvalidPolicies = []lint.Finding{}
	for _, tc := range cases {
		enforce := asEnforce || tc.AsEnforce
		p, _ := l.compile(tc.Sandbox, enforce)
		got, _ := decide(p, tc.request)
		cr := caseReport{ID: tc.ID, Group: tc.Group, Sandbox: tc.Sandbox, AsEnforce: enforce, Request: tc.request.Text, Want: tc.Want, Got: got}
		cr.Want.Credential = tc.wantCredential
		gotCred := got.Credential
		if gotCred == "" {
			gotCred = "none"
		}
		for _, f := range []struct{ name, want, got string }{
			{"decision", tc.Want.Decision, got.Decision},
			{"verdict", tc.Want.Verdict, got.Verdict},
			{"reason", tc.Want.Reason, got.Reason},
			{"policy", tc.Want.Policy, got.Policy},
			{"rule", intText(tc.Want.Rule), intText(got.Rule)},
			{"host", tc.Want.Host, got.Host},
			{"template", tc.Want.Template, got.Template},
			{"mode", tc.Want.Mode, got.Mode},
			{"credential", tc.wantCredential, gotCred},
		} {
			if f.want != "" && f.want != f.got {
				cr.Mismatches = append(cr.Mismatches, fmt.Sprintf("want %s %s, got %s", f.name, f.want, orNone(f.got)))
			}
		}
		cr.Passed = len(cr.Mismatches) == 0
		fr.Cases = append(fr.Cases, cr)
	}
	return fr, nil
}

func intText(i *int) string {
	if i == nil {
		return ""
	}
	return strconv.Itoa(*i)
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

func printTestReport(env Env, report testReport) {
	w := env.Stdout
	invalid := 0
	for _, fr := range report.Files {
		fmt.Fprintln(w, fr.File)
		if len(fr.InvalidPolicies) > 0 {
			invalid++
			fmt.Fprintln(w, "  FAIL  not run: a cluster would not apply these policies as written")
			for _, f := range fr.InvalidPolicies {
				fmt.Fprintf(w, "        %s\n", f)
			}
			continue
		}
		group := ""
		for _, cr := range fr.Cases {
			if cr.Group != group {
				group = cr.Group
				if group != "" {
					fmt.Fprintf(w, "  %s\n", group)
				}
			}
			status := "ok  "
			if !cr.Passed {
				status = "FAIL"
			}
			enforce := ""
			if cr.AsEnforce {
				enforce = " (as Enforce)"
			}
			fmt.Fprintf(w, "  %s  %-5s  %s%s  %s\n", status, cr.Want.Decision, cr.Sandbox, enforce, cr.Request)
			if cr.Passed {
				continue
			}
			fmt.Fprintf(w, "        %s: got %s\n", cr.ID, cr.Got)
			for _, m := range cr.Mismatches {
				fmt.Fprintf(w, "        %s\n", m)
			}
		}
	}
	fmt.Fprintf(w, "\n%d passed, %d failed", report.Passed, report.Failed)
	if invalid > 0 {
		fmt.Fprintf(w, ", %d test file(s) not run", invalid)
	}
	fmt.Fprintln(w)
}
