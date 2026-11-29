// Copyright (c) 2026 Samuel Torres
// SPDX-License-Identifier: MIT
//
// Derived from ate-gress (https://github.com/ate-tooling/ate-gress),
// internal/ctl/testfile.go at v0.1.1, adapted to boxe: groups name a
// Sandbox by namespace and labels instead of an actor, requests may be TLS
// connections, and expectations can pin the verdict, rule, host pattern,
// mode and credential.

package ctl

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"k8s.io/apimachinery/pkg/util/validation"
	"sigs.k8s.io/yaml"

	"github.com/samueltorres/boxe/internal/policy"
)

// testFile is a test file: the requests a policy set must allow, deny and
// audit, grouped by the Sandbox that sends them. docs/boxectl.md describes
// the format.
type testFile struct {
	// Policies are the policy files, relative to the test file; -f on the
	// command line replaces them.
	Policies []string `json:"policies,omitempty"`
	// Namespace is the default namespace of the policies that name none
	// and of groups that name none ("default" when empty).
	Namespace string      `json:"namespace,omitempty"`
	Tests     []testGroup `json:"tests"`
}

type testGroup struct {
	Name string `json:"name,omitempty"`
	// Namespace and Labels name the Sandbox.
	Namespace string            `json:"namespace,omitempty"`
	Labels    map[string]string `json:"labels"`
	// AsEnforce decides as if every Audit policy were Enforce (D41).
	AsEnforce bool          `json:"asEnforce,omitempty"`
	Allow     []expectation `json:"allow,omitempty"`
	Deny      []expectation `json:"deny,omitempty"`
	Audit     []expectation `json:"audit,omitempty"`
}

// expectation is one request and what must come of it: either the request
// alone, "GET https://host/path" or "TLS host:port", or a mapping that also
// pins down why.
type expectation struct {
	Request string `json:"request"`
	// Every other field, when set, must equal the decision's.
	Verdict string `json:"verdict,omitempty"`
	Reason  string `json:"reason,omitempty"`
	// Policy is namespace/name, or name alone for the Sandbox's namespace.
	Policy string `json:"policy,omitempty"`
	Rule   *int   `json:"rule,omitempty"`
	// Host is the host pattern that decided, as written in the rule.
	Host     string `json:"host,omitempty"`
	Template string `json:"template,omitempty"`
	Mode     string `json:"mode,omitempty"`
	// Credential is the Secret reference injected, "namespace/name[key]" or
	// "name[key]"; for awsSigV4, "awsSigV4 role <arn>" or "awsSigV4
	// namespace/name"; for sandboxToken, "sandboxToken <audience>"; or
	// "none" for no credential.
	Credential string `json:"credential,omitempty"`
}

func (e *expectation) UnmarshalJSON(data []byte) error {
	if len(data) > 0 && data[0] == '"' {
		return json.Unmarshal(data, &e.Request)
	}
	type plain expectation
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	return dec.Decode((*plain)(e))
}

// reasons lists the reasons each outcome can have, so that a misspelled one
// is an error and not a test that can never pass.
var reasons = map[string][]policy.Reason{
	outcomeAllow: {policy.ReasonAllowed},
	outcomeDeny: {policy.ReasonNoPolicy, policy.ReasonNoMatchingRule, policy.ReasonPolicyRejected, policy.ReasonNoServerName,
		policy.ReasonInvalidHost, policy.ReasonInvalidInput, policy.ReasonNoMatchingRoute, policy.ReasonPathNotCanonical},
	outcomeAudit: {policy.ReasonNoMatchingRoute, policy.ReasonPathNotCanonical},
}

var verdicts = []string{policy.Deny.String(), policy.Inspect.String(), policy.Passthrough.String()}

// testCase is one expectation, ready to run.
type testCase struct {
	ID        string
	Group     string
	Sandbox   sandbox
	AsEnforce bool
	request   request
	Want      decision
	// wantCredential is the expectation's credential, "none" included.
	wantCredential string
}

// parseTestFile reads a test file and returns its policy paths, its default
// namespace and its cases. namespace, when set (-n), replaces the file's
// default namespace, for groups and policies alike.
func parseTestFile(data []byte, namespace string) ([]string, string, []testCase, error) {
	var f testFile
	if err := yaml.UnmarshalStrict(data, &f); err != nil {
		return nil, "", nil, err
	}
	if len(f.Tests) == 0 {
		return nil, "", nil, errors.New("no tests: the file needs a tests list")
	}
	if namespace != "" {
		f.Namespace = namespace
	}
	defNS := f.Namespace
	if defNS == "" {
		defNS = "default"
	}
	if errs := validation.IsDNS1123Label(defNS); len(errs) > 0 {
		return nil, "", nil, fmt.Errorf("namespace %q: %s", defNS, strings.Join(errs, "; "))
	}
	var cases []testCase
	for g, group := range f.Tests {
		at := fmt.Sprintf("tests[%d]", g)
		ns := group.Namespace
		if ns == "" {
			ns = defNS
		}
		if errs := validation.IsDNS1123Label(ns); len(errs) > 0 {
			return nil, "", nil, fmt.Errorf("%s: namespace %q: %s", at, ns, strings.Join(errs, "; "))
		}
		if group.Labels == nil {
			return nil, "", nil, fmt.Errorf("%s: labels is required (write labels: {} for a Sandbox with none)", at)
		}
		lbls, err := parseLabels(labelString(group.Labels))
		if err != nil {
			return nil, "", nil, fmt.Errorf("%s: %w", at, err)
		}
		sb := sandbox{Namespace: ns, Labels: lbls}
		before := len(cases)
		for _, list := range []struct {
			outcome string
			items   []expectation
		}{{outcomeAllow, group.Allow}, {outcomeDeny, group.Deny}, {outcomeAudit, group.Audit}} {
			for i, e := range list.items {
				id := fmt.Sprintf("%s.%s[%d]", at, list.outcome, i)
				method, target, _ := strings.Cut(strings.TrimSpace(e.Request), " ")
				req, err := parseRequest(method, strings.TrimSpace(target))
				if err != nil {
					return nil, "", nil, fmt.Errorf("%s: request %q is not \"<METHOD> <URL>\" or \"TLS <host>[:<port>]\": %w", id, e.Request, err)
				}
				if e.Reason != "" && !slices.Contains(reasons[list.outcome], policy.Reason(e.Reason)) {
					return nil, "", nil, fmt.Errorf("%s: reason %q is not one a request under %q can have (%s)", id, e.Reason, list.outcome, joinReasons(reasons[list.outcome]))
				}
				if e.Verdict != "" && !slices.Contains(verdicts, e.Verdict) {
					return nil, "", nil, fmt.Errorf("%s: verdict %q is not one of %s", id, e.Verdict, strings.Join(verdicts, ", "))
				}
				if e.Mode != "" && e.Mode != "Enforce" && e.Mode != "Audit" {
					return nil, "", nil, fmt.Errorf("%s: mode %q is not Enforce or Audit", id, e.Mode)
				}
				if list.outcome == outcomeAudit && req.Conn {
					return nil, "", nil, fmt.Errorf("%s: a TLS connection is never a would-deny; audit takes HTTP requests", id)
				}
				if e.Credential != "" && list.outcome != outcomeAllow && e.Credential != "none" {
					return nil, "", nil, fmt.Errorf("%s: only an allowed request carries a credential; write credential: none or move it under allow", id)
				}
				pol := e.Policy
				if pol != "" && !strings.Contains(pol, "/") {
					pol = ns + "/" + pol
				}
				cred := e.Credential
				if cred != "" && cred != "none" && !strings.HasPrefix(cred, "sandboxToken ") && !strings.HasPrefix(cred, "awsSigV4 ") &&
					!strings.Contains(strings.SplitN(cred, "[", 2)[0], "/") {
					cred = ns + "/" + cred
				}
				cases = append(cases, testCase{
					ID: id, Group: group.Name, Sandbox: sb, AsEnforce: group.AsEnforce, request: req,
					Want: decision{Decision: list.outcome, Verdict: e.Verdict, Reason: e.Reason, Policy: pol, Rule: e.Rule,
						Host: e.Host, Template: e.Template, Mode: e.Mode},
					wantCredential: cred,
				})
			}
		}
		if len(cases) == before {
			return nil, "", nil, fmt.Errorf("%s: no requests under allow, deny or audit", at)
		}
	}
	if i := slices.Index(f.Policies, "-"); i >= 0 {
		return nil, "", nil, fmt.Errorf("policies[%d]: \"-\" (stdin) can only be given with -f", i)
	}
	return f.Policies, f.Namespace, cases, nil
}

func labelString(m map[string]string) string {
	parts := make([]string, 0, len(m))
	for k, v := range m {
		parts = append(parts, k+"="+v)
	}
	slices.Sort(parts)
	return strings.Join(parts, ",")
}

func joinReasons(rs []policy.Reason) string {
	out := make([]string, len(rs))
	for i, r := range rs {
		out[i] = string(r)
	}
	return strings.Join(out, ", ")
}
