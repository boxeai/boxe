// Copyright (c) 2026 Samuel Torres
// SPDX-License-Identifier: MIT
//
// Derived from ate-gress (https://github.com/ate-tooling/ate-gress),
// internal/ctl/explain.go at v0.1.1, adapted to boxe: the Sandbox's
// selected policies, verdicts, the deciding host pattern, Audit
// shadowing and the credential effect.

package ctl

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"slices"
	"strings"
	"text/tabwriter"

	"k8s.io/apimachinery/pkg/util/validation"

	"github.com/boxeai/boxe/api/v1alpha1"
	"github.com/boxeai/boxe/internal/lint"
	"github.com/boxeai/boxe/internal/policy"
)

type explanation struct {
	Request   string  `json:"request"`
	Sandbox   sandbox `json:"sandbox"`
	AsEnforce bool    `json:"asEnforce,omitempty"`
	Leg       string  `json:"leg"`
	Host      string  `json:"host"`
	Port      uint16  `json:"port"`
	Path      string  `json:"path,omitempty"`
	decision
	ReasonText string `json:"reasonText"`
	// Rule is the deciding rule in full.
	RuleRef   string `json:"ruleRef,omitempty"`
	WouldDeny bool   `json:"wouldDeny,omitempty"`
	PathError string `json:"pathError,omitempty"`
	// CredentialEffect describes the injection on an allowed request.
	CredentialEffect string          `json:"credentialEffect,omitempty"`
	Selected         []selectedEntry `json:"selected"`
	Rejected         []rejectedEntry `json:"rejected"`
	Notes            []string        `json:"notes"`
}

type selectedEntry struct {
	Policy string `json:"policy"`
	Mode   string `json:"mode"`
}

type rejectedEntry struct {
	Policy  string `json:"policy"`
	Reason  string `json:"reason"`
	Message string `json:"message"`
}

var reasonText = map[policy.Reason]string{
	policy.ReasonAllowed:          "a rule allows it",
	policy.ReasonNoPolicy:         "no EgressPolicy selects the Sandbox, so it has no egress at all",
	policy.ReasonNoMatchingRule:   "no rule covers the host on this leg and port",
	policy.ReasonPolicyRejected:   "the most specific pattern naming the host belongs to a rejected policy, which keeps denying its hosts",
	policy.ReasonNoServerName:     "no server name or host",
	policy.ReasonInvalidHost:      "the host is neither a valid DNS name nor an IP literal",
	policy.ReasonInvalidInput:     "unknown leg or port 0",
	policy.ReasonNoMatchingRoute:  "the host is Inspected and no route of its rules allows the method and path",
	policy.ReasonPathNotCanonical: "the host's rules have routes and the path is one an upstream could read differently (encoded slash, dot or empty segment, non-ASCII), so it is refused, not normalised",
}

const explainHelp = `Decides one request from a Sandbox as the Egress Gateway would, and says why.

Offline (-f): the Sandbox is the namespace (-n) and labels (-l k=v,...),
decided against the EgressPolicies in -f.

Live (--sandbox): reads the named Sandbox's effective labels and all
EgressPolicies in its namespace from Kubernetes (using --kubeconfig, --context,
and -n / --namespace). Cannot be combined with -f or -l.

A request is "<METHOD> <URL>" (an HTTP request inside an http or https
connection; the URL's port is the dialed port) or "TLS <host>[:<port>]" (a TLS
connection by server name, which is how tlsPassthrough rules are decided).

Exits 0 whatever the decision, 1 if a policy is invalid or the cluster lookup
fails, and 2 on bad usage.`

type settableString struct {
	val string
	set bool
}

func (s *settableString) String() string { return s.val }
func (s *settableString) Set(v string) error {
	s.val, s.set = v, true
	return nil
}

func runExplain(args []string, env Env) error {
	var labelFlag settableString
	var asEnforce bool
	var sandboxFlag, kubeconfigFlag, contextFlag string
	c := newFlags(env, "explain", "(-f <policies>... [-l k=v,...] | --sandbox <name>) [-n ns] [--as-enforce] <METHOD> <URL> | TLS <host>[:<port>]", explainHelp, func(fs *flag.FlagSet) {
		fs.Var(&labelFlag, "l", "The Sandbox's `labels`, as k=v,k2=v2 (offline -f only).")
		fs.BoolVar(&asEnforce, "as-enforce", false, "Decide as if every Audit policy were Enforce.")
		fs.StringVar(&sandboxFlag, "sandbox", "", "Explain against a live Sandbox `name` and its namespace's EgressPolicies in Kubernetes.")
		fs.StringVar(&kubeconfigFlag, "kubeconfig", "", "kubeconfig `file` (only with --sandbox).")
		fs.StringVar(&contextFlag, "context", "", "kubeconfig `context` (only with --sandbox).")
	})
	c.fs.StringVar(&c.namespace, "namespace", "", "`Namespace`, as -n.")
	rest, err := c.parse(args)
	if err != nil {
		return err
	}
	if sandboxFlag != "" {
		if len(c.policies) > 0 {
			return errors.New("explain: --sandbox cannot be combined with -f")
		}
		if labelFlag.set {
			return errors.New("explain: --sandbox cannot be combined with -l")
		}
		if errs := validation.IsDNS1123Label(sandboxFlag); len(errs) > 0 {
			return fmt.Errorf("explain: --sandbox %q: %s", sandboxFlag, strings.Join(errs, "; "))
		}
	} else {
		if kubeconfigFlag != "" || contextFlag != "" {
			return errors.New("explain: --kubeconfig and --context require --sandbox")
		}
		if len(c.policies) == 0 {
			return errors.New("explain: -f <policies> or --sandbox <name> is required")
		}
	}
	if len(rest) != 2 {
		return errors.New("explain: give the request as <METHOD> <URL> or TLS <host>[:<port>]")
	}
	req, err := parseRequest(rest[0], rest[1])
	if err != nil {
		return err
	}

	var ex explanation
	if sandboxFlag != "" {
		if env.ExplainLive == nil {
			return errors.New("explain: live --sandbox support is not built in")
		}
		live, err := env.ExplainLive(context.Background(), LiveExplainRequest{
			Kubeconfig: kubeconfigFlag,
			Context:    contextFlag,
			Namespace:  c.namespace,
			Sandbox:    sandboxFlag,
		})
		if err != nil {
			fmt.Fprintf(env.Stderr, "boxectl explain: %v\n", err)
			return errFailed{}
		}
		sb := sandbox{Namespace: live.Namespace, Labels: live.Labels}
		ex = explainPolicies(live.Policies, live.Invalid, sb, req, asEnforce)
	} else {
		lbls, err := parseLabels(labelFlag.val)
		if err != nil {
			return err
		}
		var stdin []byte
		if slices.Contains(c.policies, "-") {
			if stdin, err = readAll(env); err != nil {
				return err
			}
		}
		ns := c.namespace
		if ns == "" {
			ns = "default"
		}
		l, err := load(c.policies, bytesReader(stdin), ns)
		if err != nil {
			return err
		}
		if len(l.invalid) > 0 {
			fmt.Fprintln(env.Stderr, "a cluster would not apply these policies as written:")
			printInvalid(env.Stderr, l.invalid)
			return errFailed{}
		}
		sb := sandbox{Namespace: ns, Labels: lbls}
		ex = explain(l, sb, req, asEnforce)
	}

	if c.json() {
		return writeJSON(env.Stdout, ex)
	}
	printExplanation(env.Stdout, ex)
	return nil
}

func explain(l *loaded, sb sandbox, req request, asEnforce bool) explanation {
	return explainPolicies(l.set.Policies(), nil, sb, req, asEnforce)
}

func explainPolicies(all []*v1alpha1.EgressPolicy, invalid map[policy.PolicyRef][]string, sb sandbox, req request, asEnforce bool) explanation {
	if asEnforce {
		cloned := make([]*v1alpha1.EgressPolicy, len(all))
		for i, pol := range all {
			cloned[i] = lint.AsEnforce(pol)
		}
		all = cloned
	}
	selected, selErrs := policy.Select(all, sb.Namespace, sb.Labels)
	p := policy.CompileChecked(selected, invalid)
	got, d := decide(p, req)
	ex := explanation{
		Request: req.Text, Sandbox: sb, AsEnforce: asEnforce, Leg: req.Input.Leg.String(), Host: req.Input.Host, Port: req.Input.Port, Path: req.Path,
		decision: got, ReasonText: reasonText[d.Reason], WouldDeny: d.WouldDeny,
		Selected: []selectedEntry{}, Rejected: []rejectedEntry{}, Notes: []string{},
	}
	for _, err := range selErrs {
		ex.Notes = append(ex.Notes, err.Error())
	}
	if d.PathError != nil {
		ex.PathError = d.PathError.Error()
	}
	for _, s := range selected {
		mode := string(s.Spec.EnforcementMode)
		if mode == "" {
			mode = string(v1alpha1.EnforcementModeEnforce)
		}
		ex.Selected = append(ex.Selected, selectedEntry{Policy: s.Namespace + "/" + s.Name, Mode: mode})
	}
	slices.SortFunc(ex.Selected, func(a, b selectedEntry) int { return strings.Compare(a.Policy, b.Policy) })
	for _, r := range p.Rejections() {
		ex.Rejected = append(ex.Rejected, rejectedEntry{Policy: r.Policy.String(), Reason: r.Reason, Message: r.Message})
	}
	note := func(format string, args ...any) { ex.Notes = append(ex.Notes, fmt.Sprintf(format, args...)) }

	if !req.Conn && strings.Contains(req.Path, "?") {
		note("query ignored for matching: routes match the method and path only, so requests that differ only in the query are decided alike")
	}
	if !req.Conn && !policy.SupportedMethod(req.Method) {
		note("method %q not supported by routes: no route can name it, so only a rule with routes omitted allows it", req.Method)
	}
	if !req.Conn && (strings.EqualFold(req.Method, "TRACE") || strings.EqualFold(req.Method, "CONNECT")) {
		note("%s is never allowed on a host whose rules carry a credential, even with routes omitted", strings.ToUpper(req.Method))
	}
	if d.Rule != nil {
		ex.RuleRef = d.Rule.String()
		note("host pattern %s decided: it is the most specific pattern naming %s on %s port %d", d.Rule.Host, req.Input.Host, req.Input.Leg, req.Input.Port)
		for _, s := range p.Slots() {
			if s.Leg != req.Input.Leg || s.Port != req.Input.Port || s.Pattern.String() == d.Rule.Host || !s.Pattern.Matches(req.Input.Host) {
				continue
			}
			if s.Audit && !d.Audit {
				continue // reported below, as shadowed
			}
			note("%s also matches %s but adds nothing here: the more specific %s decides", s.Rule, req.Input.Host, d.Rule.Host)
		}
		if !d.Audit {
			for _, s := range p.ShadowedAudit() {
				if s.By != *d.Rule || !auditApplies(s, req.Input) {
					continue
				}
				by := "Enforce rule"
				if s.Rejected {
					by = "rejected rule"
				}
				if s.Only != "" {
					note("Audit rule %s is shadowed here: %s %s names the more specific %s and decides it in either mode", s.Rule, by, s.By, s.Only)
					continue
				}
				note("Audit rule %s is shadowed here: %s %s decided instead; switching its policy to Enforce can change this decision", s.Rule, by, s.By)
			}
		}
	}
	if d.WouldDeny {
		note("allowed only because the deciding rules are in Audit: Enforce would deny it with %s; no credential is injected on a would-deny request", d.Reason)
	}
	if req.Conn && d.Verdict == policy.Inspect {
		note("the connection is Inspected: each request in it is decided by its rules' routes; explain an HTTP request to see one")
	}
	if !req.Conn && d.Verdict == policy.Deny && d.Reason == policy.ReasonNoMatchingRule {
		if c := p.Decide(req.Input); c.Verdict == policy.Passthrough {
			note("the host is tlsPassthrough: the connection is allowed (explain TLS %s:%d) but never inspected, so no request in it is decided", req.Input.Host, req.Input.Port)
		}
	}
	if d.Credential != nil {
		what, reminder := credentialText(d.Credential)
		if ex.Credential != "" {
			ex.CredentialEffect = what
			note("%s", reminder)
		} else {
			note("the rule's credential (%s) is not injected: the request was not allowed by a route", what)
		}
	}
	return ex
}

// auditApplies reports whether the shadowed Audit rule s would apply to in.
func auditApplies(s policy.Shadow, in policy.Input) bool {
	leg := policy.LegTLS
	if s.Rule.Kind == policy.KindHTTP {
		leg = policy.LegCleartext
	}
	if leg != in.Leg || s.Rule.Port != in.Port {
		return false
	}
	pattern, err := policy.ParseHostPattern(s.Rule.Host)
	if err != nil || !pattern.Matches(in.Host) {
		return false
	}
	if s.Only == "" {
		return true
	}
	only, err := policy.ParseHostPattern(s.Only)
	return err == nil && only.Matches(in.Host)
}

func printExplanation(out io.Writer, ex explanation) {
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	row := func(k, v string) {
		if v != "" {
			fmt.Fprintf(w, "%s\t%s\n", k, v)
		}
	}
	row("request", ex.Request)
	sb := ex.Sandbox.String()
	if ex.AsEnforce {
		sb += " (every Audit policy as Enforce)"
	}
	row("sandbox", sb)
	row("destination", fmt.Sprintf("%s %s:%d", ex.Leg, ex.Host, ex.Port))
	row("decision", ex.Decision)
	row("verdict", ex.Verdict)
	row("reason", fmt.Sprintf("%s: %s", ex.Reason, ex.ReasonText))
	row("rule", ex.RuleRef)
	row("host pattern", ex.decision.Host)
	row("mode", ex.Mode)
	row("template", ex.Template)
	row("path error", ex.PathError)
	cred := "none"
	if ex.CredentialEffect != "" {
		cred = ex.Credential + " (" + ex.CredentialEffect + ")"
	}
	row("credential", cred)
	sel := make([]string, len(ex.Selected))
	for i, s := range ex.Selected {
		sel[i] = s.Policy + " (" + s.Mode + ")"
	}
	if len(sel) == 0 {
		sel = []string{"none"}
	}
	row("selected", strings.Join(sel, ", "))
	_ = w.Flush()
	if len(ex.Rejected) > 0 {
		fmt.Fprintln(out, "\nRejected for this Sandbox (they allow nothing and keep denying their hosts):")
		for _, r := range ex.Rejected {
			fmt.Fprintf(out, "  %s: %s: %s\n", r.Policy, r.Reason, r.Message)
		}
	}
	if len(ex.Notes) > 0 {
		fmt.Fprintln(out, "\nNotes:")
		for _, n := range ex.Notes {
			fmt.Fprintf(out, "  - %s\n", n)
		}
	}
}

func readAll(env Env) ([]byte, error) {
	data, err := io.ReadAll(env.Stdin)
	if err != nil {
		return nil, fmt.Errorf("reading stdin: %w", err)
	}
	return data, nil
}

func bytesReader(b []byte) io.Reader { return bytes.NewReader(b) }
