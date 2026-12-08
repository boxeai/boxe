// Copyright (c) 2026 Samuel Torres
// SPDX-License-Identifier: MIT
//
// Derived from ate-gress (https://github.com/ate-tooling/ate-gress),
// internal/ctl/ctl.go at v0.1.1 (Run, exit codes, flags, request parsing),
// adapted to boxe: a request is decided for a Sandbox, named by namespace
// and labels, against the EgressPolicies that select it.

// Package ctl implements boxectl: checking EgressPolicy and IngressPolicy
// files offline, with the code the gateways decide with.
//
// Every egress decision it reports comes from internal/policy (Select,
// Compile, Decide, DecideRequest), and every ingress decision from
// internal/ingresspolicy (Decide, Considered, Select), so what it says about
// a policy set is what a gateway holding that set would do for a Sandbox
// with those labels.
package ctl

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"

	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/util/validation"

	"github.com/boxeai/boxe/api/v1alpha1"
	"github.com/boxeai/boxe/internal/lint"
	"github.com/boxeai/boxe/internal/policy"
	"github.com/boxeai/boxe/internal/policyfile"
	"github.com/boxeai/boxe/internal/policyschema"
)

// Exit codes, part of the command's interface.
const (
	// ExitOK: nothing wrong.
	ExitOK = 0
	// ExitFailed: a test case failed, a policy is invalid, or lint found
	// something at or above --fail-on.
	ExitFailed = 1
	// ExitUsage: bad flags, unreadable or malformed input, or a test file
	// that makes no sense.
	ExitUsage = 2
)

const usage = `boxectl checks EgressPolicy and IngressPolicy files offline, with the code
the Egress and Ingress Gateways decide with.

Usage:
  boxectl test    [-f <policies>]... [--as-enforce] <test file>...
  boxectl explain  -f <policies>... [-n <namespace>] [-l k=v,...] [--as-enforce] <METHOD> <URL>
  boxectl explain  -f <policies>... [-n <namespace>] [-l k=v,...] [--as-enforce] TLS <host>[:<port>]
  boxectl explain  -f <policies>... [-n <namespace>] [-l k=v,...] [--creator <user>] <caller> INGRESS <port>
                   caller: --person <user> [--email <addr>] [--groups g1,...] | --service <SPIFFE ID>
                           | --sandbox [<namespace>/]<name> [--sandbox-labels k=v,...]
  boxectl lint     -f <policies>... [--fail-on error|warning|info|never] [--list]
  boxectl version
  boxectl sandbox  create|get|list|delete|shell|exec|classes ...  (boxectl sandbox help)
  boxectl console  [--context <c>] [--address 127.0.0.1:0] [--no-browser]  a local web UI

Only the sandbox and console commands use a cluster, through your own
kubeconfig; the others never read one.

-f names a file of YAML or JSON documents, a directory (searched recursively),
or - for stdin, and may be repeated. -n is the namespace of manifests that
name none (default "default"). Every command but version takes -o text|json.

Exit codes: 0 nothing wrong; 1 a test failed, a policy is invalid, or lint
found something; 2 bad usage or unreadable input.
`

// Env is what a command reads and writes.
type Env struct {
	Stdin          io.Reader
	Stdout, Stderr io.Writer
	Version        string
	// Sandbox runs "boxectl sandbox" with the arguments after it and returns
	// its exit code (internal/sandboxcli). Only it may reach a cluster.
	Sandbox func(args []string) int
	// Console runs "boxectl console" (internal/console). Like
	// Sandbox, it reaches a cluster on the user's own kubeconfig.
	Console func(args []string) int
}

// Run runs boxectl with args, the command line after the program name, and
// returns its exit code.
func Run(args []string, env Env) int {
	if len(args) == 0 {
		fmt.Fprint(env.Stderr, usage)
		return ExitUsage
	}
	var err error
	switch cmd, rest := args[0], args[1:]; cmd {
	case "test":
		err = runTest(rest, env)
	case "explain":
		err = runExplain(rest, env)
	case "lint":
		err = runLint(rest, env)
	case "sandbox":
		if env.Sandbox == nil {
			fmt.Fprintln(env.Stderr, "boxectl: the sandbox commands are not built in")
			return ExitUsage
		}
		return env.Sandbox(rest)
	case "console":
		if env.Console == nil {
			fmt.Fprintln(env.Stderr, "boxectl: the console is not built in")
			return ExitUsage
		}
		return env.Console(rest)
	case "version":
		fmt.Fprintf(env.Stdout, "%s (EgressPolicy %s, schema revision %d)\n", env.Version, v1alpha1.GroupVersion, v1alpha1.SchemaRevision)
	case "help", "-h", "-help", "--help":
		fmt.Fprint(env.Stdout, usage)
	default:
		fmt.Fprintf(env.Stderr, "boxectl: unknown command %q\n\n%s", cmd, usage)
		return ExitUsage
	}
	var failed errFailed
	switch {
	case err == nil, errors.Is(err, flag.ErrHelp):
		return ExitOK
	case errors.As(err, &failed):
		return ExitFailed
	}
	if !errors.Is(err, errFlags) {
		fmt.Fprintf(env.Stderr, "boxectl: %v\n", err)
	}
	return ExitUsage
}

// errFailed is returned by a command that ran and reported a failure.
type errFailed struct{}

func (errFailed) Error() string { return "failed" }

var errFlags = errors.New("bad flags")

type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error {
	*s = append(*s, v)
	return nil
}

// common holds the flags every command takes.
type common struct {
	fs        *flag.FlagSet
	policies  stringList
	namespace string
	output    string
	// install is the ingress domain and audience decisions assume.
	install policy.Install
}

func newFlags(env Env, name, synopsis, help string, define func(*flag.FlagSet)) *common {
	c := &common{fs: flag.NewFlagSet("boxectl "+name, flag.ContinueOnError)}
	c.fs.SetOutput(env.Stderr)
	c.fs.Usage = func() {
		fmt.Fprintf(env.Stderr, "Usage: boxectl %s %s\n\n%s\n\nFlags:\n", name, synopsis, help)
		c.fs.PrintDefaults()
	}
	c.fs.Var(&c.policies, "f", "Policy `file`, directory, or - for stdin; repeatable.")
	c.fs.StringVar(&c.namespace, "n", "", "`Namespace` of manifests that name none (default \"default\").")
	c.fs.StringVar(&c.output, "o", "text", "Output `format`: text or json.")
	c.install = policy.DefaultInstall()
	c.fs.StringVar(&c.install.IngressDomain, "ingress-domain", policy.DefaultIngressDomain, "The install's ingress `domain` (settings.ingressDomain): sandboxToken rules must name hosts in it, and \"*\" matches none of its names.")
	c.fs.StringVar(&c.install.IngressAudience, "ingress-audience", policy.DefaultIngressAudience, "The install's ingress `audience` (settings.ingressAudience), the only audience a sandboxToken rule may use.")
	if define != nil {
		define(c.fs)
	}
	return c
}

// parse parses args, letting flags and positional arguments mix.
func (c *common) parse(args []string) ([]string, error) {
	var positional []string
	for {
		if err := c.fs.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil, err
			}
			return nil, errFlags
		}
		if c.fs.NArg() == 0 {
			break
		}
		positional = append(positional, c.fs.Arg(0))
		args = c.fs.Args()[1:]
	}
	if c.output != "text" && c.output != "json" {
		return nil, fmt.Errorf("-o %q: the output format is text or json", c.output)
	}
	if err := c.install.Validate(); err != nil {
		return nil, fmt.Errorf("--ingress-domain, --ingress-audience: %w", err)
	}
	if c.namespace != "" {
		if errs := validation.IsDNS1123Label(c.namespace); len(errs) > 0 {
			return nil, fmt.Errorf("-n %q: %s", c.namespace, strings.Join(errs, "; "))
		}
	}
	return positional, nil
}

func (c *common) json() bool { return c.output == "json" }

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}

// loaded is a policy set, with the policies a cluster would not apply.
type loaded struct {
	set *policyfile.Set
	// invalid lists the EgressPolicies the API server or the compiler would
	// refuse, ingressInvalid the IngressPolicies the API server or the
	// Ingress Gateway would. Commands that report decisions refuse to while
	// the list of their kind is not empty: a decision against a set no
	// cluster can hold explains nothing.
	invalid, ingressInvalid []lint.Finding
	// egressRead and ingressRead count the policies of each kind read,
	// the schema sentinels included.
	egressRead, ingressRead int
	// install is the ingress domain and audience decisions assume.
	install policy.Install
}

// load reads the EgressPolicies and IngressPolicies in paths. The schema
// sentinels are dropped, as the gateways drop them: they are not policies,
// so they are neither linted nor decided from, and a directory of install
// manifests lints clean.
func load(paths []string, stdin io.Reader, namespace string, install policy.Install) (*loaded, error) {
	set, err := policyfile.Load(paths, stdin, namespace)
	if err != nil {
		return nil, err
	}
	egressRead, ingressRead := len(set.Documents), len(set.Ingress)
	docs := set.Documents[:0]
	for _, d := range set.Documents {
		if policyschema.IsSentinel(d.Policy.Namespace, d.Policy.Name) {
			set.Skipped++
			continue
		}
		docs = append(docs, d)
	}
	set.Documents = docs
	ingress := set.Ingress[:0]
	for _, d := range set.Ingress {
		if policyschema.Ingress.IsSentinel(d.Policy.Namespace, d.Policy.Name) {
			set.Skipped++
			continue
		}
		ingress = append(ingress, d)
	}
	set.Ingress = ingress
	invalid, _ := lint.ValidateInstall(set, install)
	ingressInvalid, _ := lint.ValidateIngress(set)
	return &loaded{set: set, invalid: invalid, ingressInvalid: ingressInvalid, install: install, egressRead: egressRead, ingressRead: ingressRead}, nil
}

// loadEgress is load for a command that decides EgressPolicies: paths must
// hold at least one.
func loadEgress(paths []string, stdin io.Reader, namespace string, install policy.Install) (*loaded, error) {
	l, err := load(paths, stdin, namespace, install)
	if err == nil && l.egressRead == 0 {
		err = fmt.Errorf("no %s found in %s", policyfile.Kind, strings.Join(paths, ", "))
	}
	return l, err
}

// loadIngress is load for a command that decides IngressPolicies: paths
// must hold at least one.
func loadIngress(paths []string, stdin io.Reader, namespace string) (*loaded, error) {
	l, err := load(paths, stdin, namespace, policy.DefaultInstall())
	if err == nil && l.ingressRead == 0 {
		err = fmt.Errorf("no %s found in %s", policyfile.IngressKind, strings.Join(paths, ", "))
	}
	return l, err
}

// sandbox is a Sandbox as policy selection sees it.
type sandbox struct {
	Namespace string            `json:"namespace"`
	Labels    map[string]string `json:"labels"`
}

func (s sandbox) String() string { return s.Namespace + " " + lint.FormatLabels(s.Labels) }

// compile is the effective policy of sb, from policy.Select and
// policy.Compile. With asEnforce, every Audit policy is first switched to
// Enforce.
func (l *loaded) compile(sb sandbox, asEnforce bool) (*policy.Policy, []*v1alpha1.EgressPolicy) {
	all := l.set.Policies()
	if asEnforce {
		for i, p := range all {
			all[i] = lint.AsEnforce(p)
		}
	}
	selected, _ := policy.Select(all, sb.Namespace, sb.Labels)
	return policy.CompileInstall(l.install, selected, nil), selected
}

func parseLabels(s string) (map[string]string, error) {
	if strings.TrimSpace(s) == "" {
		return map[string]string{}, nil
	}
	m, err := labels.ConvertSelectorToLabelsMap(s)
	if err != nil {
		return nil, fmt.Errorf("labels %q: %w", s, err)
	}
	if _, err := labels.ValidatedSelectorFromSet(m); err != nil {
		return nil, fmt.Errorf("labels %q: %w", s, err)
	}
	return m, nil
}

// request is one thing to decide: an HTTP request (DecideRequest), or a TLS
// connection by server name (Decide).
type request struct {
	// Conn is set for "TLS host[:port]".
	Conn   bool
	Method string
	Path   string
	Input  policy.Input
	// Text is the request as written.
	Text string
}

// parseRequest reads "<METHOD> <URL>" or "TLS <host>[:<port>]". A URL is
// split into host, dialed port and :path and nothing more: no decoding,
// cleaning or lowercasing, because the policy's handling of an odd host or
// path is what is under test. The port in the URL is the port the Guest
// dials; http defaults to 80 and https to 443.
func parseRequest(method, target string) (request, error) {
	text := method + " " + target
	if method == "" || strings.ContainsAny(method, " \t") {
		return request{}, fmt.Errorf("method %q is not an HTTP method", method)
	}
	if method == "TLS" {
		host, port, err := splitHostPort(target, 443)
		if err != nil {
			return request{}, err
		}
		return request{Conn: true, Input: policy.Input{Leg: policy.LegTLS, Host: host, Port: port}, Text: text}, nil
	}
	scheme, rest, ok := strings.Cut(target, "://")
	var leg policy.Leg
	var def uint16
	switch {
	case ok && scheme == "http":
		leg, def = policy.LegCleartext, 80
	case ok && scheme == "https":
		leg, def = policy.LegTLS, 443
	default:
		return request{}, fmt.Errorf("URL %q does not start with http:// or https://", target)
	}
	rest, _, _ = strings.Cut(rest, "#")
	authority, path := rest, "/"
	if i := strings.IndexAny(rest, "/?"); i >= 0 {
		authority, path = rest[:i], rest[i:]
		if path[0] == '?' {
			path = "/" + path
		}
	}
	host, port, err := splitHostPort(authority, def)
	if err != nil {
		return request{}, fmt.Errorf("URL %q: %w", target, err)
	}
	return request{Method: method, Path: path, Input: policy.Input{Leg: leg, Host: host, Port: port}, Text: text}, nil
}

func splitHostPort(authority string, def uint16) (string, uint16, error) {
	if authority == "" {
		return "", 0, errors.New("no host")
	}
	host, portText, err := net.SplitHostPort(authority)
	if err != nil {
		// No port.
		return authority, def, nil
	}
	n, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || n == 0 {
		return "", 0, fmt.Errorf("port %q is not a port number", portText)
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return host, uint16(n), nil
}

// Outcomes, as test files and reports name them.
const (
	outcomeAllow = "allow"
	outcomeDeny  = "deny"
	// outcomeAudit: allowed only because the rules deciding it are in
	// Audit; Enforce would deny it (Decision.WouldDeny).
	outcomeAudit = "audit"
)

// decision is a policy.Decision as reports print it.
type decision struct {
	Decision string `json:"decision"`
	Verdict  string `json:"verdict"`
	Reason   string `json:"reason"`
	// Policy is namespace/name of the deciding rule's policy; Rule its
	// index in spec.rules; Host the host pattern that decided.
	Policy   string `json:"policy,omitempty"`
	Rule     *int   `json:"rule,omitempty"`
	Host     string `json:"hostPattern,omitempty"`
	Template string `json:"template,omitempty"`
	Mode     string `json:"mode,omitempty"`
	// Credential is the secret reference the gateway would inject, on an
	// allowed request only, or empty.
	Credential string `json:"credential,omitempty"`
}

func decide(p *policy.Policy, r request) (decision, policy.Decision) {
	var d policy.Decision
	if r.Conn {
		d = p.Decide(r.Input)
	} else {
		d = p.DecideRequest(policy.Request{Input: r.Input, Method: r.Method, Path: r.Path})
	}
	out := decision{Decision: outcomeDeny, Verdict: d.Verdict.String(), Reason: string(d.Reason), Template: d.Pattern}
	switch {
	case d.WouldDeny:
		out.Decision = outcomeAudit
	case d.Verdict != policy.Deny:
		out.Decision = outcomeAllow
	}
	if d.Rule != nil {
		i := d.Rule.Index
		out.Policy, out.Rule, out.Host = d.Rule.Policy.String(), &i, d.Rule.Host
		out.Mode = string(v1alpha1.EnforcementModeEnforce)
		if d.Audit {
			out.Mode = string(v1alpha1.EnforcementModeAudit)
		}
	}
	out.Credential = credentialOf(d)
	return out, d
}

func (d decision) String() string {
	var parts []string
	if d.Verdict != "" {
		parts = append(parts, "verdict "+d.Verdict)
	}
	parts = append(parts, "reason "+d.Reason)
	if d.Policy != "" {
		parts = append(parts, fmt.Sprintf("rule %s rules[%d] %s", d.Policy, *d.Rule, d.Host))
	}
	if d.Mode != "" {
		parts = append(parts, "mode "+d.Mode)
	}
	if d.Template != "" {
		parts = append(parts, "template "+d.Template)
	}
	if d.Credential != "" {
		parts = append(parts, "credential "+d.Credential)
	}
	return d.Decision + " (" + strings.Join(parts, ", ") + ")"
}

func printInvalid(w io.Writer, invalid []lint.Finding) {
	for _, f := range invalid {
		fmt.Fprintln(w, f)
	}
}
