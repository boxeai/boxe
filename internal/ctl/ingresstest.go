package ctl

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/validation"
	utilyaml "k8s.io/apimachinery/pkg/util/yaml"
	"sigs.k8s.io/yaml"

	"github.com/samueltorres/boxe/api/v1alpha1"
	"github.com/samueltorres/boxe/internal/ingresspolicy"
	"github.com/samueltorres/boxe/internal/lint"
)

// ingressGroup is one group of IngressPolicy cases: the Sandbox being
// called and the calls that must be allowed and denied.
type ingressGroup struct {
	Name   string               `json:"name,omitempty"`
	Target ingressTarget        `json:"target"`
	Allow  []ingressExpectation `json:"allow,omitempty"`
	Deny   []ingressExpectation `json:"deny,omitempty"`
}

type ingressTarget struct {
	Namespace string            `json:"namespace,omitempty"`
	Name      string            `json:"name"`
	Labels    map[string]string `json:"labels"`
	// Creator is the username stamped on the Sandbox at admission.
	Creator string `json:"creator,omitempty"`
}

// ingressExpectation is one call: the port and exactly one Caller, and
// optionally why it must be decided as it is.
type ingressExpectation struct {
	Port    int            `json:"port"`
	Person  *ingressPerson `json:"person,omitempty"`
	Service string         `json:"service,omitempty"`
	Sandbox *ingressCaller `json:"sandbox,omitempty"`
	Reason  string         `json:"reason,omitempty"`
	// Policy is namespace/name, or name alone for the target's namespace.
	Policy string `json:"policy,omitempty"`
	Rule   *int   `json:"rule,omitempty"`
	From   *int   `json:"from,omitempty"`
}

type ingressPerson struct {
	Username      string   `json:"username,omitempty"`
	Email         string   `json:"email,omitempty"`
	EmailVerified bool     `json:"emailVerified,omitempty"`
	Groups        []string `json:"groups,omitempty"`
}

type ingressCaller struct {
	Namespace string            `json:"namespace,omitempty"`
	Name      string            `json:"name"`
	Labels    map[string]string `json:"labels,omitempty"`
}

type ingressCase struct {
	id, group  string
	in         ingresspolicy.Input
	text       string
	target     sandbox
	want       string
	exp        ingressExpectation
	wantPolicy string
	targetNS   string
}

// testTrustDomain is the trust domain of the SPIFFE IDs test cases make up
// for calling Sandboxes. Decisions do not depend on it.
const testTrustDomain = "boxe.local"

func parseIngressGroups(groups []ingressGroup, defNS string) ([]ingressCase, error) {
	var cases []ingressCase
	for g, group := range groups {
		at := fmt.Sprintf("ingress[%d]", g)
		t := group.Target
		ns := t.Namespace
		if ns == "" {
			ns = defNS
		}
		if errs := validation.IsDNS1123Label(ns); len(errs) > 0 {
			return nil, fmt.Errorf("%s.target: namespace %q: %s", at, ns, strings.Join(errs, "; "))
		}
		if t.Name == "" {
			return nil, fmt.Errorf("%s.target: name is required", at)
		}
		if t.Labels == nil {
			return nil, fmt.Errorf("%s.target: labels is required (write labels: {} for a Sandbox with none)", at)
		}
		target := ingresspolicy.Target{Namespace: ns, Name: t.Name, UID: "test-" + t.Name, Labels: t.Labels, Creator: t.Creator}
		before := len(cases)
		for _, list := range []struct {
			outcome string
			items   []ingressExpectation
		}{{outcomeAllow, group.Allow}, {outcomeDeny, group.Deny}} {
			for i, e := range list.items {
				where := fmt.Sprintf("%s.%s[%d]", at, list.outcome, i)
				if e.Port < 1 || e.Port > 65535 {
					return nil, fmt.Errorf("%s: port %d: want 1 to 65535", where, e.Port)
				}
				caller, text, err := e.caller(ns)
				if err != nil {
					return nil, fmt.Errorf("%s: %w", where, err)
				}
				if e.Reason != "" && list.outcome == outcomeAllow && e.Reason != string(ingresspolicy.ReasonAllowed) {
					return nil, fmt.Errorf("%s: reason %q on an allow", where, e.Reason)
				}
				wantPolicy := e.Policy
				if wantPolicy != "" && !strings.Contains(wantPolicy, "/") {
					wantPolicy = ns + "/" + wantPolicy
				}
				cases = append(cases, ingressCase{
					id: where, group: group.Name, target: sandbox{Namespace: ns, Labels: t.Labels}, targetNS: ns,
					in:   ingresspolicy.Input{Target: target, Port: uint16(e.Port), Caller: caller},
					text: fmt.Sprintf("%s:%d from %s", t.Name, e.Port, text), want: list.outcome, exp: e, wantPolicy: wantPolicy,
				})
			}
		}
		if len(cases) == before {
			return nil, fmt.Errorf("%s: no cases: the group needs allow or deny", at)
		}
	}
	return cases, nil
}

func (e ingressExpectation) caller(targetNS string) (ingresspolicy.Caller, string, error) {
	n := 0
	var c ingresspolicy.Caller
	var text string
	if p := e.Person; p != nil {
		n++
		sub := p.Username
		if sub == "" {
			sub = p.Email
		}
		if sub == "" {
			return c, "", errors.New("person: give username or email")
		}
		c.Person = &ingresspolicy.Person{Issuer: "https://oidc.test", Subject: sub, Username: p.Username,
			Email: p.Email, EmailVerified: p.EmailVerified, Groups: p.Groups}
		text = "person " + sub
	}
	if e.Service != "" {
		n++
		c.Service = &ingresspolicy.Service{SPIFFEID: e.Service}
		text = "service " + e.Service
	}
	if s := e.Sandbox; s != nil {
		n++
		ns := s.Namespace
		if ns == "" {
			ns = targetNS
		}
		if s.Name == "" {
			return c, "", errors.New("sandbox: name is required")
		}
		c.Sandbox = &ingresspolicy.SandboxCaller{
			SPIFFEID:  fmt.Sprintf("spiffe://%s/ns/%s/sandbox/%s", testTrustDomain, ns, s.Name),
			Namespace: ns, SandboxName: s.Name, SandboxUID: "test-" + s.Name, PodUID: "test-pod-" + s.Name, Labels: s.Labels,
		}
		text = "sandbox " + ns + "/" + s.Name
	}
	if n != 1 {
		return c, "", errors.New("give exactly one caller: person, service or sandbox")
	}
	return c, text, nil
}

// ingressSet is the IngressPolicies a test file decides with, and those a
// cluster would not apply as written.
type ingressSet struct {
	policies []*v1alpha1.IngressPolicy
	invalid  []lint.Finding
}

// loadIngress reads the IngressPolicies in paths: a named file must hold
// only IngressPolicies; under a directory other documents are skipped. A
// policy with a field the API does not define, or that ingresspolicy.Validate
// refuses, is reported as invalid, as the controller marks it.
func loadIngress(paths []string, stdin io.Reader, namespace string) (*ingressSet, error) {
	set := &ingressSet{}
	seen := map[string]string{}
	add := func(file string, data []byte, lenient bool) error {
		before := len(set.policies) + len(set.invalid)
		docs := utilyaml.NewYAMLReader(bufio.NewReader(bytes.NewReader(data)))
		for index := 1; ; index++ {
			doc, err := docs.Read()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return fmt.Errorf("%s: %w", file, err)
			}
			raw, err := yaml.YAMLToJSONStrict(doc)
			if err != nil {
				if lenient {
					continue
				}
				return fmt.Errorf("%s: document %d: %w", file, index, err)
			}
			var head struct {
				APIVersion string `json:"apiVersion"`
				Kind       string `json:"kind"`
			}
			if err := json.Unmarshal(raw, &head); err != nil || (head.APIVersion == "" && head.Kind == "") {
				if lenient || string(bytes.TrimSpace(raw)) == "null" {
					continue
				}
				return fmt.Errorf("%s: document %d: not an object", file, index)
			}
			gv, _ := schema.ParseGroupVersion(head.APIVersion)
			if gv.Group != v1alpha1.GroupVersion.Group || head.Kind != "IngressPolicy" {
				if lenient {
					continue
				}
				return fmt.Errorf("%s: document %d: apiVersion %q, kind %q is not an IngressPolicy", file, index, head.APIVersion, head.Kind)
			}
			var p v1alpha1.IngressPolicy
			dec := json.NewDecoder(bytes.NewReader(raw))
			dec.DisallowUnknownFields()
			decodeErr := dec.Decode(&p)
			if p.Namespace == "" {
				p.Namespace = namespace
			}
			ref := p.Namespace + "/" + p.Name
			finding := func(c lint.Check, msg string) lint.Finding {
				return lint.Finding{Code: c.Code, Name: c.Name, Severity: c.Severity, Policy: ref, File: file, Document: index, Message: msg}
			}
			switch {
			case gv.Version != v1alpha1.GroupVersion.Version:
				return fmt.Errorf("%s: document %d: apiVersion %q is not a version boxectl knows (%s)", file, index, head.APIVersion, v1alpha1.GroupVersion)
			case decodeErr != nil:
				set.invalid = append(set.invalid, finding(lint.Schema, decodeErr.Error()))
				continue
			case p.Name == "":
				set.invalid = append(set.invalid, finding(lint.Schema, "metadata.name is required"))
				continue
			}
			if prior, dup := seen[ref]; dup {
				return fmt.Errorf("policy %s is defined in both %s and %s", ref, prior, file)
			}
			seen[ref] = file
			if err := ingresspolicy.Validate(&p); err != nil {
				set.invalid = append(set.invalid, finding(lint.Compile, err.Error()))
				continue
			}
			set.policies = append(set.policies, &p)
		}
		if !lenient && len(set.policies)+len(set.invalid) == before {
			return fmt.Errorf("%s: no IngressPolicy found", file)
		}
		return nil
	}
	for _, path := range paths {
		if path == "-" {
			data, err := io.ReadAll(stdin)
			if err != nil {
				return nil, err
			}
			if err := add("<stdin>", data, false); err != nil {
				return nil, err
			}
			continue
		}
		info, err := os.Stat(path)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() {
			data, err := os.ReadFile(path)
			if err != nil {
				return nil, err
			}
			if err := add(path, data, false); err != nil {
				return nil, err
			}
			continue
		}
		err = filepath.WalkDir(path, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			switch filepath.Ext(p) {
			case ".yaml", ".yml", ".json":
			default:
				return nil
			}
			data, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			return add(p, data, true)
		})
		if err != nil {
			return nil, err
		}
	}
	if len(set.policies)+len(set.invalid) == 0 {
		return nil, fmt.Errorf("no IngressPolicy found in %s", strings.Join(paths, ", "))
	}
	return set, nil
}

// runIngressCases decides each case with set's policies.
func runIngressCases(set *ingressSet, cases []ingressCase) []caseReport {
	out := []caseReport{}
	for _, tc := range cases {
		in := tc.in
		in.Policies = set.policies
		d := ingresspolicy.Decide(in)
		got := decision{Decision: outcomeDeny, Reason: string(d.Reason)}
		gotFrom := ""
		if d.Allowed {
			got.Decision = outcomeAllow
		}
		if d.Rule != nil {
			got.Policy = d.Rule.Policy.String()
			r := d.Rule.Rule
			got.Rule = &r
			got.Host = fmt.Sprintf("from[%d].%s", d.Rule.From, d.Rule.Kind)
			gotFrom = fmt.Sprint(d.Rule.From)
		}
		want := decision{Decision: tc.want, Reason: tc.exp.Reason, Policy: tc.wantPolicy, Rule: tc.exp.Rule}
		cr := caseReport{ID: tc.id, Group: tc.group, Sandbox: tc.target, Request: tc.text, Want: want, Got: got}
		wantFrom := ""
		if tc.exp.From != nil {
			wantFrom = fmt.Sprint(*tc.exp.From)
		}
		for _, f := range []struct{ name, want, got string }{
			{"decision", tc.want, got.Decision},
			{"reason", tc.exp.Reason, got.Reason},
			{"policy", tc.wantPolicy, got.Policy},
			{"rule", intText(tc.exp.Rule), intText(got.Rule)},
			{"from", wantFrom, gotFrom},
		} {
			if f.want != "" && f.want != f.got {
				cr.Mismatches = append(cr.Mismatches, fmt.Sprintf("want %s %s, got %s", f.name, f.want, orNone(f.got)))
			}
		}
		cr.Passed = len(cr.Mismatches) == 0
		out = append(out, cr)
	}
	return out
}
