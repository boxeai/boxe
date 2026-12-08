package ctl

import (
	"errors"
	"fmt"
	"strings"

	"k8s.io/apimachinery/pkg/util/validation"

	"github.com/boxeai/boxe/api/v1alpha1"
	"github.com/boxeai/boxe/internal/ingresspolicy"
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

// runIngressCases decides each case with set's policies.
func runIngressCases(policies []*v1alpha1.IngressPolicy, cases []ingressCase) []caseReport {
	out := []caseReport{}
	for _, tc := range cases {
		in := tc.in
		in.Policies = policies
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
