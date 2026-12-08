package ctl

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/boxeai/boxe/api/v1alpha1"
	"github.com/boxeai/boxe/internal/ingresspolicy"
	"github.com/boxeai/boxe/internal/lint"
)

// ingressFlags are the explain flags that describe a call to a Sandbox:
// the target's creator and exactly one Caller.
type ingressFlags struct {
	creator         string
	person, email   string
	emailUnverified bool
	groups          string
	service         string
	sandbox         string
	sandboxLabels   string
}

func (f *ingressFlags) define(fs *flag.FlagSet) {
	fs.StringVar(&f.creator, "creator", "", "INGRESS: the `username` stamped on the called Sandbox as its creator.")
	fs.StringVar(&f.person, "person", "", "INGRESS: the Caller is a person with this Kubernetes `username`.")
	fs.StringVar(&f.email, "email", "", "INGRESS: the person's verified email `address`.")
	fs.BoolVar(&f.emailUnverified, "email-unverified", false, "INGRESS: the login does not mark the person's email verified.")
	fs.StringVar(&f.groups, "groups", "", "INGRESS: the person's `groups`, as g1,g2.")
	fs.StringVar(&f.service, "service", "", "INGRESS: the Caller is a service with this SPIFFE `ID`.")
	fs.StringVar(&f.sandbox, "sandbox", "", "INGRESS: the Caller is the Sandbox `[namespace/]name` (default namespace: the called Sandbox's).")
	fs.StringVar(&f.sandboxLabels, "sandbox-labels", "", "INGRESS: the calling Sandbox's `labels`, as k=v,k2=v2.")
}

func (f *ingressFlags) set() bool {
	return f.creator != "" || f.person != "" || f.email != "" || f.emailUnverified || f.groups != "" ||
		f.service != "" || f.sandbox != "" || f.sandboxLabels != ""
}

// expectation turns the Caller flags into a test-file call, so explain and
// test build Callers alike.
func (f *ingressFlags) expectation(port int) (ingressExpectation, error) {
	e := ingressExpectation{Port: port, Service: f.service}
	if f.person != "" || f.email != "" || f.groups != "" || f.emailUnverified {
		e.Person = &ingressPerson{Username: f.person, Email: f.email, EmailVerified: f.email != "" && !f.emailUnverified}
		if f.groups != "" {
			e.Person.Groups = strings.Split(f.groups, ",")
		}
	}
	if f.sandbox == "" && f.sandboxLabels != "" {
		return e, errors.New("--sandbox-labels needs --sandbox")
	}
	if f.sandbox != "" {
		ns, name, ok := strings.Cut(f.sandbox, "/")
		if !ok {
			ns, name = "", f.sandbox
		}
		lbls, err := parseLabels(f.sandboxLabels)
		if err != nil {
			return e, fmt.Errorf("--sandbox-labels: %w", err)
		}
		e.Sandbox = &ingressCaller{Namespace: ns, Name: name, Labels: lbls}
	}
	return e, nil
}

type ingressExplanation struct {
	Call       string  `json:"call"`
	Sandbox    sandbox `json:"sandbox"`
	Creator    string  `json:"creator,omitempty"`
	Port       uint16  `json:"port"`
	CallerKind string  `json:"callerKind"`
	Decision   string  `json:"decision"`
	Reason     string  `json:"reason"`
	ReasonText string  `json:"reasonText"`
	// Policy, Rule and From name the deciding from entry; RuleRef is it
	// in full.
	Policy   string               `json:"policy,omitempty"`
	Rule     *int                 `json:"rule,omitempty"`
	From     *int                 `json:"from,omitempty"`
	RuleRef  string               `json:"ruleRef,omitempty"`
	Selected []string             `json:"selected"`
	Entries  []ingressEntryReport `json:"entries"`
	Notes    []string             `json:"notes"`
}

// ingressEntryReport is one from entry the gateway weighed: of a selecting
// policy, in a rule naming the port.
type ingressEntryReport struct {
	Entry   string `json:"entry"`
	Matched bool   `json:"matched"`
	Why     string `json:"why,omitempty"`
}

var ingressReasonText = map[ingresspolicy.Reason]string{
	ingresspolicy.ReasonAllowed:        "a rule names the port and one of its from entries matches the Caller",
	ingresspolicy.ReasonNoPolicy:       "no IngressPolicy selects the Sandbox, so nobody can reach it",
	ingresspolicy.ReasonNoMatchingRule: "IngressPolicies select the Sandbox, but no rule names the port with a from entry matching the Caller",
	ingresspolicy.ReasonPolicyInvalid:  "no rule allows it, and an invalid policy may select the Sandbox",
	ingresspolicy.ReasonInvalidInput:   "the call cannot be decided: the Caller is not well formed, such as a --service that is not a SPIFFE ID",
}

// runExplainIngress explains a call to port of the Sandbox in ns with
// labels lbls, from the Caller the flags describe.
func runExplainIngress(c *common, env Env, f *ingressFlags, ns string, lbls map[string]string, portText string, stdin []byte) error {
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 {
		return fmt.Errorf("explain: INGRESS %q: want a port, 1 to 65535", portText)
	}
	e, err := f.expectation(int(port))
	if err != nil {
		return fmt.Errorf("explain: %w", err)
	}
	caller, text, err := e.caller(ns)
	if err != nil {
		return fmt.Errorf("explain: %w (--person, --email or --groups; --service; --sandbox)", err)
	}
	l, err := loadIngress(c.policies, bytesReader(stdin), ns)
	if err != nil {
		return err
	}
	if len(l.ingressInvalid) > 0 {
		fmt.Fprintln(env.Stderr, "a cluster would not apply these policies as written:")
		printInvalid(env.Stderr, l.ingressInvalid)
		return errFailed{}
	}
	in := ingresspolicy.Input{
		Policies: l.set.IngressPolicies(),
		Target:   ingresspolicy.Target{Namespace: ns, Name: "sandbox", Labels: lbls, Creator: f.creator},
		Port:     uint16(port),
		Caller:   caller,
	}
	ex := explainIngress(in, text)
	if c.json() {
		return writeJSON(env.Stdout, ex)
	}
	printIngressExplanation(env.Stdout, ex)
	return nil
}

func explainIngress(in ingresspolicy.Input, callerText string) ingressExplanation {
	d, weighed := ingresspolicy.Considered(in)
	ex := ingressExplanation{
		Call: fmt.Sprintf("%s on port %d", callerText, in.Port), Sandbox: sandbox{Namespace: in.Target.Namespace, Labels: in.Target.Labels},
		Creator: in.Target.Creator, Port: in.Port, CallerKind: in.Caller.Kind().String(),
		Decision: outcomeDeny, Reason: string(d.Reason), ReasonText: ingressReasonText[d.Reason],
		Selected: []string{}, Entries: []ingressEntryReport{}, Notes: []string{},
	}
	note := func(format string, args ...any) { ex.Notes = append(ex.Notes, fmt.Sprintf(format, args...)) }
	if d.Allowed {
		ex.Decision = outcomeAllow
	}
	if d.Rule != nil {
		r, fr := d.Rule.Rule, d.Rule.From
		ex.Policy, ex.Rule, ex.From, ex.RuleRef = d.Rule.Policy.String(), &r, &fr, d.Rule.String()
	}
	byRef := map[string]*v1alpha1.IngressPolicy{}
	selected, _ := ingresspolicy.Select(in.Policies, in.Target.Namespace, in.Target.Labels)
	for _, p := range selected {
		ref := p.Namespace + "/" + p.Name
		byRef[ref] = p
		ex.Selected = append(ex.Selected, ref)
	}
	slices.Sort(ex.Selected)
	for _, m := range weighed {
		r := ingressEntryReport{Entry: fmt.Sprintf("%s rules[%d].from[%d].%s", m.Rule.Policy, m.Rule.Rule, m.Rule.From, m.Rule.Kind), Matched: m.Matched}
		if !m.Matched {
			if p := byRef[m.Rule.Policy.String()]; p != nil {
				r.Why = whyNot(p.Spec.Rules[m.Rule.Rule].From[m.Rule.From], in)
			}
		}
		ex.Entries = append(ex.Entries, r)
	}

	for _, ign := range ignoredLabels(in.Target.Labels) {
		note("the Sandbox's label %s is ignored: policies select only on labels with the prefix %s", ign, ingresspolicy.SelectionLabelPrefix)
	}
	if s := in.Caller.Sandbox; s != nil {
		for _, ign := range ignoredLabels(s.Labels) {
			note("the calling Sandbox's label %s is ignored: sandboxes entries select only on labels with the prefix %s", ign, ingresspolicy.SelectionLabelPrefix)
		}
	}
	if d.Reason == ingresspolicy.ReasonNoMatchingRule && len(weighed) == 0 {
		var ports []string
		for _, p := range selected {
			for _, rule := range p.Spec.Rules {
				for _, port := range rule.Ports {
					if s := fmt.Sprint(port); !slices.Contains(ports, s) {
						ports = append(ports, s)
					}
				}
			}
		}
		note("no rule of the selected policies names port %d; they name %s", in.Port, strings.Join(ports, ", "))
	}
	if d.Allowed {
		for _, m := range weighed {
			if m.Matched && m.Rule != *d.Rule {
				note("%s also allows it: rules only allow, so any one matching entry is enough", m.Rule)
			}
		}
		note("the Sandbox must also declare port %d (spec.ports), and the Caller reach it at https://%d-<sandbox>.%s.<ingress-domain>/; boxectl cannot check that offline", in.Port, in.Port, in.Target.Namespace)
	}
	return ex
}

// whyNot says why from entry f does not match in's Caller. The engine
// decided that it does not; this only puts the reason in words.
func whyNot(f v1alpha1.CallerSelector, in ingresspolicy.Input) string {
	c := in.Caller
	kind := map[ingresspolicy.CallerKind]string{ingresspolicy.KindPerson: "person", ingresspolicy.KindService: "service", ingresspolicy.KindSandbox: "Sandbox"}[c.Kind()]
	switch {
	case f.Creator != nil:
		switch {
		case c.Person == nil:
			return "creator matches people only; the Caller is a " + kind
		case in.Target.Creator == "":
			return "no creator is stamped on the Sandbox (--creator), so creator matches nobody"
		case c.Person.Username == "":
			return "the person has no username, so creator never matches"
		}
		return fmt.Sprintf("the person's username %q is not the creator %q", c.Person.Username, in.Target.Creator)
	case f.Groups != nil:
		if c.Person == nil {
			return "groups matches people only; the Caller is a " + kind
		}
		return fmt.Sprintf("the person is in none of the groups %s (compared exactly)", joinAny(f.Groups))
	case f.Emails != nil:
		switch {
		case c.Person == nil:
			return "emails matches people only; the Caller is a " + kind
		case c.Person.Email == "":
			return "the person has no email"
		case !c.Person.EmailVerified:
			return "the person's email is not verified, so emails never matches"
		}
		return fmt.Sprintf("%s is not one of %s (compared byte for byte)", c.Person.Email, joinAny(f.Emails))
	case f.SPIFFEIDs != nil:
		switch {
		case c.Sandbox != nil:
			return "spiffeIDs matches services only: a Sandbox is never matched by SPIFFE ID, only by a sandboxes entry"
		case c.Service == nil:
			return "spiffeIDs matches services only; the Caller is a " + kind
		}
		return fmt.Sprintf("%s is not one of %s", c.Service.SPIFFEID, joinAny(f.SPIFFEIDs))
	case f.Sandboxes != nil:
		switch {
		case c.Sandbox == nil:
			return "sandboxes matches Sandboxes only; the Caller is a " + kind
		case c.Sandbox.Namespace != in.Target.Namespace:
			return fmt.Sprintf("the calling Sandbox is in namespace %s: sandboxes matches only Sandboxes in the called Sandbox's namespace, %s", c.Sandbox.Namespace, in.Target.Namespace)
		}
		sel, err := sandboxSelectorString(f.Sandboxes)
		if err != nil {
			return err.Error()
		}
		return fmt.Sprintf("the calling Sandbox's labels %s do not match the selector %s", formatSelectionLabels(c.Sandbox.Labels), sel)
	}
	return ""
}

func joinAny[T ~string](xs []T) string {
	out := make([]string, len(xs))
	for i, x := range xs {
		out[i] = string(x)
	}
	return strings.Join(out, ", ")
}

func ignoredLabels(l map[string]string) []string {
	var out []string
	for k, v := range l {
		if !strings.HasPrefix(k, ingresspolicy.SelectionLabelPrefix) {
			out = append(out, k+"="+v)
		}
	}
	slices.Sort(out)
	return out
}

func formatSelectionLabels(l map[string]string) string {
	kept := map[string]string{}
	for k, v := range l {
		if strings.HasPrefix(k, ingresspolicy.SelectionLabelPrefix) {
			kept[k] = v
		}
	}
	return lint.FormatLabels(kept)
}

func sandboxSelectorString(s *v1alpha1.SandboxLabelSelector) (string, error) {
	sel, err := metav1.LabelSelectorAsSelector(s.AsLabelSelector())
	if err != nil {
		return "", err
	}
	return "{" + sel.String() + "}", nil
}

func printIngressExplanation(out io.Writer, ex ingressExplanation) {
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	row := func(k, v string) {
		if v != "" {
			fmt.Fprintf(w, "%s\t%s\n", k, v)
		}
	}
	row("call", ex.Call)
	sb := ex.Sandbox.String()
	if ex.Creator != "" {
		sb += ", creator " + ex.Creator
	}
	row("sandbox", sb)
	row("decision", ex.Decision)
	row("reason", fmt.Sprintf("%s: %s", ex.Reason, ex.ReasonText))
	row("rule", ex.RuleRef)
	sel := strings.Join(ex.Selected, ", ")
	if sel == "" {
		sel = "none"
	}
	row("selected", sel)
	_ = w.Flush()
	if len(ex.Entries) > 0 {
		fmt.Fprintf(out, "\nFrom entries on port %d:\n", ex.Port)
		for _, e := range ex.Entries {
			if e.Matched {
				fmt.Fprintf(out, "  %s: matches\n", e.Entry)
				continue
			}
			fmt.Fprintf(out, "  %s: no match: %s\n", e.Entry, e.Why)
		}
	}
	if len(ex.Notes) > 0 {
		fmt.Fprintln(out, "\nNotes:")
		for _, n := range ex.Notes {
			fmt.Fprintf(out, "  - %s\n", n)
		}
	}
}
