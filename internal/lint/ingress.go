package lint

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/boxeai/boxe/api/v1alpha1"
	"github.com/boxeai/boxe/internal/ingresspolicy"
	"github.com/boxeai/boxe/internal/policy"
	"github.com/boxeai/boxe/internal/policyfile"
)

// The IngressPolicy checks. Schema, Compile, ExplicitNull and
// SelectsNothing apply to IngressPolicies too. IngressPolicy rules only
// allow and are unioned, so there are no conflicts, no shadowing by a more
// specific rule and no modes: what can go wrong is an entry that admits
// nobody, or nobody another entry does not already admit.
var (
	SandboxesSelectNothing = Check{"BX401", "sandboxes-selects-nothing", Warning,
		"An IngressPolicy from entry's sandboxes selector can match no label set: it admits no Sandbox."}
	EntryAddsNothing = Check{"BX402", "entry-adds-nothing", Warning,
		"An IngressPolicy from entry admits, on a port, only Callers another entry already admits there for every Sandbox its policy selects: removing it changes no decision."}
	EmailCase = Check{"BX403", "email-case", Info,
		"An IngressPolicy emails entry has upper-case letters: emails compare byte for byte, so it matches only a login that presents the address in exactly that case."}
)

func (l *linter) addIngress(c Check, d *policyfile.IngressDocument, field, format string, args ...any) {
	l.put(Finding{
		Code: c.Code, Name: c.Name, Severity: c.Severity, Kind: policyfile.IngressKind,
		Policy: d.Ref().String(), File: d.File, Document: d.Index, Field: field,
		Message: fmt.Sprintf(format, args...), order: l.ingressOrder[d.Ref()],
	})
}

// ValidateIngress reports the IngressPolicies of set that a cluster would
// refuse (Schema) or the Ingress Gateway refuses (Compile, from
// ingresspolicy.Validate), and returns the usable ones.
func ValidateIngress(set *policyfile.Set) ([]Finding, []*policyfile.IngressDocument) {
	l := newLinter(set, policy.DefaultInstall())
	ok := l.validateIngress()
	return l.sorted(), ok
}

func (l *linter) validateIngress() []*policyfile.IngressDocument {
	var ok []*policyfile.IngressDocument
	for _, d := range l.set.Ingress {
		if len(d.Invalid) > 0 {
			for _, e := range d.Invalid {
				l.addIngress(Schema, d, e.Field, "%s", e.Message)
			}
			continue
		}
		if err := ingresspolicy.Validate(d.Policy); err != nil {
			l.addIngress(Compile, d, "", "%v; the Ingress Gateway refuses the policy: it allows nothing, and a call to a Sandbox it may select that no other policy allows is denied as PolicyInvalid", err)
			continue
		}
		ok = append(ok, d)
	}
	return ok
}

// ingress runs every IngressPolicy check.
func (l *linter) ingress() {
	docs := l.validateIngress()
	for _, d := range docs {
		l.ingressNulls(d)
		if !selectsSome(&d.Policy.Spec.SandboxSelector) {
			l.addIngress(SelectsNothing, d, "spec.sandboxSelector", "selects no Sandbox: no label set satisfies every requirement of this selector, so the policy has no effect")
		}
		for ri, rule := range d.Policy.Spec.Rules {
			for fi, from := range rule.From {
				field := fmt.Sprintf("spec.rules[%d].from[%d]", ri, fi)
				if from.Sandboxes != nil && !selectsSome(from.Sandboxes) {
					l.addIngress(SandboxesSelectNothing, d, field+".sandboxes", "admits no Sandbox: no label set satisfies every requirement of this selector")
				}
				for ei, e := range from.Emails {
					if strings.ContainsFunc(string(e), unicode.IsUpper) {
						l.addIngress(EmailCase, d, fmt.Sprintf("%s.emails[%d]", field, ei), "%q matches only a login whose verified email is exactly %q; %q, as most logins present it, does not match", e, e, strings.ToLower(string(e)))
					}
				}
			}
		}
	}
	l.entriesAddNothing(docs)
}

var (
	nullSandboxSelector = regexp.MustCompile(`^spec\.rules\[\d+\]\.from\[\d+\]\.sandboxes\.(matchLabels|matchExpressions)$`)
)

func (l *linter) ingressNulls(d *policyfile.IngressDocument) {
	for _, f := range d.Nulls {
		switch {
		case f == "spec.sandboxSelector.matchLabels" || f == "spec.sandboxSelector.matchExpressions":
			l.addIngress(ExplicitNull, d, f, "an explicit null is dropped and reads as no constraint: the selector then selects more Sandboxes than this field suggests, possibly every Sandbox in the namespace; remove the key, or write the labels meant")
		case nullSandboxSelector.MatchString(f):
			l.addIngress(ExplicitNull, d, f, "an explicit null is dropped and reads as no constraint: the entry then admits more calling Sandboxes than this field suggests, possibly every Sandbox in the namespace; remove the key, or write the labels meant")
		default:
			l.addIngress(ExplicitNull.withSeverity(Warning), d, f, "an explicit null is dropped by the API server and reads as the field omitted; remove the key")
		}
	}
}

// selectsSome reports whether some label set satisfies s.
func selectsSome(s *v1alpha1.SandboxLabelSelector) bool {
	ls := s.AsLabelSelector()
	_, ok, err := Overlap(ls, ls)
	return ok || err != nil // a selector that does not parse is Compile's
}

// ingressEntry is one from entry on one port.
type ingressEntry struct {
	d        *policyfile.IngressDocument
	rule, at int
	port     v1alpha1.Port
	from     v1alpha1.CallerSelector
}

func (e ingressEntry) String() string {
	return fmt.Sprintf("%s rules[%d].from[%d]", e.d.Ref(), e.rule, e.at)
}

// entriesAddNothing reports each from entry that another entry covers on a
// port: one of the same kind admitting every Caller it admits, in a policy
// that selects every Sandbox its policy selects. Of two entries that cover
// each other, the later one is reported.
func (l *linter) entriesAddNothing(docs []*policyfile.IngressDocument) {
	var ents []ingressEntry
	for _, d := range docs {
		for ri, rule := range d.Policy.Spec.Rules {
			for _, port := range rule.Ports {
				for fi, from := range rule.From {
					ents = append(ents, ingressEntry{d, ri, fi, port, from})
				}
			}
		}
	}
	type key struct {
		d        *policyfile.IngressDocument
		rule, at int
	}
	covered := map[key]map[string][]string{} // entry -> coverer -> ports
	var order []key
	for i, e := range ents {
		for j, f := range ents {
			if i == j || e.port != f.port || e.d.Policy.Namespace != f.d.Policy.Namespace {
				continue
			}
			if e.d == f.d && e.rule == f.rule && e.at == f.at {
				continue
			}
			if !selectorCovers(&f.d.Policy.Spec.SandboxSelector, &e.d.Policy.Spec.SandboxSelector) || !entryCovers(f.from, e.from) {
				continue
			}
			if selectorCovers(&e.d.Policy.Spec.SandboxSelector, &f.d.Policy.Spec.SandboxSelector) && entryCovers(e.from, f.from) && !l.ingressBefore(f, e) {
				continue // they cover each other: the later one is reported
			}
			k := key{e.d, e.rule, e.at}
			if covered[k] == nil {
				covered[k] = map[string][]string{}
				order = append(order, k)
			}
			by := f.String()
			if p := fmt.Sprint(e.port); !slices.Contains(covered[k][by], p) {
				covered[k][by] = append(covered[k][by], p)
			}
		}
	}
	for _, k := range order {
		bys := make([]string, 0, len(covered[k]))
		for by := range covered[k] {
			bys = append(bys, by)
		}
		slices.Sort(bys)
		for _, by := range bys {
			ports := covered[k][by]
			what := "port " + ports[0]
			if len(ports) > 1 {
				what = "ports " + strings.Join(ports, ", ")
			}
			where := "for every Sandbox this policy selects"
			if strings.HasPrefix(by, k.d.Ref().String()+" rules[") {
				where = "in this policy"
			}
			l.addIngress(EntryAddsNothing, k.d, fmt.Sprintf("spec.rules[%d].from[%d]", k.rule, k.at),
				"adds nothing on %s: %s already admits every Caller this entry admits there, %s; removing this entry changes no decision", what, by, where)
		}
	}
}

// ingressBefore reports whether entry a comes before b in the order the
// gateway reports deciding entries: policy name, rule, from index.
func (l *linter) ingressBefore(a, b ingressEntry) bool {
	if a.d != b.d {
		return a.d.Policy.Name < b.d.Policy.Name
	}
	if a.rule != b.rule {
		return a.rule < b.rule
	}
	return a.at < b.at
}

// entryCovers reports whether from entry f admits every Caller e admits.
// Entries of different kinds admit different Callers, or cannot be
// compared, so they never cover each other.
func entryCovers(f, e v1alpha1.CallerSelector) bool {
	switch {
	case e.Creator != nil:
		return f.Creator != nil
	case e.Groups != nil:
		return f.Groups != nil && subset(e.Groups, f.Groups)
	case e.Emails != nil:
		return f.Emails != nil && subset(e.Emails, f.Emails)
	case e.SPIFFEIDs != nil:
		return f.SPIFFEIDs != nil && subset(e.SPIFFEIDs, f.SPIFFEIDs)
	case e.Sandboxes != nil:
		return f.Sandboxes != nil && selectorCovers(f.Sandboxes, e.Sandboxes)
	}
	return false
}

func subset[T comparable](a, b []T) bool {
	for _, x := range a {
		if !slices.Contains(b, x) {
			return false
		}
	}
	return true
}

// selectorCovers reports whether f selects every label set e selects. It
// answers yes only when every requirement of f is also one of e, which is
// enough but not necessary: lint stays silent rather than guess.
func selectorCovers(f, e *v1alpha1.SandboxLabelSelector) bool {
	fr, err1 := requirements(f)
	er, err2 := requirements(e)
	if err1 != nil || err2 != nil {
		return false
	}
	return subset(fr, er)
}

func requirements(s *v1alpha1.SandboxLabelSelector) ([]string, error) {
	sel, err := metav1.LabelSelectorAsSelector(s.AsLabelSelector())
	if err != nil {
		return nil, err
	}
	reqs, _ := sel.Requirements()
	out := make([]string, len(reqs))
	for i, r := range reqs {
		out[i] = r.String()
	}
	return out, nil
}
