// Copyright (c) 2026 Samuel Torres
// SPDX-License-Identifier: MIT
//
// Derived from ate-gress (https://github.com/ate-tooling/ate-gress),
// internal/lint/lint.go at v0.1.1 (Severity, Check, Finding and the
// shape of Run), with boxe's own checks: conflicts found by label-selector
// overlap, the most-specific-pattern slot rule, Audit shadowing and
// switching and credential effects.

// Package lint finds mistakes in a set of EgressPolicy and IngressPolicy
// manifests that show without a request: what the API server or the
// gateways would refuse, conflicts between policies that can select one
// Sandbox, rules and from entries that add nothing, and Audit rules that do
// not do what they appear to.
//
// Every judgement about what a set of EgressPolicies decides is asked of
// internal/policy (Compile, Rejections, ShadowedAudit, Slots); lint only
// chooses which policies to compile together, from the policies' selectors
// and namespaces. An IngressPolicy's validity is asked of
// internal/ingresspolicy (Validate); its rules only allow, so the checks on
// them are about entries that admit nobody or nobody new (ingress.go).
package lint

import (
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/boxeai/boxe/api/v1alpha1"
	"github.com/boxeai/boxe/internal/policy"
	"github.com/boxeai/boxe/internal/policyfile"
)

// Severity ranks a finding.
type Severity string

const (
	// Error is a policy a cluster would refuse or reject, or one whose
	// effect is the opposite of what it says.
	Error Severity = "error"
	// Warning is a policy that provably does less, or more, than it reads.
	Warning Severity = "warning"
	// Info is worth a look and may well be intended.
	Info Severity = "info"
)

// Rank orders severities, Error highest.
func (s Severity) Rank() int {
	switch s {
	case Error:
		return 3
	case Warning:
		return 2
	case Info:
		return 1
	}
	return 0
}

// Check identifies a kind of finding. Codes and names are stable.
type Check struct {
	Code     string
	Name     string
	Severity Severity
	Summary  string
}

var (
	Schema = Check{"BX001", "schema", Error,
		"The API server would refuse the policy: it fails the CRD's schema, its CEL rules, or names a field the CRD does not have."}
	Compile = Check{"BX002", "compile", Error,
		"The gateway rejects the policy as Invalid: it allows nothing. An EgressPolicy keeps denying its hosts; an IngressPolicy makes calls to the Sandboxes it may select deny as PolicyInvalid."}
	Conflict = Check{"BX003", "conflict", Error,
		"Two rules that can apply to one Sandbox name a host and port with different verdicts or credentials, in any mode: both policies are rejected for that Sandbox and deny their hosts."}
	ExplicitNull = Check{"BX004", "explicit-null", Error,
		"An explicit null under spec is dropped by the API server and reads as omitted: on routes, paths or a selector's matchLabels or matchExpressions (sandboxSelector, or an IngressPolicy's sandboxes) that allows more (an error); elsewhere a warning."}
	SelectsNothing = Check{"BX005", "selects-nothing", Warning,
		"The policy's sandboxSelector can match no label set (for example a=b with a NotIn [b]): it selects no Sandbox. Its own rules are still checked."}
	AuditSwitch = Check{"BX101", "audit-switch-changes", Error,
		"An Audit rule has no effect: an Enforce rule decides its host and port instead, and switching the policy to Enforce changes those decisions."}
	AuditInert = Check{"BX102", "audit-shadowed", Warning,
		"An Audit rule has no effect on some or all of its names: an Enforce rule decides them instead."}
	AuditWildcard = Check{"BX103", "audit-wildcard", Warning,
		"An Audit rule names \"*\" or a wildcard host: every request to those names is forwarded, without any route allowing it."}
	AuditNoWouldDeny = Check{"BX104", "audit-never-would-deny", Info,
		"An Audit rule can never produce a would-deny: it is tlsPassthrough, or its routes are omitted, so Audit changes nothing about it."}
	SpecificShadows = Check{"BX201", "shadowed-by-specific", Warning,
		"A wildcard rule does not apply to a name a more specific pattern names on the same leg and port: there, that pattern's rules decide alone."}
	RoutesAddNothing = Check{"BX202", "routes-add-nothing", Warning,
		"A rule's routes add nothing: another rule naming the same pattern, leg and port has routes omitted and allows every request."}
	EmptyRoutes = Check{"BX203", "empty-routes", Warning,
		"routes: [] allows no request: the host is still Inspected and each request gets 403. An error on \"*\" or a wildcard host in Enforce, which Inspects every matching name; in Audit that is the discovery recipe, reported as audit-wildcard."}
	CleartextCredential = Check{"BX301", "cleartext-credential", Warning,
		"A credential is on an http rule: the gateway sends the real secret to the upstream without TLS."}
	CredentialSecretGrant = Check{"BX302", "credential-secret-grant", Info,
		"The Secret a k8s.boxe.dev URI names is served only if the k8s provider's namespace policy lets the Sandbox's namespace read its namespace; that cannot be checked offline."}
	CredentialHeader = Check{"BX304", "credential-header", Error,
		"A credential's header name or prefix fails the compiler's checks: not an HTTP token, Host or a header of the gateway's own, or a prefix with a control character."}
	CredentialMismatch = Check{"BX305", "credential-mismatch", Error,
		"One rule has a credential and another none, on one host pattern, leg and port of policies that can select one Sandbox: both are rejected for it."}
	CredentialUnused = Check{"BX303", "credential-unused", Warning,
		"A credential is on a rule that allows no request (routes: []): it is never injected."}
	CredentialEveryPath = Check{"BX306", "credential-every-path", Warning,
		"A credential is on a rule whose routes are omitted or have a ** path: the credential is sent on every path, and any endpoint that reflects request headers shows it to the Guest. TRACE and CONNECT never get it."}
	CredentialURI = Check{"BX307", "credential-uri", Error,
		"A credential URI names a bundled provider (k8s.boxe.dev, aws.boxe.dev) with a path it refuses, or an RPC it does not serve: every request the rule allows gets 403."}
	CredentialProvider = Check{"BX308", "credential-provider", Info,
		"A credential URI names a provider other than the bundled ones, which the install setting credentialProviders must select by that name; not checkable offline."}
)

// Checks lists every check, in code order.
var Checks = []Check{
	Schema, Compile, Conflict, ExplicitNull, SelectsNothing,
	AuditSwitch, AuditInert, AuditWildcard, AuditNoWouldDeny,
	SpecificShadows, RoutesAddNothing, EmptyRoutes,
	CleartextCredential, CredentialSecretGrant, CredentialUnused, CredentialHeader, CredentialMismatch, CredentialEveryPath,
	CredentialURI, CredentialProvider,
	SandboxesSelectNothing, EntryAddsNothing, EmailCase,
}

// Finding is one thing lint found.
type Finding struct {
	Code     string   `json:"code"`
	Name     string   `json:"name"`
	Severity Severity `json:"severity"`
	// Kind is EgressPolicy or IngressPolicy; Policy the policy, as
	// namespace/name; File the file it was read from, Document its YAML
	// document in that file, from 1; Field the path of the field.
	Kind     string `json:"kind"`
	Policy   string `json:"policy"`
	File     string `json:"file"`
	Document int    `json:"document"`
	Field    string `json:"field,omitempty"`
	Message  string `json:"message"`

	order int
}

func (f Finding) String() string {
	where := f.File
	if f.Document > 1 {
		where = fmt.Sprintf("%s#%d", f.File, f.Document)
	}
	if f.Policy != "" {
		where += ": " + f.Policy
		if f.Kind == policyfile.IngressKind {
			where += " (" + f.Kind + ")"
		}
	}
	if f.Field != "" {
		where += ": " + f.Field
	}
	return fmt.Sprintf("%s: %s %s (%s): %s", where, f.Severity, f.Code, f.Name, f.Message)
}

type linter struct {
	set      *policyfile.Set
	install  policy.Install
	findings []Finding
	seen     map[string]bool
	order    map[policy.PolicyRef]int
	// ingressOrder places IngressPolicy findings after every
	// EgressPolicy's.
	ingressOrder map[policy.PolicyRef]int
}

func (l *linter) add(c Check, d *policyfile.Document, field, format string, args ...any) {
	l.put(Finding{
		Code: c.Code, Name: c.Name, Severity: c.Severity, Kind: policyfile.Kind,
		Policy: d.Ref().String(), File: d.File, Document: d.Index, Field: field,
		Message: fmt.Sprintf(format, args...), order: l.order[d.Ref()],
	})
}

func (l *linter) put(f Finding) {
	key := f.Code + "\x00" + f.Kind + "\x00" + f.Policy + "\x00" + f.Field + "\x00" + f.Message
	if l.seen[key] {
		return
	}
	l.seen[key] = true
	l.findings = append(l.findings, f)
}

// Validate reports the EgressPolicies of set that a cluster would refuse
// (Schema) or the compiler rejects alone (Compile), and returns the
// documents that are usable: those with neither. ValidateIngress does the
// same for the IngressPolicies.
func Validate(set *policyfile.Set) ([]Finding, []*policyfile.Document) {
	return ValidateInstall(set, policy.DefaultInstall())
}

// ValidateInstall is Validate for install's ingress domain and audience.
func ValidateInstall(set *policyfile.Set, install policy.Install) ([]Finding, []*policyfile.Document) {
	l := newLinter(set, install)
	ok := l.validate()
	return l.sorted(), ok
}

func newLinter(set *policyfile.Set, install policy.Install) *linter {
	l := &linter{set: set, install: install.OrDefault(), seen: map[string]bool{}, order: map[policy.PolicyRef]int{}, ingressOrder: map[policy.PolicyRef]int{}}
	for i, d := range set.Documents {
		if _, dup := l.order[d.Ref()]; !dup {
			l.order[d.Ref()] = i
		}
	}
	for i, d := range set.Ingress {
		if _, dup := l.ingressOrder[d.Ref()]; !dup {
			l.ingressOrder[d.Ref()] = len(set.Documents) + i
		}
	}
	return l
}

func (l *linter) validate() []*policyfile.Document {
	var ok []*policyfile.Document
	for _, d := range l.set.Documents {
		l.headerChecks(d)
		if len(d.Invalid) > 0 {
			for _, e := range d.Invalid {
				l.add(Schema, d, e.Field, "%s", e.Message)
			}
			continue
		}
		valid := true
		for _, r := range policy.CompileInstall(l.install, []*v1alpha1.EgressPolicy{d.Policy}, nil).Rejections() {
			if r.Reason == v1alpha1.ReasonInvalid {
				l.add(Compile, d, "", "%s", r.Message)
				valid = false
			}
		}
		if _, err := selectorOf(d); err != nil {
			l.add(Compile, d, "spec.sandboxSelector", "%v; the policy selects no Sandbox", err)
			valid = false
		}
		if valid {
			ok = append(ok, d)
		}
	}
	return ok
}

// Run runs every check over set, on its EgressPolicies and its
// IngressPolicies.
func Run(set *policyfile.Set) []Finding {
	return RunInstall(set, policy.DefaultInstall())
}

// RunInstall is Run for install's ingress domain and audience.
func RunInstall(set *policyfile.Set, install policy.Install) []Finding {
	l := newLinter(set, install)
	docs := l.validate()
	for _, d := range docs {
		l.nulls(d)
		l.rules(d)
	}
	// Every pair of usable policies that can select one Sandbox, and each
	// policy with itself, is compiled together.
	for i, a := range docs {
		for _, b := range docs[i:] {
			if a.Policy.Namespace != b.Policy.Namespace {
				continue
			}
			witness, overlap, err := Overlap(&a.Policy.Spec.SandboxSelector, &b.Policy.Spec.SandboxSelector)
			if err != nil {
				l.add(Compile, a, "spec.sandboxSelector", "%v", err)
				continue
			}
			switch {
			case overlap:
				l.pair(a, b, witness, "")
			case a == b:
				// Say so, and still check the policy
				// against itself, as a cluster compiles it for any
				// Sandbox it would select after an edit.
				l.add(SelectsNothing, a, "spec.sandboxSelector", "selects no Sandbox: no label set satisfies every requirement of this selector, so the policy has no effect")
				l.pair(a, a, nil, "a Sandbox it would select (none can)")
			}
		}
	}
	l.ingress()
	return l.sorted()
}

func (l *linter) sorted() []Finding {
	slices.SortStableFunc(l.findings, func(a, b Finding) int {
		return cmp.Or(cmp.Compare(a.order, b.order), cmp.Compare(-Severity(a.Severity).Rank(), -Severity(b.Severity).Rank()),
			cmp.Compare(a.Field, b.Field), cmp.Compare(a.Code, b.Code))
	})
	return l.findings
}

var (
	nullRoutes = regexp.MustCompile(`^spec\.rules\[\d+\]\.https?\.routes$`)
	nullPaths  = regexp.MustCompile(`^spec\.rules\[\d+\]\.https?\.routes\[\d+\]\.paths$`)
)

func (l *linter) nulls(d *policyfile.Document) {
	for _, f := range d.Nulls {
		switch {
		case nullRoutes.MatchString(f):
			l.add(ExplicitNull, d, f, "routes: null reads as routes omitted, which allows any request; remove the key to mean that, or write routes: [] to allow no request")
		case nullPaths.MatchString(f):
			l.add(ExplicitNull, d, f, "paths: null reads as paths omitted, which allows any path for the route's methods; remove the key to mean that")
		case f == "spec.sandboxSelector.matchLabels" || f == "spec.sandboxSelector.matchExpressions":
			l.add(ExplicitNull, d, f, "an explicit null is dropped and reads as no constraint: the selector then selects more Sandboxes than this field suggests, possibly every Sandbox in the namespace; remove the key, or write the labels meant")
		default:
			l.add(ExplicitNull.withSeverity(Warning), d, f, "an explicit null is dropped by the API server and reads as the field omitted; remove the key")
		}
	}
}

// rules runs the checks that need one rule only.
func (l *linter) rules(d *policyfile.Document) {
	audit := d.Policy.Spec.EnforcementMode == v1alpha1.EnforcementModeAudit
	for i, r := range ruleInfos(d.Policy) {
		field := fmt.Sprintf("spec.rules[%d].%s", i, r.kind)
		wild := ""
		for _, h := range r.hosts {
			if h.IsAny() {
				wild = h.String()
				break
			}
			if _, ok := h.WildcardParent(); ok && wild == "" {
				wild = h.String()
			}
		}
		emptyRoutes := r.kind != policy.KindTLSPassthrough && r.routes != nil && len(r.routes) == 0
		if audit && wild != "" && emptyRoutes {
			// The documented host-discovery recipe (architecture section
			// 5): one warning, not an error.
			l.add(AuditWildcard, d, field+".hosts", "host-discovery recipe: Audit rule on %q with routes: []: every request to a matching name that no Enforce rule decides is forwarded and recorded as would-deny, an open door for the Sandboxes this policy selects; it does not show pinned-TLS clients or passthrough traffic. Remove it once the hosts are known", wild)
		} else if emptyRoutes {
			if wild != "" {
				l.add(EmptyRoutes.withSeverity(Error), d, field+".routes",
					"routes: [] on %q allows no request, yet every name it matches is Inspected and resolved: the Guest can open TLS to any such name and learn it exists%s",
					wild, auditNote(audit))
			} else {
				l.add(EmptyRoutes, d, field+".routes", "routes: [] allows no request: %s is still Inspected and each request gets 403 route_not_matched%s",
					hostList(r.hosts), auditNote(audit))
			}
		}
		if audit {
			if wild != "" && !emptyRoutes {
				l.add(AuditWildcard, d, field+".hosts", "Audit rule on %q: every request to a matching name that no Enforce rule decides is forwarded and recorded as would-deny, an open door for the Sandboxes this policy selects", wild)
			}
			switch {
			case r.kind == policy.KindTLSPassthrough:
				l.add(AuditNoWouldDeny, d, field, "tlsPassthrough is never inspected, so this rule never produces a would-deny: Audit forwards nothing that Enforce would deny")
			case r.routes == nil:
				l.add(AuditNoWouldDeny, d, field, "routes omitted allows every request, so this rule never produces a would-deny: Audit forwards nothing that Enforce would deny")
			}
		}
		l.credential(d, i, r)
	}
}

func auditNote(audit bool) string {
	if audit {
		return "; in Audit each such request is forwarded as a would-deny"
	}
	return ""
}

func (c Check) withSeverity(s Severity) Check {
	c.Severity = s
	return c
}

// pair runs the checks that need two policies that select a common Sandbox
// (labelled witness); a and b may be the same policy.
func (l *linter) pair(a, b *policyfile.Document, witness map[string]string, sandbox string) {
	compiled := policy.CompileInstall(l.install, []*v1alpha1.EgressPolicy{a.Policy, b.Policy}, nil)
	switch {
	case sandbox != "":
	case len(witness) == 0:
		sandbox = "every Sandbox in " + a.Policy.Namespace
	default:
		sandbox = "Sandboxes in " + a.Policy.Namespace + " labelled " + FormatLabels(witness)
	}
	conflicted := false
	for _, rej := range compiled.Rejections() {
		if rej.Reason != v1alpha1.ReasonConflict {
			continue
		}
		for _, c := range rej.Conflicts {
			if !involves(c.Rules, a.Ref()) || !involves(c.Rules, b.Ref()) {
				continue // a conflict of one policy alone, reported with itself
			}
			conflicted = true
			d := l.set.Document(rej.Policy)
			other := b.Ref()
			if rej.Policy == b.Ref() {
				other = a.Ref()
			}
			with := "with itself"
			if other != rej.Policy {
				with = "with " + other.String()
			}
			if c.Credentials && l.credentialMismatch(d, c, sandbox) {
				continue
			}
			l.add(Conflict, d, "", "conflicts %s for %s: %s; both are rejected for those Sandboxes and deny the hosts they name", with, sandbox, c)
		}
	}
	if conflicted {
		return // the other pair checks would describe a policy set that is rejected anyway
	}
	l.slotChecks(a, b, sandbox)
	aAudit := a.Policy.Spec.EnforcementMode == v1alpha1.EnforcementModeAudit
	bAudit := b.Policy.Spec.EnforcementMode == v1alpha1.EnforcementModeAudit
	switch {
	case aAudit && !bAudit:
		l.auditShadow(a, b, compiled, sandbox)
	case bAudit && !aAudit:
		l.auditShadow(b, a, compiled, sandbox)
	}
}

func involves(rules []policy.RuleRef, p policy.PolicyRef) bool {
	return slices.ContainsFunc(rules, func(r policy.RuleRef) bool { return r.Policy == p })
}

// auditShadow reports the rules of the Audit policy a that the Enforce
// policy e decides instead (policy.ShadowedAudit), and what switching a to
// Enforce would change.
func (l *linter) auditShadow(a, e *policyfile.Document, compiled *policy.Policy, sandbox string) {
	switched := policy.CompileInstall(l.install, []*v1alpha1.EgressPolicy{AsEnforce(a.Policy), e.Policy}, nil)
	for _, s := range compiled.ShadowedAudit() {
		if s.Rule.Policy != a.Ref() || s.By.Policy != e.Ref() || s.Rejected {
			continue
		}
		field := fmt.Sprintf("spec.rules[%d].%s", s.Rule.Index, s.Rule.Kind)
		if s.Only != "" {
			l.add(AuditInert, a, field, "for %s:%d this Audit rule has no effect: Enforce rule %s decides it for %s; switching to Enforce leaves that unchanged, the more specific Enforce pattern still decides",
				s.Only, s.Rule.Port, s.By, sandbox)
			continue
		}
		pattern, err := policy.ParseHostPattern(s.Rule.Host)
		if err != nil {
			continue // the compiler accepted it, so it parses
		}
		leg := policy.LegTLS
		if s.Rule.Kind == policy.KindHTTP {
			leg = policy.LegCleartext
		}
		change := policy.Compare(compiled, switched, pattern, leg, s.Rule.Port)
		if change.Same() {
			l.add(AuditInert, a, field, "no effect in Audit; switching to Enforce changes nothing for %s:%d: verdict, routes and credential are the same before and after. Enforce rule %s decides it for %s",
				s.Rule.Host, s.Rule.Port, s.By, sandbox)
			continue
		}
		detail := "for " + strings.Join(change.Names, ", ")
		for _, rej := range switched.Rejections() {
			if rej.Policy == a.Ref() || rej.Policy == e.Ref() {
				detail += "; the switched set rejects " + rej.Policy.String() + ": " + rej.Message
				break
			}
		}
		l.add(AuditSwitch, a, field, "no effect in Audit; switching to Enforce changes decisions for %s:%d: it %s (%s). Enforce rule %s decides it now, for %s",
			s.Rule.Host, s.Rule.Port, change, detail, s.By, sandbox)
	}
}

// AsEnforce returns p in Enforce mode: the policy as it would be after
// switching an Audit policy to Enforce.
func AsEnforce(p *v1alpha1.EgressPolicy) *v1alpha1.EgressPolicy {
	if p.Spec.EnforcementMode != v1alpha1.EnforcementModeAudit {
		return p
	}
	c := p.DeepCopy()
	c.Spec.EnforcementMode = v1alpha1.EnforcementModeEnforce
	return c
}

// slotChecks finds, within one mode, the rules of a and b that the
// most-specific-pattern rule makes add nothing on some names.
func (l *linter) slotChecks(a, b *policyfile.Document, sandbox string) {
	type ent struct {
		d    *policyfile.Document
		idx  int
		r    ruleInfo
		host policy.HostPattern
		port uint16
	}
	var ents []ent
	docs := []*policyfile.Document{a}
	if a != b {
		docs = append(docs, b)
	}
	for _, d := range docs {
		for i, r := range ruleInfos(d.Policy) {
			for _, h := range r.hosts {
				for _, port := range r.ports {
					ents = append(ents, ent{d, i, r, h, port})
				}
			}
		}
	}
	mode := func(d *policyfile.Document) bool {
		return d.Policy.Spec.EnforcementMode == v1alpha1.EnforcementModeAudit
	}
	ref := func(e ent) string {
		return fmt.Sprintf("%s rules[%d].%s %s:%d", e.d.Ref(), e.idx, e.r.kind, e.host, e.port)
	}
	where := ""
	if a != b {
		where = " for " + sandbox
	}
	for _, w := range ents {
		for _, s := range ents {
			if mode(w.d) != mode(s.d) || w.r.leg != s.r.leg || w.port != s.port {
				continue
			}
			if a != b && w.d == s.d {
				continue // one policy alone: reported when it is paired with itself
			}
			field := fmt.Sprintf("spec.rules[%d].%s", w.idx, w.r.kind)
			if s.host == w.host {
				if w.d == s.d && w.idx == s.idx {
					continue
				}
				if w.r.kind != policy.KindTLSPassthrough && len(w.r.routes) > 0 && s.r.kind == w.r.kind && s.r.routes == nil {
					l.add(RoutesAddNothing, w.d, field+".routes", "on %s:%d these routes add nothing%s: %s has routes omitted and allows every request there",
						w.host, w.port, where, ref(s))
				}
				continue
			}
			if !moreSpecific(s.host, w.host) {
				continue
			}
			what := "its routes add nothing there"
			switch {
			case w.r.kind == policy.KindTLSPassthrough:
				what = "its passthrough does not apply there"
			case w.r.routes == nil:
				what = "its allowing every request does not apply there"
			}
			l.add(SpecificShadows, w.d, field+".hosts", "%s is not decided by %s:%d%s: %s names the more specific pattern and decides alone; %s",
				s.host, w.host, w.port, where, ref(s), what)
		}
	}
}

// moreSpecific reports whether every name s matches is matched by w and s is
// a more specific pattern: an exact name under "*.name" or "*", or a
// wildcard under "*".
func moreSpecific(s, w policy.HostPattern) bool {
	if w.IsAny() {
		return !s.IsAny()
	}
	parent, ok := w.WildcardParent()
	if !ok {
		return false
	}
	name, ok := s.ExactName()
	if !ok {
		return false
	}
	_, after, found := strings.Cut(name, ".")
	return found && after == parent
}

func hostList(hs []policy.HostPattern) string {
	out := make([]string, len(hs))
	for i, h := range hs {
		out[i] = h.String()
	}
	return strings.Join(out, ", ")
}

// credentialMismatch reports conflict c as a credential mismatch when some of its rules
// have a credential and others none, and says so.
func (l *linter) credentialMismatch(d *policyfile.Document, c policy.Conflict, sandbox string) bool {
	var with, without []policy.RuleRef
	for _, r := range c.Rules {
		doc := l.set.Document(r.Policy)
		if doc == nil || r.Index >= len(doc.Policy.Spec.Rules) {
			return false
		}
		if ruleInfos(doc.Policy)[r.Index].cred != nil {
			with = append(with, r)
		} else {
			without = append(without, r)
		}
	}
	if len(with) == 0 || len(without) == 0 {
		return false
	}
	short := func(r policy.RuleRef) string { return fmt.Sprintf("%s rules[%d].%s", r.Policy, r.Index, r.Kind) }
	l.add(CredentialMismatch, d, "", "%s:%d for %s: credential on rule %s, none on rule %s; both policies are rejected for those Sandboxes and deny the hosts they name. Fix: put the same credential on rule %s as well, or exclude those Sandboxes from the selector of %s with a NotIn expression",
		c.Host, c.Port, sandbox, short(with[0]), short(without[0]), short(without[0]), without[0].Policy)
	return true
}
