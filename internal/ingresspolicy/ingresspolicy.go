// Package ingresspolicy decides whether a verified Caller may reach a port of
// a target Sandbox, from the IngressPolicies in the target's namespace. It is
// pure: no I/O, no Kubernetes client, no logging, no clock. The Ingress
// Gateway authenticates the Caller, finds the target and its
// policies, and asks Decide; docs/dev/contracts/ingress-decision.md is the
// contract both sides build against.
//
// Semantics (docs/dev/architecture.md section 10):
//
//   - Default deny. A target no policy selects is reachable by nobody; a
//     selected one only on a port some rule names, by a Caller some from
//     entry of that rule matches.
//   - The Ingress Rules of a target are the union of the rules of every
//     policy in its namespace whose sandboxSelector matches its boxe.dev/
//     labels. Rules only allow, so the union has no conflicts and order does
//     not change the verdict. The deciding rule reported is the first
//     allowing one in (policy name, rule index, from index) order.
//   - creator matches a Person whose Username equals the creator stamped on
//     the target (Target.Creator). Nothing matches when no creator is
//     stamped.
//   - groups matches a Person in any listed group; emails a Person whose
//     verified email is listed. Both compare bytes exactly.
//   - spiffeIDs matches a Service whose SPIFFE ID is listed.
//   - sandboxes matches a Sandbox Caller in the policy's (and so the
//     target's) namespace whose boxe.dev/ labels the selector matches.
//   - A policy that fails Validate allows nothing. When nothing allowed and
//     such a policy may have selected the target, the reason is
//     PolicyInvalid.
//
// Decisions (docs/reference/ingresspolicy.md states them), marked
// DECISION where they are implemented:
//
//   - Each from entry names exactly one kind, and each kind matches exactly
//     one Caller kind: creator, groups and emails match People only,
//     spiffeIDs Services only, sandboxes Sandboxes only. A Sandbox is never
//     matched by SPIFFE ID, so a Sandbox in another namespace can never be
//     allowed.
//   - An empty sandboxSelector or sandboxes selector means every Sandbox in
//     the namespace, as in EgressPolicy and NetworkPolicy.
//   - creator compares the Kubernetes username stamped at admission with
//     the Username the gateway derives for the Person.
//   - An email matches only when the login says it is verified, and is
//     compared byte for byte.
//   - Only labels with the prefix boxe.dev/ are seen, on the target and on a
//     calling Sandbox, whatever the inputs carry.
package ingresspolicy

import (
	"cmp"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"

	"github.com/boxeai/boxe/api/v1alpha1"
	"github.com/boxeai/boxe/internal/spiffeid"
)

// SelectionLabelPrefix is the only label prefix policies select on
// (docs/dev/contracts/sandbox-binding.md, "Selection labels").
const SelectionLabelPrefix = "boxe.dev/"

// Patterns the CRD schema holds; TestCRDPatterns checks they match the
// generated CRD, so the API server and the engine agree.
const (
	crdComponentSPIFFEID = `^spiffe://[a-z0-9._-]+/ns/[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?/sa/[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$`
	crdEmail             = `^[^@\s]+@[^@\s]+$`
	crdSelectorKey       = `^boxe[.]dev/[A-Za-z0-9]([-A-Za-z0-9_.]{0,61}[A-Za-z0-9])?$`
)

var (
	componentSPIFFEIDRE = regexp.MustCompile(crdComponentSPIFFEID)
	emailRE             = regexp.MustCompile(crdEmail)
	selectorKeyRE       = regexp.MustCompile(crdSelectorKey)
)

// Reason says why a Decision came out as it did. The set is fixed; a
// consumer that sees another value treats it as a deny.
type Reason string

const (
	// ReasonAllowed: a rule allowed the Caller on the port.
	ReasonAllowed Reason = "Allowed"
	// ReasonNoPolicy: no IngressPolicy selects the target.
	ReasonNoPolicy Reason = "NoPolicy"
	// ReasonNoMatchingRule: policies select the target, but no rule names
	// the port with a from entry matching the Caller.
	ReasonNoMatchingRule Reason = "NoMatchingRule"
	// ReasonPolicyInvalid: as NoMatchingRule, and a policy that may select
	// the target failed validation, so it allowed nothing.
	ReasonPolicyInvalid Reason = "PolicyInvalid"
	// ReasonInvalidInput: port 0, a target with no namespace or name, or a
	// Caller that is not exactly one well-formed kind.
	ReasonInvalidInput Reason = "InvalidInput"
)

// Reasons lists every Reason.
var Reasons = []Reason{ReasonAllowed, ReasonNoPolicy, ReasonNoMatchingRule, ReasonPolicyInvalid, ReasonInvalidInput}

// CallerKind is the kind of a Caller.
type CallerKind uint8

const (
	// KindInvalid is a Caller with no kind or more than one.
	KindInvalid CallerKind = iota
	KindPerson
	KindService
	KindSandbox
)

func (k CallerKind) String() string {
	switch k {
	case KindPerson:
		return "Person"
	case KindService:
		return "Service"
	case KindSandbox:
		return "Sandbox"
	}
	return "Invalid"
}

// Caller is the verified identity of whoever makes the request. Exactly one
// field is set. Every value in it comes from what the gateway verified
// (OIDC token, client certificate, Sandbox Token plus the live Sandbox),
// never from request headers.
type Caller struct {
	Person  *Person
	Service *Service
	Sandbox *SandboxCaller
}

// Kind returns the Caller's kind, or KindInvalid unless exactly one field is
// set.
func (c Caller) Kind() CallerKind {
	n, k := 0, KindInvalid
	if c.Person != nil {
		n, k = n+1, KindPerson
	}
	if c.Service != nil {
		n, k = n+1, KindService
	}
	if c.Sandbox != nil {
		n, k = n+1, KindSandbox
	}
	if n != 1 {
		return KindInvalid
	}
	return k
}

// Person is a human authenticated by the organisation's OIDC login.
type Person struct {
	// Issuer and Subject are the token's iss and sub. Both required.
	Issuer, Subject string
	// Username is the Kubernetes username the API server gives this Person
	// under the install's authentication config: what creator stamping
	// records. Empty when it cannot be derived; creator then never
	// matches.
	Username string
	// Email and EmailVerified are the token's email and email_verified.
	Email         string
	EmailVerified bool
	// Groups are the token's groups.
	Groups []string
}

// Service is a workload authenticated by mTLS with its component certificate.
type Service struct {
	// SPIFFEID is the certificate's verified URI SAN.
	SPIFFEID string
}

// SandboxCaller is another Sandbox, authenticated by a Sandbox Token whose
// subject the gateway resolved to a live Sandbox.
type SandboxCaller struct {
	// SPIFFEID is the token's sub:
	// spiffe://<td>/ns/<Namespace>/sandbox/<claim> or .../direct/<name>.
	SPIFFEID string
	// Namespace is the calling Sandbox's namespace. It must equal the
	// namespace in SPIFFEID.
	Namespace string
	// SandboxName, SandboxUID and PodUID identify the live calling Sandbox
	// (docs/dev/contracts/sandbox-binding.md). SandboxUID is required, so a
	// Caller can only be built from a Sandbox the gateway found.
	SandboxName, SandboxUID, PodUID string
	// Labels are the calling Sandbox's selection labels. Keys without the
	// boxe.dev/ prefix are ignored.
	Labels map[string]string
}

// Target is the Sandbox being called.
type Target struct {
	// Namespace and Name are the Sandbox's. Both required.
	Namespace, Name string
	// UID is the Sandbox's UID, for the record; it does not affect the
	// decision.
	UID string
	// Labels are the target's selection labels. Keys without the boxe.dev/
	// prefix are ignored.
	Labels map[string]string
	// Creator is the Kubernetes username stamped on the Sandbox at admission,
	// or empty when none is stamped.
	Creator string
}

// Input is everything a decision depends on.
type Input struct {
	// Policies are the IngressPolicies to consider. Policies in other
	// namespaces than the target's, and those whose selector does not match
	// it, are ignored, so passing every policy in the namespace is correct.
	Policies []*v1alpha1.IngressPolicy
	Target   Target
	// Port is the target port named by the request's hostname.
	Port   uint16
	Caller Caller
}

// SelectorKind is the kind of a from entry, spelled as its field in the API.
type SelectorKind string

const (
	SelectorCreator   SelectorKind = "creator"
	SelectorGroups    SelectorKind = "groups"
	SelectorEmails    SelectorKind = "emails"
	SelectorSPIFFEIDs SelectorKind = "spiffeIDs"
	SelectorSandboxes SelectorKind = "sandboxes"
)

// PolicyRef names an IngressPolicy.
type PolicyRef struct {
	Namespace, Name string
}

func (r PolicyRef) String() string { return r.Namespace + "/" + r.Name }

// RuleRef names the from entry that allowed.
type RuleRef struct {
	Policy PolicyRef
	// Rule is the index in spec.rules, From the index in that rule's from.
	Rule, From int
	Kind       SelectorKind
	Port       uint16
}

func (r RuleRef) String() string {
	return fmt.Sprintf("%s rules[%d].from[%d].%s port %d", r.Policy, r.Rule, r.From, r.Kind, r.Port)
}

// Decision is the outcome for one Input. The zero value denies.
type Decision struct {
	Allowed bool
	Reason  Reason
	// Rule is the deciding from entry when Allowed, else nil.
	Rule *RuleRef
}

// Decide decides one Input.
func Decide(in Input) Decision {
	d, _ := evaluate(in, false)
	return d
}

// Match is one from entry Decide weighs: of a valid policy that selects the
// target, in a rule that names the port.
type Match struct {
	Rule RuleRef
	// Matched is whether the entry matches the Caller.
	Matched bool
}

// Considered decides in as Decide does and also returns every from entry it
// weighs, in Decide's order, so the first that matched is the Decision's
// Rule. boxectl explain says why a call is allowed or denied with it. With
// a Caller or target Decide refuses as InvalidInput, the list is empty.
func Considered(in Input) (Decision, []Match) {
	return evaluate(in, true)
}

// evaluate is Decide; with all it goes on past the first allowing entry and
// lists every entry weighed.
func evaluate(in Input, all bool) (Decision, []Match) {
	deny := func(r Reason) Decision { return Decision{Reason: r} }
	if in.Port == 0 || in.Target.Namespace == "" || in.Target.Name == "" {
		return deny(ReasonInvalidInput), nil
	}
	if err := validateCaller(in.Caller); err != nil {
		return deny(ReasonInvalidInput), nil
	}
	targetLabels := selectionLabels(in.Target.Labels)
	var callerLabels labels.Set
	if s := in.Caller.Sandbox; s != nil {
		callerLabels = selectionLabels(s.Labels)
	}

	policies := make([]*v1alpha1.IngressPolicy, 0, len(in.Policies))
	for _, p := range in.Policies {
		if p != nil && p.Namespace == in.Target.Namespace {
			policies = append(policies, p)
		}
	}
	slices.SortStableFunc(policies, func(a, b *v1alpha1.IngressPolicy) int { return cmp.Compare(a.Name, b.Name) })

	var (
		weighed           []Match
		allowed           *RuleRef
		selected, invalid bool
	)
	for _, p := range policies {
		sel, selErr := selector(&p.Spec.SandboxSelector)
		if selErr == nil && !sel.Matches(targetLabels) {
			continue
		}
		if selErr != nil || Validate(p) != nil {
			// The policy may select the target but allows nothing.
			invalid = true
			continue
		}
		selected = true
		for ri, rule := range p.Spec.Rules {
			if !slices.Contains(rule.Ports, v1alpha1.Port(in.Port)) {
				continue
			}
			for fi, from := range rule.From {
				kind, ok := matches(from, p.Namespace, in, callerLabels)
				ref := RuleRef{Policy: PolicyRef{p.Namespace, p.Name}, Rule: ri, From: fi, Kind: kind, Port: in.Port}
				if ok && allowed == nil {
					allowed = &ref
				}
				if all {
					weighed = append(weighed, Match{Rule: ref, Matched: ok})
				} else if allowed != nil {
					return Decision{Allowed: true, Reason: ReasonAllowed, Rule: allowed}, nil
				}
			}
		}
	}
	switch {
	case allowed != nil:
		r := *allowed
		return Decision{Allowed: true, Reason: ReasonAllowed, Rule: &r}, weighed
	case invalid:
		return deny(ReasonPolicyInvalid), weighed
	case selected:
		return deny(ReasonNoMatchingRule), weighed
	}
	return deny(ReasonNoPolicy), weighed
}

// matches reports whether one from entry matches the Caller. The entry has
// been validated, so exactly one field is set.
func matches(from v1alpha1.CallerSelector, policyNamespace string, in Input, callerLabels labels.Set) (SelectorKind, bool) {
	c := in.Caller
	switch {
	case from.Creator != nil:
		// DECISION: creator matches People only, by exact equality of
		// the Kubernetes username stamped on the target with the Person's
		// derived Username. No stamp, or no derivable Username, matches
		// nobody. Options were: Kubernetes username (chosen, it is what
		// admission sees), OIDC iss+sub, or email.
		return SelectorCreator, c.Person != nil && in.Target.Creator != "" && c.Person.Username == in.Target.Creator
	case from.Groups != nil:
		if c.Person == nil {
			return SelectorGroups, false
		}
		for _, g := range from.Groups {
			if slices.Contains(c.Person.Groups, string(g)) {
				return SelectorGroups, true
			}
		}
		return SelectorGroups, false
	case from.Emails != nil:
		// DECISION: an email matches only when the login marks it
		// verified, and compares exactly (no case folding). Options were:
		// require email_verified (chosen), trust the email claim as is.
		if c.Person == nil || !c.Person.EmailVerified || c.Person.Email == "" {
			return SelectorEmails, false
		}
		return SelectorEmails, slices.Contains(from.Emails, v1alpha1.Email(c.Person.Email))
	case from.SPIFFEIDs != nil:
		// DECISION: spiffeIDs matches Services only. A Sandbox Caller's
		// SPIFFE ID is never compared, so Sandboxes are allowed only by the
		// same-namespace sandboxes selector. Options were: Services only
		// (chosen), also Sandbox SPIFFE IDs (would allow cross-namespace
		// Sandboxes by name).
		return SelectorSPIFFEIDs, c.Service != nil && slices.Contains(from.SPIFFEIDs, v1alpha1.ComponentSPIFFEID(c.Service.SPIFFEID))
	case from.Sandboxes != nil:
		if c.Sandbox == nil || c.Sandbox.Namespace != policyNamespace || c.Sandbox.Namespace != in.Target.Namespace {
			return SelectorSandboxes, false
		}
		sel, err := selector(from.Sandboxes)
		return SelectorSandboxes, err == nil && sel.Matches(callerLabels)
	}
	return "", false
}

// Validate checks a policy against everything the CRD schema enforces, for
// a policy that reached the engine without it (an older or bypassed
// schema). A policy that fails allows nothing; the controller reports it as
// Accepted=False with reason v1alpha1.ReasonInvalid and this error as the
// message.
func Validate(p *v1alpha1.IngressPolicy) error {
	if p == nil {
		return errors.New("nil policy")
	}
	if err := validateSelector(&p.Spec.SandboxSelector); err != nil {
		return fmt.Errorf("spec.sandboxSelector: %w", err)
	}
	if len(p.Spec.Rules) == 0 {
		return errors.New("spec.rules: no rules")
	}
	for ri, rule := range p.Spec.Rules {
		if len(rule.Ports) == 0 {
			return fmt.Errorf("spec.rules[%d].ports: no ports", ri)
		}
		for _, port := range rule.Ports {
			if port < 1 || port > 65535 {
				return fmt.Errorf("spec.rules[%d].ports: %d is not a port", ri, port)
			}
		}
		if len(rule.From) == 0 {
			return fmt.Errorf("spec.rules[%d].from: no entries", ri)
		}
		for fi, from := range rule.From {
			if err := validateFrom(from); err != nil {
				return fmt.Errorf("spec.rules[%d].from[%d]: %w", ri, fi, err)
			}
		}
	}
	return nil
}

func validateFrom(f v1alpha1.CallerSelector) error {
	n := 0
	for _, set := range []bool{f.Creator != nil, f.Groups != nil, f.Emails != nil, f.SPIFFEIDs != nil, f.Sandboxes != nil} {
		if set {
			n++
		}
	}
	if n != 1 {
		return fmt.Errorf("%d kinds set, want exactly one", n)
	}
	switch {
	case f.Groups != nil:
		if len(f.Groups) == 0 {
			return errors.New("groups: empty")
		}
		for _, g := range f.Groups {
			if g == "" || len(g) > 256 {
				return fmt.Errorf("groups: invalid group %q", g)
			}
		}
	case f.Emails != nil:
		if len(f.Emails) == 0 {
			return errors.New("emails: empty")
		}
		for _, e := range f.Emails {
			if !validEmail(string(e)) {
				return fmt.Errorf("emails: invalid email %q", e)
			}
		}
	case f.SPIFFEIDs != nil:
		if len(f.SPIFFEIDs) == 0 {
			return errors.New("spiffeIDs: empty")
		}
		for _, id := range f.SPIFFEIDs {
			if !validComponentSPIFFEID(string(id)) {
				return fmt.Errorf("spiffeIDs: invalid component SPIFFE ID %q", id)
			}
		}
	case f.Sandboxes != nil:
		if err := validateSelector(f.Sandboxes); err != nil {
			return fmt.Errorf("sandboxes: %w", err)
		}
	}
	return nil
}

func validEmail(s string) bool {
	return len(s) >= 3 && len(s) <= 254 && emailRE.MatchString(s)
}

func validComponentSPIFFEID(s string) bool {
	if len(s) > 512 || !componentSPIFFEIDRE.MatchString(s) {
		return false
	}
	_, err := spiffeid.Parse(s)
	return err == nil
}

// validateSelector checks the boxe.dev/ restriction and the bounds, then that
// Kubernetes can parse the selector.
func validateSelector(s *v1alpha1.SandboxLabelSelector) error {
	if len(s.MatchLabels) > 16 || len(s.MatchExpressions) > 16 {
		return errors.New("too many requirements")
	}
	for k := range s.MatchLabels {
		if !selectorKeyRE.MatchString(k) {
			return fmt.Errorf("key %q: only labels with the prefix %s may be selected on", k, SelectionLabelPrefix)
		}
	}
	for _, e := range s.MatchExpressions {
		if !selectorKeyRE.MatchString(e.Key) {
			return fmt.Errorf("key %q: only labels with the prefix %s may be selected on", e.Key, SelectionLabelPrefix)
		}
		if len(e.Values) > 16 {
			return fmt.Errorf("key %q: too many values", e.Key)
		}
	}
	_, err := selector(s)
	return err
}

func selector(s *v1alpha1.SandboxLabelSelector) (labels.Selector, error) {
	sel, err := metav1.LabelSelectorAsSelector(s.AsLabelSelector())
	if err != nil {
		return nil, err
	}
	for k := range s.MatchLabels {
		if !strings.HasPrefix(k, SelectionLabelPrefix) {
			return nil, fmt.Errorf("key %q lacks the prefix %s", k, SelectionLabelPrefix)
		}
	}
	for _, e := range s.MatchExpressions {
		if !strings.HasPrefix(e.Key, SelectionLabelPrefix) {
			return nil, fmt.Errorf("key %q lacks the prefix %s", e.Key, SelectionLabelPrefix)
		}
	}
	return sel, nil
}

// selectionLabels keeps the labels with the boxe.dev/ prefix.
func selectionLabels(in map[string]string) labels.Set {
	out := labels.Set{}
	for k, v := range in {
		if strings.HasPrefix(k, SelectionLabelPrefix) {
			out[k] = v
		}
	}
	return out
}

func validateCaller(c Caller) error {
	switch c.Kind() {
	case KindPerson:
		if c.Person.Issuer == "" || c.Person.Subject == "" {
			return errors.New("person: issuer and subject required")
		}
	case KindService:
		if _, err := spiffeid.Parse(c.Service.SPIFFEID); err != nil {
			return fmt.Errorf("service: %w", err)
		}
	case KindSandbox:
		s := c.Sandbox
		id, err := spiffeid.Parse(s.SPIFFEID)
		if err != nil {
			return fmt.Errorf("sandbox: %w", err)
		}
		if s.Namespace == "" || s.SandboxUID == "" {
			return errors.New("sandbox: namespace and sandbox UID required")
		}
		segs := strings.Split(strings.TrimPrefix(id.Path, "/"), "/")
		if len(segs) != 4 || segs[0] != "ns" || segs[1] != s.Namespace || (segs[2] != "sandbox" && segs[2] != "direct") {
			return fmt.Errorf("sandbox: SPIFFE ID %q does not name a Sandbox in namespace %q", s.SPIFFEID, s.Namespace)
		}
	default:
		return errors.New("caller must be exactly one of person, service, sandbox")
	}
	return nil
}
