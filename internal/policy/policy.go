// Package policy compiles the EgressPolicies that select one Sandbox into the
// Sandbox's effective policy and decides destinations against it. It is pure:
// no I/O, no Kubernetes client, no logging. The Egress Gateway (P1.9) asks it
// for a Verdict per connection and per inner request; the DNS relay (P1.8)
// asks it which names to answer.
//
// Semantics (docs/dev/architecture.md section 6; docs/dev/design-decisions.md,
// "One EgressPolicy holds hosts, routes and credentials"):
//
//   - A hosts entry is an exact name, "*.name" (exactly one leftmost label) or
//     "*". A destination named by an IP literal is matched by "*" only.
//   - An http rule applies to the cleartext leg, https and tlsPassthrough to
//     the TLS leg, matched on the server name. http defaults to port 80, https
//     to 443; tlsPassthrough must name its ports. A rule applies only to the
//     ports it names.
//   - Among the rules that apply to the leg and dialed port, the most specific
//     pattern wins: exact, then "*.name", then "*". For one destination at
//     most one pattern of each kind can match, so there are no ties between
//     different patterns.
//   - The effective policy is the union of every selecting policy's rules.
//     No policy selected means every destination is denied, DNS included.
//   - Two rules that name the same pattern and port on the TLS leg, one https
//     and one tlsPassthrough, conflict. Every policy holding such a rule is
//     rejected. So do two rules naming the same pattern, leg and port with
//     different credential effects, one with a credential and one without
//     included (P2.4, decision D50).
//   - A policy that is rejected, for a conflict or because it holds something
//     the engine cannot compile, allows nothing and keeps denying its hosts:
//     each pattern and port it names becomes a deny at that pattern's
//     specificity, and that deny beats any allow from another policy for the
//     same pattern and port. A less specific allow elsewhere therefore cannot
//     take over a host when its policy is rejected, while a strictly more
//     specific allow from an accepted policy still decides.
//
// Decisions the architecture leaves open, taken here:
//
//   - Port filtering comes before specificity: an exact rule on another port
//     does not shadow a matching "*.name" rule on the dialed port.
//   - Conflicts are found per Sandbox, from the policies selecting it. A
//     policy pair that conflicts only where both select a Sandbox is rejected
//     for those Sandboxes; the controller (P2.5) reports a policy as rejected
//     when any Sandbox's compile rejects it.
//   - http and tlsPassthrough on the same pattern and port never conflict:
//     they apply to different legs.
//   - A policy whose rules the CRD schema should have refused (an older or
//     bypassed schema) is rejected as Invalid rather than partly applied.
//   - enforcementMode is read by Audit (below); an unknown mode rejects the
//     policy as Invalid.
//   - Server names and hosts are lowercased (ASCII only) and lose one
//     trailing dot before matching; anything that is then neither a valid
//     name nor an IP literal is denied.
//
// Routes (P2.2, DecideRequest in route.go, ported from ate-gress):
//
//   - An http or https rule with routes omitted allows any request; a route
//     with paths omitted allows any path for its methods; routes: [] allows
//     no request. Connections are still decided by host alone: a host whose
//     rules allow no request is still Inspected, and each request denied.
//   - The routes of every accepted rule naming the most specific matching
//     pattern on the leg and port add up, across rules and policies. A less
//     specific pattern's rules add nothing, as for host verdicts.
//   - Where every rule of the slot has routes, the path must pass
//     pathmatch.Canonicalize or the request is denied, not normalised. The
//     query string is never matched. Where some rule allows any request,
//     the path is not checked: nothing it could say would be matched.
//   - A route that does not compile rejects its policy as Invalid, which
//     then keeps denying its hosts like any rejected policy.
//
// Audit (P2.5, decisions D40-D44; docs/reference/egresspolicy.md, "Audit
// mode"):
//
//   - An accepted Audit policy's rules give the same host verdicts as if it
//     were enforced. What Audit relaxes is the request: a request on a slot
//     decided by Audit rules that no route allows is allowed, with
//     WouldDeny and the deny reason (NoMatchingRoute, PathNotCanonical).
//     Hosts no rule names stay denied: Audit never opens a host.
//   - Precedence: the rules of Enforce policies, and every rule of a
//     rejected policy whatever its mode, decide first. Only where none of
//     them names any matching pattern (exact, "*.name" or "*") on the leg
//     and port do the accepted Audit policies decide, most specific pattern
//     first among themselves. So an Audit rule never changes a decision an
//     Enforce or rejected rule makes, even one at a less specific pattern
//     (D19's slot rule is applied to each group, Enforce first).
//   - A rejected Audit policy is never Audit-allow: it denies its hosts like
//     a rejected Enforce policy. Conflicts are found across all modes.
package policy

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/samueltorres/boxe/api/v1alpha1"
)

// Leg is the protocol the Guest spoke on the connection being decided.
type Leg uint8

const (
	// LegCleartext is plain HTTP; the host comes from the Host header or
	// :authority. Only http rules apply.
	LegCleartext Leg = iota + 1
	// LegTLS is TLS; the host is the server name, or for a request inside an
	// Inspected connection its :authority. https and tlsPassthrough rules
	// apply.
	LegTLS
)

func (l Leg) String() string {
	switch l {
	case LegCleartext:
		return "cleartext"
	case LegTLS:
		return "tls"
	}
	return fmt.Sprintf("Leg(%d)", uint8(l))
}

// Verdict is what the policy says about a destination. The zero value
// denies.
type Verdict uint8

const (
	// Deny closes the connection or refuses the request.
	Deny Verdict = iota
	// Inspect decides each request: for TLS, after terminating it with a
	// minted leaf.
	Inspect
	// Passthrough connects and copies bytes, with no inspection.
	Passthrough
)

func (v Verdict) String() string {
	switch v {
	case Deny:
		return "Deny"
	case Inspect:
		return "Inspect"
	case Passthrough:
		return "Passthrough"
	}
	return fmt.Sprintf("Verdict(%d)", uint8(v))
}

// RuleKind is the kind of an EgressRule, spelled as its field in the API.
type RuleKind string

const (
	KindHTTP           RuleKind = "http"
	KindHTTPS          RuleKind = "https"
	KindTLSPassthrough RuleKind = "tlsPassthrough"
)

// PolicyRef names an EgressPolicy.
type PolicyRef struct {
	Namespace, Name string
}

func (r PolicyRef) String() string { return r.Namespace + "/" + r.Name }

func comparePolicyRef(a, b PolicyRef) int {
	return cmp.Or(cmp.Compare(a.Namespace, b.Namespace), cmp.Compare(a.Name, b.Name))
}

// RuleRef names the rule, pattern and port that decided.
type RuleRef struct {
	Policy PolicyRef
	// Index is the rule's index in spec.rules.
	Index int
	Kind  RuleKind
	// Host is the hosts entry that matched, as written.
	Host string
	Port uint16
}

func (r RuleRef) String() string {
	return fmt.Sprintf("%s rules[%d].%s %s:%d", r.Policy, r.Index, r.Kind, r.Host, r.Port)
}

func compareRuleRef(a, b RuleRef) int {
	return cmp.Or(comparePolicyRef(a.Policy, b.Policy), cmp.Compare(a.Index, b.Index),
		cmp.Compare(a.Host, b.Host), cmp.Compare(a.Port, b.Port))
}

// Reason says why a Decision came out as it did, for the decision log.
type Reason string

const (
	// ReasonAllowed: a rule allowed the destination.
	ReasonAllowed Reason = "Allowed"
	// ReasonNoPolicy: no EgressPolicy selects the Sandbox.
	ReasonNoPolicy Reason = "NoPolicy"
	// ReasonNoMatchingRule: no rule covers the host on this leg and port.
	ReasonNoMatchingRule Reason = "NoMatchingRule"
	// ReasonPolicyRejected: the most specific match belongs to a rejected
	// policy, which keeps denying its hosts.
	ReasonPolicyRejected Reason = "PolicyRejected"
	// ReasonNoServerName: TLS with no server name, or a request with no host.
	ReasonNoServerName Reason = "NoServerName"
	// ReasonInvalidHost: the host is neither a valid DNS name nor an IP
	// literal.
	ReasonInvalidHost Reason = "InvalidHost"
	// ReasonInvalidInput: an unknown leg, or port 0.
	ReasonInvalidInput Reason = "InvalidInput"
	// ReasonNoMatchingRoute: the host is inspected but no route of its rules
	// allows the request's method and path (DecideRequest).
	ReasonNoMatchingRoute Reason = "NoMatchingRoute"
	// ReasonPathNotCanonical: the host's rules have routes and the request's
	// path is one an upstream could read differently from the matcher
	// (DecideRequest).
	ReasonPathNotCanonical Reason = "PathNotCanonical"
)

// Input is what the verdict depends on.
type Input struct {
	Leg Leg
	// Host is the TLS server name, or the host part of a request's Host or
	// :authority with any port removed. An IP literal is allowed.
	Host string
	// Port is the port the Guest dialed (the original destination), not a
	// port in the request's authority.
	Port uint16
}

// Decision is the outcome for one Input.
type Decision struct {
	Verdict Verdict
	Reason  Reason
	// Rule is the deciding rule, or nil when no rule matched.
	Rule *RuleRef
	// Pattern is the path template that allowed a request (DecideRequest),
	// or "" when the rule's route has no paths or the rule has no routes.
	Pattern string
	// PathError is pathmatch.Canonicalize's error, with
	// ReasonPathNotCanonical.
	PathError error
	// Credential is the allowing rule's credential effect (DecideRequest,
	// on allow only), or nil when it has none.
	Credential *Credential
	// Audit is set when the deciding rule belongs to an accepted Audit
	// policy: the decision event's mode is then Audit.
	Audit bool
	// WouldDeny is set, with Audit, on a request DecideRequest allows only
	// because its rules are in Audit: Verdict is Inspect and Reason is the
	// reason it would have been denied. Nothing that requires a matching
	// route, such as injecting a credential, applies to it.
	WouldDeny bool
}

// Rejection says why one policy was rejected for this Sandbox. Reason is
// v1alpha1.ReasonConflict or v1alpha1.ReasonInvalid; Message is ready for the
// Accepted condition's message.
type Rejection struct {
	Policy  PolicyRef
	Reason  string
	Message string
	// Conflicts lists the conflicts the policy is part of. Empty for Invalid.
	Conflicts []Conflict
}

// Conflict is one host pattern and port that rules of the Sandbox's policies
// name with different verdicts, or with different credential effects.
type Conflict struct {
	Host string
	Port uint16
	// Rules are every rule naming Host and Port on the leg, sorted.
	Rules []RuleRef
	// Credentials is true when the rules agree on the verdict and differ in
	// their credential effects.
	Credentials bool
	// RuleCredentials, with Credentials, is each rule's effect (nil for
	// none), aligned with Rules.
	RuleCredentials []*Credential
}

func (c Conflict) String() string {
	parts := make([]string, len(c.Rules))
	for i, r := range c.Rules {
		parts[i] = fmt.Sprintf("%s (%s rules[%d])", r.Kind, r.Policy, r.Index)
	}
	if c.Credentials {
		none := false
		for i, r := range c.Rules {
			cr := "none"
			if i < len(c.RuleCredentials) && c.RuleCredentials[i] != nil {
				cr = "credential " + c.RuleCredentials[i].String()
			} else {
				none = true
			}
			parts[i] = fmt.Sprintf("%s on %s rule %s rules[%d]", cr, r.Kind, r.Policy, r.Index)
		}
		msg := fmt.Sprintf("%s:%d is named with different credentials: %s; give every rule naming it the same credential", c.Host, c.Port, strings.Join(parts, ", "))
		if none {
			// The usual cause: a team-wide policy without the credential
			// and a per-agent policy with it (D50).
			msg += ", for example by putting the credential on the team-wide rule too, or by excluding those Sandboxes from the team-wide policy's sandboxSelector with a NotIn expression"
		}
		return msg
	}
	return fmt.Sprintf("%s:%d is named by %s", c.Host, c.Port, strings.Join(parts, ", "))
}

// Policy is the compiled effective policy of one Sandbox. The zero value and
// a nil *Policy deny everything. A Policy is immutable and safe for
// concurrent use.
type Policy struct {
	selected int
	// slots are decided by Enforce policies and by rejected policies of
	// either mode; audit by accepted Audit policies, consulted only where no
	// slot matches at any specificity.
	slots      map[slotKey]slot
	audit      map[slotKey]slot
	byName     map[HostPattern][]legPort
	rejections []Rejection
	// install holds the ingress-domain reservation (ingress.go).
	install Install
}

type legPort struct {
	leg  Leg
	port uint16
}

type slotKey struct {
	pattern HostPattern
	legPort
}

// slot is the resolved outcome for one pattern, leg and port.
type slot struct {
	verdict Verdict
	reason  Reason
	rule    RuleRef
	// alts are, for an Inspect slot, every rule naming the key, in policy
	// then rule order (rule is alts[0].rule). Their routes add up.
	alts []alt
	// isAudit marks a slot of Policy.audit.
	isAudit bool
	// rules are the accepted rules naming the key, in policy then rule
	// order (for an Audit slot, every Audit rule; see ShadowedAudit).
	rules []RuleRef
}

// entry is one (pattern, port) of one rule.
type entry struct {
	key  slotKey
	rule RuleRef
	// verdict the rule would give if its policy is accepted.
	verdict Verdict
	// routes of an http or https rule; nil allows any request.
	routes *routes
	// cred is the rule's credential effect, nil for none. Differing
	// effects on one key are a conflict like differing verdicts.
	cred *Credential
	// audit: the rule's policy is in Audit mode.
	audit bool
}

// Compile builds the effective policy of a Sandbox from the policies that
// select it (see Select). It never fails: problems reject the policies
// involved, which Rejections reports and which only ever narrow what is
// allowed.
//
// The install is DefaultInstall; CompileInstall names it.
func Compile(policies []*v1alpha1.EgressPolicy) *Policy {
	return CompileInstall(DefaultInstall(), policies, nil)
}

// CompileChecked is Compile with problems found before compiling, such as
// fields the decoder did not know: each policy named in invalid is rejected
// as Invalid with those messages, and keeps denying the hosts it names, as
// for any other invalid policy.
func CompileChecked(policies []*v1alpha1.EgressPolicy, invalid map[PolicyRef][]string) *Policy {
	return CompileInstall(DefaultInstall(), policies, invalid)
}

// CompileInstall is CompileChecked for install: its ingress domain and
// audience decide which sandboxToken rules are valid, and "*" never matches
// a name in that domain (see Install).
func CompileInstall(install Install, policies []*v1alpha1.EgressPolicy, invalid map[PolicyRef][]string) *Policy {
	sorted := make([]*v1alpha1.EgressPolicy, 0, len(policies))
	for _, p := range policies {
		if p != nil {
			sorted = append(sorted, p)
		}
	}
	slices.SortStableFunc(sorted, func(a, b *v1alpha1.EgressPolicy) int {
		return comparePolicyRef(refOf(a), refOf(b))
	})
	sorted = slices.CompactFunc(sorted, func(a, b *v1alpha1.EgressPolicy) bool { return refOf(a) == refOf(b) })

	out := &Policy{selected: len(sorted), slots: map[slotKey]slot{}, audit: map[slotKey]slot{}, byName: map[HostPattern][]legPort{}, install: install}
	rejected := map[PolicyRef]*Rejection{}
	var entries []entry
	for _, p := range sorted {
		es, errs := expand(p, install)
		errs = append(slices.Clone(invalid[refOf(p)]), errs...)
		entries = append(entries, es...)
		if len(errs) > 0 {
			rejected[refOf(p)] = &Rejection{Policy: refOf(p), Reason: v1alpha1.ReasonInvalid, Message: strings.Join(errs, "; ")}
		}
	}

	// Conflicts, among the policies that compiled.
	byKey := map[slotKey][]entry{}
	var keys []slotKey
	for _, e := range entries {
		if _, ok := byKey[e.key]; !ok {
			keys = append(keys, e.key)
		}
		byKey[e.key] = append(byKey[e.key], e)
	}
	for _, k := range keys {
		var verdicts []Verdict
		var rules []RuleRef
		var creds []*Credential
		for _, e := range byKey[k] {
			if r, ok := rejected[e.rule.Policy]; ok && r.Reason == v1alpha1.ReasonInvalid {
				continue
			}
			verdicts = append(verdicts, e.verdict)
			rules = append(rules, e.rule)
			creds = append(creds, e.cred)
		}
		credConflict := false
		for _, c := range creds {
			if !sameCredential(c, creds[0]) {
				credConflict = true
			}
		}
		slices.Sort(verdicts)
		verdictConflict := len(slices.Compact(verdicts)) >= 2
		if !verdictConflict && !credConflict {
			continue
		}
		order := make([]int, len(rules))
		for i := range order {
			order[i] = i
		}
		slices.SortStableFunc(order, func(a, b int) int { return compareRuleRef(rules[a], rules[b]) })
		sortedRules, sortedCreds := make([]RuleRef, len(order)), make([]*Credential, len(order))
		for i, j := range order {
			sortedRules[i], sortedCreds[i] = rules[j], creds[j]
		}
		rules = sortedRules
		c := Conflict{Host: k.pattern.String(), Port: k.port, Rules: rules, Credentials: !verdictConflict}
		if c.Credentials {
			c.RuleCredentials = sortedCreds
		}
		for _, r := range rules {
			rej, ok := rejected[r.Policy]
			if !ok {
				rej = &Rejection{Policy: r.Policy, Reason: v1alpha1.ReasonConflict}
				rejected[r.Policy] = rej
			}
			if n := len(rej.Conflicts); n == 0 || rej.Conflicts[n-1].Host != c.Host || rej.Conflicts[n-1].Port != c.Port {
				rej.Conflicts = append(rej.Conflicts, c)
			}
		}
	}

	// Resolve each key, separately for the enforcing entries (Enforce
	// policies, and rejected policies of any mode) and for the accepted
	// Audit policies' entries.
	for _, k := range keys {
		var enforcing, auditing []entry
		for _, e := range byKey[k] {
			if _, ok := rejected[e.rule.Policy]; ok || !e.audit {
				enforcing = append(enforcing, e)
			} else {
				auditing = append(auditing, e)
			}
		}
		if len(enforcing) > 0 {
			out.slots[k] = resolve(enforcing, rejected)
		}
		if len(auditing) > 0 {
			s := resolve(auditing, rejected)
			s.isAudit = true
			out.audit[k] = s
		}
		out.byName[k.pattern] = append(out.byName[k.pattern], k.legPort)
	}

	for _, r := range rejected {
		if r.Reason == v1alpha1.ReasonConflict {
			msgs := make([]string, len(r.Conflicts))
			for i, c := range r.Conflicts {
				msgs[i] = c.String()
			}
			r.Message = "conflicting rules: " + strings.Join(msgs, "; ")
		}
		out.rejections = append(out.rejections, *r)
	}
	slices.SortFunc(out.rejections, func(a, b Rejection) int { return comparePolicyRef(a.Policy, b.Policy) })
	return out
}

// resolve is one key's slot from its entries, in policy then rule order: a
// rejected policy's entry denies; otherwise the first entry decides the
// verdict, and for Inspect every entry's routes add up.
func resolve(entries []entry, rejected map[PolicyRef]*Rejection) slot {
	var s slot
	found := false
	for _, e := range entries {
		if _, ok := rejected[e.rule.Policy]; ok {
			s, found = slot{verdict: Deny, reason: ReasonPolicyRejected, rule: e.rule}, true
			break
		}
		if !found {
			s, found = slot{verdict: e.verdict, reason: ReasonAllowed, rule: e.rule}, true
		}
		s.rules = append(s.rules, e.rule)
		if s.verdict == Inspect {
			s.alts = append(s.alts, alt{rule: e.rule, routes: e.routes, cred: e.cred})
		}
	}
	if s.verdict == Deny {
		s.alts = nil
	}
	return s
}

func refOf(p *v1alpha1.EgressPolicy) PolicyRef {
	return PolicyRef{Namespace: p.Namespace, Name: p.Name}
}

// Ports used for http and https rules that name none.
const (
	defaultHTTPPort  uint16 = 80
	defaultHTTPSPort uint16 = 443
)

// expand turns a policy into entries, reporting anything the schema should
// have refused. Entries that fail to parse are dropped; the caller rejects the
// policy when errs is non-empty.
func expand(p *v1alpha1.EgressPolicy, install Install) (entries []entry, errs []string) {
	ref := refOf(p)
	if len(p.Spec.Rules) == 0 {
		errs = append(errs, "spec.rules: must not be empty")
	}
	var audit bool
	switch p.Spec.EnforcementMode {
	case "", v1alpha1.EnforcementModeEnforce:
	case v1alpha1.EnforcementModeAudit:
		audit = true
	default:
		// A mode this build does not know is neither: reject, which denies
		// its hosts, rather than guess.
		errs = append(errs, fmt.Sprintf("spec.enforcementMode: %q is not Enforce or Audit", p.Spec.EnforcementMode))
	}
	for i, rule := range p.Spec.Rules {
		var (
			kind        RuleKind
			leg         Leg
			verdict     Verdict
			hosts       []v1alpha1.HostPattern
			ports       []v1alpha1.Port
			defaultPort uint16
			apiRoutes   []v1alpha1.Route
			apiCred     *v1alpha1.Effects
			cleartextOK bool
			set         int
		)
		if r := rule.HTTP; r != nil {
			set++
			kind, leg, verdict, hosts, ports, defaultPort = KindHTTP, LegCleartext, Inspect, r.Hosts, r.Ports, defaultHTTPPort
			apiRoutes, apiCred, cleartextOK = r.Routes, r.Effects, r.AllowCleartextCredential
		}
		if r := rule.HTTPS; r != nil {
			set++
			kind, leg, verdict, hosts, ports, defaultPort = KindHTTPS, LegTLS, Inspect, r.Hosts, r.Ports, defaultHTTPSPort
			apiRoutes, apiCred = r.Routes, r.Effects
		}
		if r := rule.TLSPassthrough; r != nil {
			set++
			kind, leg, verdict, hosts, ports, defaultPort = KindTLSPassthrough, LegTLS, Passthrough, r.Hosts, r.Ports, 0
		}
		if set != 1 {
			errs = append(errs, fmt.Sprintf("spec.rules[%d]: exactly one of http, https, tlsPassthrough must be set", i))
			continue
		}
		field := fmt.Sprintf("spec.rules[%d].%s", i, kind)
		rts, rerrs := compileRoutes(apiRoutes)
		for _, e := range rerrs {
			errs = append(errs, field+"."+e)
		}
		cred, cerrs := compileCredential(install, apiCred, kind, cleartextOK)
		for _, e := range cerrs {
			errs = append(errs, field+"."+e)
		}
		if len(hosts) == 0 {
			errs = append(errs, field+".hosts: must not be empty")
		}
		var nums []uint16
		switch {
		case len(ports) == 0 && defaultPort == 0:
			errs = append(errs, field+".ports: required")
		case len(ports) == 0:
			nums = []uint16{defaultPort}
		}
		for _, n := range ports {
			if n < 1 || n > 65535 {
				errs = append(errs, fmt.Sprintf("%s.ports: %d is not a port number", field, n))
				continue
			}
			nums = append(nums, uint16(n))
		}
		var patterns []HostPattern
		for _, h := range hosts {
			pattern, err := ParseHostPattern(string(h))
			if err != nil {
				errs = append(errs, fmt.Sprintf("%s.hosts: %v", field, err))
				continue
			}
			patterns = append(patterns, pattern)
		}
		if len(cerrs) == 0 {
			errs = append(errs, install.checkIngressHosts(field, cred, patterns)...)
		}
		for _, pattern := range patterns {
			for _, port := range nums {
				entries = append(entries, entry{
					key:     slotKey{pattern: pattern, legPort: legPort{leg: leg, port: port}},
					rule:    RuleRef{Policy: ref, Index: i, Kind: kind, Host: pattern.String(), Port: port},
					verdict: verdict,
					routes:  rts,
					cred:    cred,
					audit:   audit,
				})
			}
		}
	}
	return entries, errs
}

// Selected reports whether any EgressPolicy selects the Sandbox. The gateway
// refuses a tunnel for a Sandbox with none.
func (p *Policy) Selected() bool { return p != nil && p.selected > 0 }

// Rejections lists the policies rejected for this Sandbox, sorted by name.
func (p *Policy) Rejections() []Rejection {
	if p == nil {
		return nil
	}
	return slices.Clone(p.rejections)
}

// Decide returns the Verdict for in and the rule that decided it. It decides
// the destination only: an Inspect verdict says requests to it are decided
// one by one, by DecideRequest, against the routes of its rules.
func (p *Policy) Decide(in Input) Decision {
	d, _ := p.decide(in)
	return d
}

// decide is Decide, also returning the slot that decided (zero when none).
func (p *Policy) decide(in Input) (Decision, slot) {
	if !p.Selected() {
		return Decision{Verdict: Deny, Reason: ReasonNoPolicy}, slot{}
	}
	if (in.Leg != LegCleartext && in.Leg != LegTLS) || in.Port == 0 {
		return Decision{Verdict: Deny, Reason: ReasonInvalidInput}, slot{}
	}
	if in.Host == "" {
		return Decision{Verdict: Deny, Reason: ReasonNoServerName}, slot{}
	}
	d, ok := normalizeHost(in.Host)
	if !ok {
		return Decision{Verdict: Deny, Reason: ReasonInvalidHost}, slot{}
	}
	if s, ok := p.lookup(d, legPort{leg: in.Leg, port: in.Port}); ok {
		rule := s.rule
		return Decision{Verdict: s.verdict, Reason: s.reason, Rule: &rule, Audit: s.isAudit}, s
	}
	return Decision{Verdict: Deny, Reason: ReasonNoMatchingRule}, slot{}
}

// candidates are the patterns that could match d, most specific first. "*"
// is not one for a name in the ingress domain (Install).
func (p *Policy) candidates(d destination) []HostPattern {
	if d.name == "" {
		return []HostPattern{{kind: kindAny}}
	}
	c := []HostPattern{{kind: kindExact, name: d.name}}
	if parent := parentOf(d.name); parent != "" {
		c = append(c, HostPattern{kind: kindWildcard, name: parent})
	}
	if !p.install.anyMatches(d) {
		return c
	}
	return append(c, HostPattern{kind: kindAny})
}

// lookup finds the slot deciding d on lp: the most specific enforcing slot,
// and only when there is none at any specificity, the most specific Audit
// slot.
func (p *Policy) lookup(d destination, lp legPort) (slot, bool) {
	for _, m := range []map[slotKey]slot{p.slots, p.audit} {
		for _, pattern := range p.candidates(d) {
			if s, ok := m[slotKey{pattern: pattern, legPort: lp}]; ok {
				return s, true
			}
		}
	}
	return slot{}, false
}

// CoversName reports whether the DNS relay should answer for name: whether
// some leg and port would let the Guest reach it. Names are normalized as in
// Decide; IP literals and invalid names are not covered.
func (p *Policy) CoversName(name string) bool {
	return p.DecideName(name).Verdict != Deny
}

// DecideName is CoversName with the reason and rule, for the DNS relay's
// decision log. An allow (Verdict Inspect or Passthrough) carries the first
// allowing rule found, most specific pattern first. A deny is ReasonNoPolicy,
// ReasonInvalidHost (also for IP literals and the empty name),
// ReasonPolicyRejected (the name is named only by rejected policies, with the
// most specific such rule), or ReasonNoMatchingRule.
func (p *Policy) DecideName(name string) Decision {
	if !p.Selected() {
		return Decision{Verdict: Deny, Reason: ReasonNoPolicy}
	}
	d, ok := normalizeHost(name)
	if !ok || d.name == "" {
		return Decision{Verdict: Deny, Reason: ReasonInvalidHost}
	}
	var rejected *RuleRef
	for _, pattern := range p.candidates(d) {
		for _, lp := range p.byName[pattern] {
			s, _ := p.lookup(d, lp)
			if s.verdict != Deny {
				rule := s.rule
				return Decision{Verdict: s.verdict, Reason: ReasonAllowed, Rule: &rule, Audit: s.isAudit}
			}
			if s.reason == ReasonPolicyRejected && rejected == nil {
				rule := s.rule
				rejected = &rule
			}
		}
	}
	if rejected != nil {
		return Decision{Verdict: Deny, Reason: ReasonPolicyRejected, Rule: rejected}
	}
	return Decision{Verdict: Deny, Reason: ReasonNoMatchingRule}
}

// DNSPatterns lists, sorted, the host patterns that allow something on some
// leg and port. "*.name" covers exactly one label below name and "*" covers
// every name. A name under a listed wildcard can still be uncovered, when a
// more specific rejected pattern denies it on every port; CoversName is the
// authority, this list is for display and cache sizing.
func (p *Policy) DNSPatterns() []string {
	if !p.Selected() {
		return nil
	}
	seen := map[string]bool{}
	for _, s := range p.Slots() {
		if s.Verdict != Deny {
			seen[s.Pattern.String()] = true
		}
	}
	out := make([]string, 0, len(seen))
	for name := range seen {
		out = append(out, name)
	}
	slices.Sort(out)
	return out
}
