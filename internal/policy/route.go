// Copyright (c) 2026 Samuel Torres
// SPDX-License-Identifier: MIT
//
// Derived from ate-gress (https://github.com/ate-tooling/ate-gress),
// internal/policy/compile.go (compileRoute, methodSet, parseMethod,
// hostPolicy.match) and internal/policy/policy.go (Snapshot.Decide) at
// v0.1.1, adapted to boxe's EgressPolicy: routes hang off http and https
// rules rather than off a separate route policy, and a route's paths may be
// omitted to mean any path.

package policy

import (
	"errors"
	"fmt"
	"strings"

	"github.com/samueltorres/boxe/api/v1alpha1"
	"github.com/samueltorres/boxe/internal/pathmatch"
)

// route is one compiled v1alpha1.Route.
type route struct {
	methods methodSet
	// paths are the route's templates; nil means any path.
	paths []*pathmatch.Template
}

// routes is what one rule allows on one of its slots. A nil *routes, from a
// rule whose routes are omitted, allows any request; a non-nil one with no
// routes (routes: []) allows none.
type routes struct {
	list []route
}

// match reports whether the route allows method m on the canonical path, and
// the template that matched ("" for a route with no paths).
func (r *route) match(m methodSet, path string) (string, bool) {
	if r.methods&m == 0 {
		return "", false
	}
	if r.paths == nil {
		return "", true
	}
	for _, t := range r.paths {
		if t.Match(path) {
			return t.String(), true
		}
	}
	return "", false
}

// compileRoutes compiles a rule's routes. nil stays nil (any request).
func compileRoutes(rs []v1alpha1.Route) (*routes, []string) {
	if rs == nil {
		return nil, nil
	}
	out := &routes{list: make([]route, 0, len(rs))}
	var errs []string
	for i, r := range rs {
		cr, err := compileRoute(r)
		if err != nil {
			errs = append(errs, fmt.Sprintf("routes[%d]: %v", i, err))
			continue
		}
		out.list = append(out.list, cr)
	}
	return out, errs
}

// compileRoute re-checks what the CRD schema checks: the schema can be
// bypassed by an older CRD, and the compiler is what the decision relies on.
func compileRoute(r v1alpha1.Route) (route, error) {
	var cr route
	if len(r.Methods) == 0 {
		return route{}, errors.New("methods: at least one method is required")
	}
	for _, m := range r.Methods {
		bit, ok := parseMethod(string(m))
		if !ok {
			return route{}, fmt.Errorf("methods: %q is not a supported method", m)
		}
		cr.methods |= bit
	}
	if r.Paths == nil {
		return cr, nil
	}
	if len(r.Paths) == 0 {
		// The schema refuses an empty list; reading it as "any path" would
		// widen what was written.
		return route{}, errors.New("paths: at least one path is required when paths is set")
	}
	cr.paths = make([]*pathmatch.Template, 0, len(r.Paths))
	for _, p := range r.Paths {
		t, err := pathmatch.Compile(p, r.CaseInsensitive)
		if err != nil {
			return route{}, fmt.Errorf("paths: %q: %w", p, err)
		}
		cr.paths = append(cr.paths, t)
	}
	return cr, nil
}

type methodSet uint8

const (
	methodGet methodSet = 1 << iota
	methodHead
	methodPost
	methodPut
	methodPatch
	methodDelete
	methodOptions
)

// parseMethod maps a method to its bit. HTTP methods are case-sensitive, so
// "get" is not GET.
func parseMethod(m string) (methodSet, bool) {
	switch m {
	case "GET":
		return methodGet, true
	case "HEAD":
		return methodHead, true
	case "POST":
		return methodPost, true
	case "PUT":
		return methodPut, true
	case "PATCH":
		return methodPatch, true
	case "DELETE":
		return methodDelete, true
	case "OPTIONS":
		return methodOptions, true
	}
	return 0, false
}

// alt is one accepted rule's contribution to an Inspect slot. The routes of
// every alt of a slot add up.
type alt struct {
	rule   RuleRef
	routes *routes
	cred   *Credential
}

// Request is what DecideRequest needs to know about one HTTP request on an
// inspected connection.
type Request struct {
	Input
	// Method is the :method pseudo-header, as sent.
	Method string
	// Path is the :path pseudo-header (origin form), including any query,
	// which is not matched.
	Path string
}

// DecideRequest decides one HTTP request (decisions D16–D23;
// docs/reference/egresspolicy.md, "Routes"). The request is allowed (Verdict
// Inspect, ReasonAllowed) when its destination's slot is Inspect and some
// rule of that slot allows it: a rule with no routes allows every request;
// otherwise a route must match the method and the canonical path. Routes of
// every rule and policy naming the slot's pattern, leg and port add up; a
// more specific pattern's slot replaces a less specific one's, as for host
// verdicts.
//
// Denials keep Decide's reasons for the host, and add:
//   - ReasonPathNotCanonical: some rule of the slot has routes, none allows
//     everything, and the path is one pathmatch.Canonicalize refuses.
//     PathError says which rule fired.
//   - ReasonNoMatchingRoute: no route matched the method and path. A method
//     outside the supported set never matches.
//
// On a slot decided by Audit rules (see the package doc), those two
// denials are allowed instead: Verdict Inspect, the same Reason, Audit and
// WouldDeny set. Every other denial stands in Audit too.
//
// A destination whose slot is Passthrough is denied with
// ReasonNoMatchingRule: no rule lets a request to it be inspected. Rule is
// the matching rule on allow, and the first rule of the slot (in policy and
// rule order) on a route denial.
func (p *Policy) DecideRequest(r Request) Decision {
	d, s := p.decide(r.Input)
	switch {
	case d.Verdict == Passthrough:
		return Decision{Verdict: Deny, Reason: ReasonNoMatchingRule}
	case d.Verdict != Inspect:
		return d
	}
	if len(s.alts) == 0 {
		// An Inspect slot always has its rules; fail closed if not.
		return Decision{Verdict: Deny, Reason: ReasonNoMatchingRoute}
	}
	first := s.alts[0].rule
	deny := func(reason Reason, err error) Decision {
		if s.isAudit {
			// The slot's rules are all in Audit: allow, and say why it
			// would have been denied.
			return Decision{Verdict: Inspect, Reason: reason, Rule: &first, PathError: err, Audit: true, WouldDeny: true}
		}
		return Decision{Verdict: Deny, Reason: reason, Rule: &first, PathError: err}
	}
	// TRACE echoes the request, credential included, and CONNECT opens a
	// tunnel: neither is ever allowed on a credential slot, whatever the
	// credential.s type (replaceHeaders or resignAwsSigV4), even by a rule without
	// routes, which otherwise allows any method (D17, narrowed by D59). D50
	// makes every rule of a slot agree on the credential, so the first
	// rule's decides. A route denial, before any provider call.
	if s.alts[0].cred != nil && neverCredentialed(r.Method) {
		return deny(ReasonNoMatchingRoute, nil)
	}
	for _, a := range s.alts {
		if a.routes == nil {
			// This rule allows the request, so only its own credential
			// applies (D20; D50 makes every rule of a slot agree anyway).
			rule := a.rule
			return Decision{Verdict: Inspect, Reason: ReasonAllowed, Rule: &rule, Credential: a.cred, Audit: s.isAudit}
		}
	}
	path, err := pathmatch.Canonicalize(r.Path)
	if err != nil {
		return deny(ReasonPathNotCanonical, err)
	}
	if m, ok := parseMethod(r.Method); ok {
		for _, a := range s.alts {
			for i := range a.routes.list {
				if pattern, ok := a.routes.list[i].match(m, path); ok {
					rule := a.rule
					return Decision{Verdict: Inspect, Reason: ReasonAllowed, Rule: &rule, Pattern: pattern, Credential: a.cred, Audit: s.isAudit}
				}
			}
		}
	}
	return deny(ReasonNoMatchingRoute, nil)
}

// neverCredentialed reports whether a credential slot refuses method m:
// TRACE and CONNECT, in any case (methods are case-sensitive, an upstream
// may not be). Neither is in the route method set (D17), so only a rule
// without routes could otherwise allow them.
func neverCredentialed(m string) bool {
	return strings.EqualFold(m, "TRACE") || strings.EqualFold(m, "CONNECT")
}

// SupportedMethod reports whether a route can name method m (D17): any
// other method never matches a route and passes only a rule whose routes
// are omitted. For boxectl's explanations.
func SupportedMethod(m string) bool {
	_, ok := parseMethod(m)
	return ok
}
