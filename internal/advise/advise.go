// Package advise synthesises a minimal, valid EgressPolicy from denied and
// audit-would-deny boxe.decision events. It is pure: no I/O, no cluster calls.
package advise

import (
	"cmp"
	"fmt"
	"net"
	"slices"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/boxeai/boxe/api/v1alpha1"
	"github.com/boxeai/boxe/internal/pathmatch"
	"github.com/boxeai/boxe/internal/policy"
)

// Event is the subset of a boxe.decision log line that Advise inspects.
type Event struct {
	Stage       string       `json:"stage"`
	Decision    string       `json:"decision"`
	Reason      string       `json:"reason"`
	WouldDeny   bool         `json:"would_deny,omitempty"`
	Sandbox     *SandboxRef  `json:"sandbox,omitempty"`
	Destination *Destination `json:"destination,omitempty"`
	Request     *Request     `json:"request,omitempty"`
}

// SandboxRef identifies the Sandbox that originated an event.
type SandboxRef struct {
	Namespace   string `json:"namespace"`
	Name        string `json:"name"`
	SandboxName string `json:"sandbox_name"`
}

// Destination is the outbound target recorded on a decision event.
type Destination struct {
	Authority string `json:"authority,omitempty"`
	Host      string `json:"host,omitempty"`
	Port      int    `json:"port,omitempty"`
	SNI       string `json:"sni,omitempty"`
	Transport string `json:"transport,omitempty"`
}

// Request is the HTTP method and path recorded on an HTTP decision event.
type Request struct {
	Method string `json:"method,omitempty"`
	Path   string `json:"path,omitempty"`
}

// Options configures the generated EgressPolicy.
type Options struct {
	Name      string
	Namespace string
	Selector  map[string]string
	Mode      v1alpha1.EnforcementMode
}

// Result is the generated EgressPolicy and summary metadata.
type Result struct {
	Policy           *v1alpha1.EgressPolicy
	EventsConsidered int
	EventsSkipped    int
	Notes            []string
}

type slotKey struct {
	leg  policy.Leg
	host string
	port uint16
}

type slotObs struct {
	// path -> set of HTTP methods
	routes map[string]map[string]bool
	// stage observed when no HTTP route was seen ("dns", "connection", etc.)
	hostOnlyStage string
}

// Advise builds a deterministic EgressPolicy covering the denied and
// audit-would-deny events in events.
func Advise(events []Event, opts Options) (*Result, error) {
	if opts.Name == "" {
		opts.Name = "advised-policy"
	}
	if opts.Namespace == "" {
		opts.Namespace = "default"
	}
	mode := opts.Mode
	if mode == "" {
		mode = v1alpha1.EnforcementModeEnforce
	}
	if mode != v1alpha1.EnforcementModeEnforce && mode != v1alpha1.EnforcementModeAudit {
		return nil, fmt.Errorf("mode %q must be Enforce or Audit", mode)
	}

	res := &Result{}
	slots := map[slotKey]*slotObs{}
	dnsOnly := map[string]bool{}
	seenHosts := map[string]bool{}
	skippedReasons := map[string]int{}

	for _, ev := range events {
		if ev.Decision != "deny" && !ev.WouldDeny {
			continue
		}
		if skipReason(ev.Reason) {
			res.EventsSkipped++
			skippedReasons[ev.Reason]++
			continue
		}
		host := extractHost(ev.Destination)
		if host == "" {
			res.EventsSkipped++
			continue
		}
		if net.ParseIP(host) != nil {
			res.EventsSkipped++
			skippedReasons["ip-literal"]++
			continue
		}
		if _, err := policy.ParseHostPattern(host); err != nil {
			res.EventsSkipped++
			skippedReasons["invalid-host"]++
			continue
		}

		var method, cleanPath string
		if ev.Request != nil && ev.Request.Method != "" {
			method = strings.ToUpper(strings.TrimSpace(ev.Request.Method))
			if !isAllowedMethod(method) {
				res.EventsSkipped++
				skippedReasons["unsupported-method:"+method]++
				continue
			}
			cleanPath = stripQueryFragment(ev.Request.Path)
			if cleanPath == "" || !strings.HasPrefix(cleanPath, "/") {
				cleanPath = "/"
			}
			if _, err := pathmatch.Compile(cleanPath, false); err != nil {
				res.EventsSkipped++
				skippedReasons["invalid-path-template"]++
				continue
			}
		}

		res.EventsConsidered++

		if ev.Stage == "dns" {
			dnsOnly[host] = true
			continue
		}

		seenHosts[host] = true
		leg, port := inferLegAndPort(ev)
		k := slotKey{leg: leg, host: host, port: port}
		obs := slots[k]
		if obs == nil {
			obs = &slotObs{routes: map[string]map[string]bool{}}
			slots[k] = obs
		}

		if method != "" {
			if obs.routes[cleanPath] == nil {
				obs.routes[cleanPath] = map[string]bool{}
			}
			obs.routes[cleanPath][method] = true
		} else if obs.hostOnlyStage == "" {
			obs.hostOnlyStage = ev.Stage
			if obs.hostOnlyStage == "" {
				obs.hostOnlyStage = "connection"
			}
		}
	}

	// Include DNS-only hosts that never reached TLS/HTTP.
	for host := range dnsOnly {
		if seenHosts[host] {
			continue
		}
		k := slotKey{leg: policy.LegTLS, host: host, port: 443}
		if slots[k] == nil {
			slots[k] = &slotObs{routes: map[string]map[string]bool{}, hostOnlyStage: "dns"}
		}
	}

	keys := make([]slotKey, 0, len(slots))
	for k := range slots {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b slotKey) int {
		return cmp.Or(
			cmp.Compare(legOrder(a.leg), legOrder(b.leg)),
			cmp.Compare(a.host, b.host),
			cmp.Compare(a.port, b.port),
		)
	})

	rules := make([]v1alpha1.EgressRule, 0, len(keys))
	for _, k := range keys {
		obs := slots[k]
		routes := buildRoutes(obs.routes)
		if len(routes) == 0 && obs.hostOnlyStage != "" {
			res.Notes = append(res.Notes, fmt.Sprintf("host %s:%d was only seen at %s stage (no HTTP method/path observed); review or narrow routes before enforcing",
				k.host, k.port, obs.hostOnlyStage))
		}
		switch k.leg {
		case policy.LegCleartext:
			r := &v1alpha1.HTTPRule{
				Hosts:  []v1alpha1.HostPattern{v1alpha1.HostPattern(k.host)},
				Routes: routes,
			}
			if k.port != 80 {
				r.Ports = []v1alpha1.Port{v1alpha1.Port(k.port)}
			}
			rules = append(rules, v1alpha1.EgressRule{HTTP: r})
		default:
			r := &v1alpha1.HTTPSRule{
				Hosts:  []v1alpha1.HostPattern{v1alpha1.HostPattern(k.host)},
				Routes: routes,
			}
			if k.port != 443 {
				r.Ports = []v1alpha1.Port{v1alpha1.Port(k.port)}
			}
			rules = append(rules, v1alpha1.EgressRule{HTTPS: r})
		}
	}

	if len(skippedReasons) > 0 {
		reasons := make([]string, 0, len(skippedReasons))
		for r, n := range skippedReasons {
			reasons = append(reasons, fmt.Sprintf("%s (%d)", r, n))
		}
		slices.Sort(reasons)
		res.Notes = append(res.Notes, "skipped non-policy/malformed events: "+strings.Join(reasons, ", "))
	}

	sel := map[string]string{}
	for k, v := range opts.Selector {
		sel[k] = v
	}

	pol := &v1alpha1.EgressPolicy{
		TypeMeta: metav1.TypeMeta{
			APIVersion: v1alpha1.GroupVersion.String(),
			Kind:       "EgressPolicy",
		},
		ObjectMeta: metav1.ObjectMeta{
			Name:      opts.Name,
			Namespace: opts.Namespace,
		},
		Spec: v1alpha1.EgressPolicySpec{
			SandboxSelector: metav1.LabelSelector{MatchLabels: sel},
			EnforcementMode: mode,
			Rules:           rules,
		},
	}
	res.Policy = pol
	return res, nil
}

func isAllowedMethod(m string) bool {
	switch m {
	case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS":
		return true
	}
	return false
}

func skipReason(reason string) bool {
	switch reason {
	case "PathNotCanonical", "InvalidHost", "InvalidInput", "NoServerName",
		"TokenInvalid", "Unauthenticated", "Stale", "RateLimited":
		return true
	}
	return false
}

func extractHost(d *Destination) string {
	if d == nil {
		return ""
	}
	h := d.Host
	if h == "" {
		h = d.SNI
	}
	if h == "" && d.Authority != "" {
		if host, _, err := net.SplitHostPort(d.Authority); err == nil {
			h = host
		} else {
			h = d.Authority
		}
	}
	h = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
	return h
}

func inferLegAndPort(ev Event) (policy.Leg, uint16) {
	port := 0
	if ev.Destination != nil {
		port = ev.Destination.Port
	}
	isCleartext := false
	if ev.Destination != nil && strings.EqualFold(ev.Destination.Transport, "http") {
		isCleartext = true
	} else if ev.Stage == "http" && (ev.Destination == nil || ev.Destination.SNI == "") && port == 80 {
		isCleartext = true
	}
	if isCleartext {
		if port <= 0 || port > 65535 {
			port = 80
		}
		return policy.LegCleartext, uint16(port)
	}
	if port <= 0 || port > 65535 {
		port = 443
	}
	return policy.LegTLS, uint16(port)
}

func stripQueryFragment(p string) string {
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		return p[:i]
	}
	return p
}

func legOrder(l policy.Leg) int {
	if l == policy.LegTLS {
		return 0
	}
	return 1
}

// buildRoutes groups paths sharing the same set of HTTP methods into sorted
// Route entries. Returns nil when no HTTP routes were observed.
func buildRoutes(byPath map[string]map[string]bool) []v1alpha1.Route {
	if len(byPath) == 0 {
		return nil
	}
	// Group by sorted comma-joined method list.
	byMethodKey := map[string][]string{}
	methodsByKey := map[string][]string{}
	for p, mset := range byPath {
		ms := make([]string, 0, len(mset))
		for m := range mset {
			ms = append(ms, m)
		}
		slices.Sort(ms)
		key := strings.Join(ms, ",")
		byMethodKey[key] = append(byMethodKey[key], p)
		methodsByKey[key] = ms
	}
	keys := make([]string, 0, len(byMethodKey))
	for k := range byMethodKey {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	routes := make([]v1alpha1.Route, 0, len(keys))
	for _, k := range keys {
		paths := byMethodKey[k]
		slices.Sort(paths)
		ms := methodsByKey[k]
		vMethods := make([]v1alpha1.Method, len(ms))
		for i, m := range ms {
			vMethods[i] = v1alpha1.Method(m)
		}
		routes = append(routes, v1alpha1.Route{Methods: vMethods, Paths: paths})
	}
	return routes
}
