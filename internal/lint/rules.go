package lint

import (
	"fmt"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"

	"github.com/samueltorres/boxe/api/v1alpha1"
	"github.com/samueltorres/boxe/internal/policy"
	"github.com/samueltorres/boxe/internal/policyfile"
)

// ruleInfo is one rule of a usable policy, in the terms the checks need.
// It describes what was written; what it decides is policy's to say.
type ruleInfo struct {
	kind  policy.RuleKind
	leg   policy.Leg
	hosts []policy.HostPattern
	ports []uint16
	// routes as written: nil when omitted, empty for routes: [].
	routes []v1alpha1.Route
	cred   *v1alpha1.Credential
}

// ruleInfos describes p's rules, by index. p has passed the schema and the
// compiler, so every host parses and every rule sets one kind.
func ruleInfos(p *v1alpha1.EgressPolicy) []ruleInfo {
	out := make([]ruleInfo, len(p.Spec.Rules))
	for i, rule := range p.Spec.Rules {
		var (
			r        ruleInfo
			hosts    []v1alpha1.HostPattern
			ports    []v1alpha1.Port
			fallback uint16
		)
		switch {
		case rule.HTTP != nil:
			r.kind, r.leg, hosts, ports, fallback, r.routes = policy.KindHTTP, policy.LegCleartext, rule.HTTP.Hosts, rule.HTTP.Ports, 80, rule.HTTP.Routes
			r.cred = rule.HTTP.Credential
		case rule.HTTPS != nil:
			r.kind, r.leg, hosts, ports, fallback, r.routes = policy.KindHTTPS, policy.LegTLS, rule.HTTPS.Hosts, rule.HTTPS.Ports, 443, rule.HTTPS.Routes
			r.cred = rule.HTTPS.Credential
		case rule.TLSPassthrough != nil:
			r.kind, r.leg, hosts, ports = policy.KindTLSPassthrough, policy.LegTLS, rule.TLSPassthrough.Hosts, rule.TLSPassthrough.Ports
		}
		for _, h := range hosts {
			if hp, err := policy.ParseHostPattern(string(h)); err == nil {
				r.hosts = append(r.hosts, hp)
			}
		}
		for _, n := range ports {
			r.ports = append(r.ports, uint16(n))
		}
		if len(r.ports) == 0 && fallback != 0 {
			r.ports = []uint16{fallback}
		}
		out[i] = r
	}
	return out
}

func selectorOf(d *policyfile.Document) (labels.Selector, error) {
	return metav1.LabelSelectorAsSelector(&d.Policy.Spec.SandboxSelector)
}

// credential runs the checks on a rule's credential effect.
func (l *linter) credential(d *policyfile.Document, i int, r ruleInfo) {
	if r.cred == nil || r.cred.Header == nil {
		return
	}
	field := fmt.Sprintf("spec.rules[%d].%s.credential", i, r.kind)
	h := r.cred.Header
	if r.kind == policy.KindHTTP {
		l.add(CleartextCredential, d, field, "the real value of Secret %s/%s is sent to %s over cleartext HTTP (allowCleartextCredential is set): anyone on the path from the gateway to the upstream can read it",
			d.Policy.Namespace, h.SecretRef.Name, hostList(r.hosts))
	}
	if r.routes != nil && len(r.routes) == 0 {
		l.add(CredentialUnused, d, field, "routes: [] allows no request, so this credential is never injected")
	}
	if why := everyPath(r.routes); why != "" {
		l.add(CredentialEveryPath, d, field, "%s: the credential is sent on every path; any endpoint that reflects request headers shows it to the Guest (D59)", why)
	}
	l.add(CredentialLabel, d, field+".header.secretRef", "Secret %s/%s (key %s) is injected only if it carries the label boxe.dev/credential: \"true\"; without it every request this rule allows gets 403 credential_refused. Not checkable offline (D11)",
		d.Policy.Namespace, h.SecretRef.Name, h.SecretRef.Key)
}

// everyPath says why a credential rule's routes reach every path: routes
// omitted, a route with paths omitted, or a path with "**". "" otherwise.
func everyPath(routes []v1alpha1.Route) string {
	if routes == nil {
		return "routes are omitted"
	}
	for i, rt := range routes {
		if rt.Paths == nil {
			return fmt.Sprintf("routes[%d] omits paths", i)
		}
		for _, p := range rt.Paths {
			if strings.Contains(string(p), "**") {
				return fmt.Sprintf("routes[%d] has the path %q", i, p)
			}
		}
	}
	return ""
}

// headerChecks runs the compiler's own header-name and prefix checks (D52)
// on every credential of d, whether or not the schema passed.
func (l *linter) headerChecks(d *policyfile.Document) {
	for i, rule := range d.Policy.Spec.Rules {
		var kind policy.RuleKind
		var c *v1alpha1.Credential
		switch {
		case rule.HTTP != nil:
			kind, c = policy.KindHTTP, rule.HTTP.Credential
		case rule.HTTPS != nil:
			kind, c = policy.KindHTTPS, rule.HTTPS.Credential
		}
		if c == nil || c.Header == nil {
			continue
		}
		field := fmt.Sprintf("spec.rules[%d].%s.credential.header", i, kind)
		if err := policy.CheckHeaderName(c.Header.Name); err != nil {
			l.add(CredentialHeader, d, field+".name", "%q cannot carry a credential: %v (D52)", c.Header.Name, err)
		}
		if err := policy.CheckPrefix(c.Header.Prefix); err != nil {
			l.add(CredentialHeader, d, field+".prefix", "%v (D52)", err)
		}
	}
}
