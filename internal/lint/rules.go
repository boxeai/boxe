package lint

import (
	"fmt"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"

	"github.com/samueltorres/boxe/api/v1alpha1"
	"github.com/samueltorres/boxe/internal/credentialuri"
	"github.com/samueltorres/boxe/internal/credprovider"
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
	cred   *v1alpha1.Effects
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
			r.cred = rule.HTTP.Effects
		case rule.HTTPS != nil:
			r.kind, r.leg, hosts, ports, fallback, r.routes = policy.KindHTTPS, policy.LegTLS, rule.HTTPS.Hosts, rule.HTTPS.Ports, 443, rule.HTTPS.Routes
			r.cred = rule.HTTPS.Effects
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

// credential runs the checks on a rule's replaceHeaders and resignAwsSigV4
// effects.
func (l *linter) credential(d *policyfile.Document, i int, r ruleInfo) {
	if r.cred == nil || (r.cred.ReplaceHeaders == nil && r.cred.ResignAWSSigV4 == nil) {
		return
	}
	field := fmt.Sprintf("spec.rules[%d].%s.effects", i, r.kind)
	if r.routes != nil && len(r.routes) == 0 {
		l.add(CredentialUnused, d, field, "routes: [] allows no request, so these effects never apply")
	}
	if r.cred.ReplaceHeaders != nil {
		if r.kind == policy.KindHTTP {
			l.add(CleartextCredential, d, field, "the credentials of %s are sent to %s over cleartext HTTP (allowCleartextCredential is set): anyone on the path from the gateway to the upstream can read them",
				headerList(r.cred.ReplaceHeaders), hostList(r.hosts))
		}
		if why := everyPath(r.routes); why != "" {
			l.add(CredentialEveryPath, d, field, "%s: the credential is sent on every path; any endpoint that reflects request headers shows it to the Guest (D59)", why)
		}
	}
	for j, h := range r.cred.ReplaceHeaders {
		if h.CredentialURI != "" {
			l.uri(d, fmt.Sprintf("%s.replaceHeaders[%d].credentialUri", field, j), h.CredentialURI, false)
		}
	}
	if a := r.cred.ResignAWSSigV4; a != nil {
		l.uri(d, field+".resignAwsSigV4.credentialUri", a.CredentialURI, true)
	}
}

// uri checks a credential URI against the bundled providers' path shapes
// (the compiler checks only the generic grammar, D90: a provider interprets
// its own paths), and says what cannot be checked offline.
func (l *linter) uri(d *policyfile.Document, field, raw string, aws bool) {
	u, err := credentialuri.Parse(raw)
	if err != nil {
		return // the schema and the compiler report it
	}
	switch u.Provider {
	case credentialuri.ProviderK8s:
		var ns, name, key string
		if aws {
			ref, err := credentialuri.ParseK8sSecret(u)
			if err != nil {
				l.add(CredentialURI, d, field, "%s: %v; the provider refuses it (REQUEST_INVALID)", raw, err)
				return
			}
			ns, name = ref.Namespace, ref.Name
			key = credprovider.StaticAccessKeyIDKey + " and " + credprovider.StaticSecretAccessKeyKey
		} else {
			ref, err := credentialuri.ParseK8sSecretKey(u)
			if err != nil {
				l.add(CredentialURI, d, field, "%s: %v; the provider refuses it (REQUEST_INVALID)", raw, err)
				return
			}
			ns, name, key = ref.Namespace, ref.Name, ref.Key
		}
		l.add(CredentialLabel, d, field, "Secret %s/%s (%s) is served only if the grant table lets the Sandbox's namespace read namespace %s (D91: nothing is granted by default, not even the policy's own namespace) and the Secret carries the label boxe.dev/credential: \"true\" (D11); without either every request this rule allows gets 403 credential_refused. Not checkable offline",
			ns, name, key, ns)
	case credentialuri.ProviderAWS:
		if !aws {
			l.add(CredentialURI, d, field, "%s: provider %s serves only FetchAWSCredentials (resignAwsSigV4), so every request carrying the header gets 403 credential_refused (PROVIDER_RPC_NOT_SERVED)", raw, u.Provider)
			return
		}
		if _, err := credentialuri.ParseAWSRole(u); err != nil {
			l.add(CredentialURI, d, field, "%s: %v; the provider refuses it (REQUEST_INVALID)", raw, err)
		}
	default:
		l.add(CredentialProvider, d, field, "provider %s must be registered in boxe-system/boxe-install (credentialProviders), or every request this rule allows gets 403 credential_provider_unknown. Not checkable offline (D90)", u.Provider)
	}
}

func headerList(hs []v1alpha1.ReplaceHeader) string {
	names := make([]string, len(hs))
	for i, h := range hs {
		names[i] = h.Header
	}
	return strings.Join(names, ", ")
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
// on every replaceHeaders entry of d, whether or not the schema passed.
func (l *linter) headerChecks(d *policyfile.Document) {
	for i, rule := range d.Policy.Spec.Rules {
		var kind policy.RuleKind
		var e *v1alpha1.Effects
		switch {
		case rule.HTTP != nil:
			kind, e = policy.KindHTTP, rule.HTTP.Effects
		case rule.HTTPS != nil:
			kind, e = policy.KindHTTPS, rule.HTTPS.Effects
		}
		if e == nil {
			continue
		}
		for j, h := range e.ReplaceHeaders {
			field := fmt.Sprintf("spec.rules[%d].%s.effects.replaceHeaders[%d]", i, kind, j)
			if err := policy.CheckHeaderName(h.Header); err != nil {
				l.add(CredentialHeader, d, field+".header", "%q cannot carry a credential: %v (D52)", h.Header, err)
			}
			if err := policy.CheckPrefix(h.Prefix); err != nil {
				l.add(CredentialHeader, d, field+".prefix", "%v (D52)", err)
			}
		}
	}
}
