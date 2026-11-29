package lint

import (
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
		case rule.HTTPS != nil:
			r.kind, r.leg, hosts, ports, fallback, r.routes = policy.KindHTTPS, policy.LegTLS, rule.HTTPS.Hosts, rule.HTTPS.Ports, 443, rule.HTTPS.Routes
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
func (l *linter) credential(d *policyfile.Document, i int, r ruleInfo) {}
