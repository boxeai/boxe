package lint

import (
	"fmt"
	"slices"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"

	"github.com/boxeai/boxe/api/v1alpha1"
	"github.com/boxeai/boxe/internal/credentialuri"
	"github.com/boxeai/boxe/internal/policy"
	"github.com/boxeai/boxe/internal/policyfile"
)

// ClusterContext holds live cluster facts for "boxectl lint --cluster".
// Every field is optional; nil maps/slices skip the corresponding check.
type ClusterContext struct {
	// RegisteredProviders is the set of provider names registered in
	// boxe-system/boxe-install's credentialProviders.
	RegisteredProviders map[string]bool
	// ClassLabels holds the rendered selection label sets (boxe.dev/class +
	// spec.labels) for every SandboxClass in the cluster.
	ClassLabels []map[string]string
	// SandboxLabels maps namespace -> selection label sets of live Sandboxes
	// in that namespace (including boxe.dev/sandbox).
	SandboxLabels map[string][]map[string]string
	// NamespaceFenced maps namespace -> whether the namespace has both
	// boxe.dev/enabled=true and boxe.dev/fenced=true.
	NamespaceFenced map[string]bool
}

// RunWithCluster runs every offline lint check on set plus the cluster-aware
// checks (BX401-BX403) when cc is non-nil.
func RunWithCluster(set *policyfile.Set, cc *ClusterContext) []Finding {
	findings := Run(set)
	if cc == nil {
		return findings
	}

	// When we know the registered providers from boxe-install, BX401 replaces
	// the offline "not checkable offline" info BX308.
	if cc.RegisteredProviders != nil {
		findings = slices.DeleteFunc(findings, func(f Finding) bool {
			return f.Code == CredentialProvider.Code
		})
	}

	l := newLinter(set)
	for _, f := range findings {
		l.put(f)
	}
	for _, d := range set.Documents {
		if d.Policy == nil {
			continue
		}
		if cc.RegisteredProviders != nil {
			l.checkClusterProviders(d, cc.RegisteredProviders)
		}
		if cc.ClassLabels != nil {
			l.checkClusterSelector(d, cc)
		}
		if fenced, ok := cc.NamespaceFenced[d.Policy.Namespace]; ok && !fenced {
			l.add(ClusterNamespaceUnfenced, d, "metadata.namespace",
				"namespace %s does not have boxe.ai/enabled=true: Sandboxes cannot run here yet",
				d.Policy.Namespace)
		}
	}

	return l.sorted()
}

func (l *linter) checkClusterProviders(d *policyfile.Document, registered map[string]bool) {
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
		field := fmt.Sprintf("spec.rules[%d].%s.effects", i, kind)
		for j, h := range e.ReplaceHeaders {
			if h.CredentialURI == "" {
				continue
			}
			l.checkClusterURI(d, fmt.Sprintf("%s.replaceHeaders[%d].credentialUri", field, j), h.CredentialURI, registered)
		}
		if a := e.ResignAWSSigV4; a != nil && a.CredentialURI != "" {
			l.checkClusterURI(d, field+".resignAwsSigV4.credentialUri", a.CredentialURI, registered)
		}
	}
}

func (l *linter) checkClusterURI(d *policyfile.Document, field, raw string, registered map[string]bool) {
	u, err := credentialuri.Parse(raw)
	if err != nil {
		return
	}
	if !registered[u.Provider] {
		l.add(ClusterProviderMissing, d, field,
			"provider %s is not registered in boxe-system/boxe-install credentialProviders: every request this rule allows will get 500 credential_provider_unknown",
			u.Provider)
	}
}

func (l *linter) checkClusterSelector(d *policyfile.Document, cc *ClusterContext) {
	sel, err := metav1.LabelSelectorAsSelector(&d.Policy.Spec.SandboxSelector)
	if err != nil {
		return // schema/compile already reports invalid selectors
	}
	for _, cls := range cc.ClassLabels {
		if sel.Matches(labels.Set(cls)) {
			return
		}
	}
	for _, sb := range cc.SandboxLabels[d.Policy.Namespace] {
		if sel.Matches(labels.Set(sb)) {
			return
		}
	}
	l.add(ClusterSelectorUnmatched, d, "spec.sandboxSelector",
		"sandboxSelector matches no SandboxClass and no Sandbox in namespace %s", d.Policy.Namespace)
}
