package credprovider

import (
	"fmt"
	"os"
	"sort"

	"k8s.io/apimachinery/pkg/util/validation"
	"sigs.k8s.io/yaml"
)

// The namespace policy of the k8s provider, as Agent Substrate's
// k8s-credential-provider-namespace-policy with a Sandbox namespace in
// place of an atespace: which namespaces' Secrets the Sandboxes of each
// namespace may read. Default deny: a namespace absent from the policy, or
// a Secret namespace not listed for it, is refused. Read once at start
// from the ConfigMap boxe-credprovider-k8s-namespace-policy (key
// namespace-policy.yaml); edit it, then restart the provider.
const (
	NamespacePolicyConfigMap = "boxe-credprovider-k8s-namespace-policy"
	NamespacePolicyKey       = "namespace-policy.yaml"
)

type namespacePolicyFile struct {
	Policies []namespacePolicy `json:"policies"`
}

type namespacePolicy struct {
	// Namespace is the Sandboxes' namespace.
	Namespace         string   `json:"namespace"`
	AllowedNamespaces []string `json:"allowedNamespaces"`
	// SecretSelector, when set, narrows the grant to Secrets in every
	// allowed namespace that carry all of its labels. Unset, or empty,
	// grants every Secret there.
	SecretSelector *secretSelector `json:"secretSelector,omitempty"`
}

type secretSelector struct {
	MatchLabels map[string]string `json:"matchLabels,omitempty"`
}

func (s *secretSelector) labels() map[string]string {
	if s == nil {
		return nil
	}
	return s.MatchLabels
}

// grant is one policy's grant in one namespace; labels is empty when it is
// not narrowed by label.
type grant struct{ labels map[string]string }

// NamespacePolicy maps a Sandbox namespace to the Secret namespaces it may
// read and the grants that apply there. Each policy contributes its own
// grant and they are OR-ed; within a grant every selector label must match.
type NamespacePolicy struct {
	allowed map[string]map[string][]grant
}

// LoadNamespacePolicy reads the policy file at path. A missing file is an
// empty policy, which grants nothing; a file that does not parse, strictly,
// or breaks a rule is an error, and the provider does not start.
func LoadNamespacePolicy(path string) (*NamespacePolicy, error) {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return &NamespacePolicy{allowed: map[string]map[string][]grant{}}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading namespace policy %q: %w", path, err)
	}
	return ParseNamespacePolicy(data)
}

// ParseNamespacePolicy parses a namespace policy strictly: a typo such as
// matchLabel, or an unsupported field such as matchExpressions, fails
// rather than parse as an empty selector, which would grant every Secret.
func ParseNamespacePolicy(data []byte) (*NamespacePolicy, error) {
	var file namespacePolicyFile
	if err := yaml.UnmarshalStrict(data, &file); err != nil {
		return nil, fmt.Errorf("parsing namespace policy: %w", err)
	}
	allowed := map[string]map[string][]grant{}
	for i, p := range file.Policies {
		if len(validation.IsDNS1123Label(p.Namespace)) != 0 {
			return nil, fmt.Errorf("namespace policy %d: namespace %q must be a namespace (a DNS-1123 label)", i, p.Namespace)
		}
		for _, ns := range p.AllowedNamespaces {
			if len(validation.IsDNS1123Label(ns)) != 0 {
				return nil, fmt.Errorf("namespace policy %d: allowed namespace %q must be a namespace (a DNS-1123 label)", i, ns)
			}
		}
		// A malformed label can never match, so it would narrow the
		// grant to nothing and look as if the policy were ignored.
		for k, v := range p.SecretSelector.labels() {
			if len(validation.IsQualifiedName(k)) != 0 {
				return nil, fmt.Errorf("namespace policy %d: invalid label key %q", i, k)
			}
			if len(validation.IsValidLabelValue(v)) != 0 {
				return nil, fmt.Errorf("namespace policy %d: invalid label value %q for key %q", i, v, k)
			}
		}
		set := allowed[p.Namespace]
		if set == nil {
			set = map[string][]grant{}
			allowed[p.Namespace] = set
		}
		// Each policy keeps its own grant: merging would AND separate
		// policies' selectors, and let a narrow policy take away what a
		// broad one granted.
		g := grant{labels: map[string]string{}}
		for k, v := range p.SecretSelector.labels() {
			g.labels[k] = v
		}
		for _, ns := range p.AllowedNamespaces {
			set[ns] = append(set[ns], g)
		}
	}
	return &NamespacePolicy{allowed: allowed}, nil
}

// Grants is the policy as namespace -> sorted Secret namespaces, for logs.
func (a *NamespacePolicy) Grants() map[string][]string {
	if a == nil {
		return nil
	}
	out := make(map[string][]string, len(a.allowed))
	for sbx, namespaces := range a.allowed {
		list := make([]string, 0, len(namespaces))
		for ns := range namespaces {
			list = append(list, ns)
		}
		sort.Strings(list)
		out[sbx] = list
	}
	return out
}

// Allowed reports whether Sandboxes of sandboxNS may resolve Secrets in
// secretNS at all, before anything is read.
func (a *NamespacePolicy) Allowed(sandboxNS, secretNS string) bool {
	if a == nil {
		return false
	}
	return len(a.allowed[sandboxNS][secretNS]) > 0
}

// AllowedSecret reports whether Sandboxes of sandboxNS may resolve a Secret
// with these labels in secretNS: some grant there has no selector, or a
// selector whose every label the Secret carries.
func (a *NamespacePolicy) AllowedSecret(sandboxNS, secretNS string, labels map[string]string) bool {
	if a == nil {
		return false
	}
	for _, g := range a.allowed[sandboxNS][secretNS] {
		match := true
		for k, want := range g.labels {
			if got, ok := labels[k]; !ok || got != want {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}
