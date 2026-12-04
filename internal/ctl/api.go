package ctl

import (
	"bytes"
	"errors"
	"fmt"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/yaml"

	"github.com/samueltorres/boxe/api/v1alpha1"
	"github.com/samueltorres/boxe/internal/lint"
	"github.com/samueltorres/boxe/internal/policy"
	"github.com/samueltorres/boxe/internal/policyfile"
)

// The entry points boxectl console uses, so it explains and lints
// a cluster's policies with the code boxectl explain and lint use. The
// objects go through the same loader as -f files, so a policy the API server
// would refuse is reported, not decided from.

// Explanation is what explain reports for one request (boxectl explain -o json).
type Explanation = explanation

// ExplainPolicies decides request for a Sandbox with namespace and labels,
// over policies, as the Egress Gateway would. request is "<METHOD> <URL>" or
// "TLS <host>[:<port>]". invalid is non-empty when a policy could not be held
// by a cluster; no decision is made then.
func ExplainPolicies(policies []*v1alpha1.EgressPolicy, namespace string, labels map[string]string, request string, asEnforce bool) (ex Explanation, invalid []lint.Finding, err error) {
	method, target, ok := strings.Cut(strings.TrimSpace(request), " ")
	if !ok || strings.TrimSpace(target) == "" {
		return Explanation{}, nil, errors.New("give the request as <METHOD> <URL> or TLS <host>[:<port>]")
	}
	req, err := parseRequest(method, strings.TrimSpace(target))
	if err != nil {
		return Explanation{}, nil, err
	}
	l, err := loadObjects(policies, namespace)
	if err != nil {
		return Explanation{}, nil, err
	}
	if len(l.invalid) > 0 {
		return Explanation{}, l.invalid, nil
	}
	if labels == nil {
		labels = map[string]string{}
	}
	return explain(l, sandbox{Namespace: namespace, Labels: labels}, req, asEnforce), nil, nil
}

// LintPolicies runs every boxectl lint check over policies. invalid is what
// the API server would refuse; findings includes it.
func LintPolicies(policies []*v1alpha1.EgressPolicy) (invalid, findings []lint.Finding, err error) {
	l, err := loadObjects(policies, "default")
	if err != nil {
		return nil, nil, err
	}
	if len(l.set.Documents) == 0 {
		return nil, nil, nil
	}
	return l.invalid, lint.Run(l.set), nil
}

// loadObjects writes policies as one multi-document manifest and loads it as
// boxectl loads -f -: schema and CEL checks, unknown fields refused, the
// schema sentinel dropped. Only what a person writes is kept: name,
// namespace, labels, annotations and spec.
func loadObjects(policies []*v1alpha1.EgressPolicy, namespace string) (*loaded, error) {
	if len(policies) == 0 {
		return &loaded{set: &policyfile.Set{}}, nil
	}
	var b bytes.Buffer
	for _, p := range policies {
		if p == nil {
			continue
		}
		doc := v1alpha1.EgressPolicy{
			TypeMeta: metav1.TypeMeta{APIVersion: v1alpha1.GroupVersion.String(), Kind: "EgressPolicy"},
			ObjectMeta: metav1.ObjectMeta{Name: p.Name, Namespace: p.Namespace,
				Labels: p.Labels, Annotations: p.Annotations},
			Spec: p.Spec,
		}
		y, err := yaml.Marshal(&doc)
		if err != nil {
			return nil, fmt.Errorf("EgressPolicy %s/%s: %w", p.Namespace, p.Name, err)
		}
		// A status written as {} would be an unknown empty object to the
		// schema check; the policy as written has none.
		y = bytes.ReplaceAll(y, []byte("\nstatus: {}\n"), []byte("\n"))
		b.WriteString("---\n")
		b.Write(y)
	}
	return load([]string{"-"}, &b, namespace, policy.DefaultInstall())
}
