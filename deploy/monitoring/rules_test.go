package monitoring

import (
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"sigs.k8s.io/yaml"

	"github.com/samueltorres/boxe/internal/certminter"
	"github.com/samueltorres/boxe/internal/decisionlog"
	"github.com/samueltorres/boxe/internal/egress"
	"github.com/samueltorres/boxe/internal/gatewayfresh"
	"github.com/samueltorres/boxe/internal/identity"
	"github.com/samueltorres/boxe/internal/ingress"
	"github.com/samueltorres/boxe/internal/ingressstatus"
	"github.com/samueltorres/boxe/internal/nodeagent"
	"github.com/samueltorres/boxe/internal/policystatus"
)

type rule struct {
	Alert       string            `json:"alert"`
	Expr        string            `json:"expr"`
	For         string            `json:"for"`
	Labels      map[string]string `json:"labels"`
	Annotations map[string]string `json:"annotations"`
}

type prometheusRule struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Metadata   struct {
		Name      string            `json:"name"`
		Namespace string            `json:"namespace"`
		Labels    map[string]string `json:"labels"`
	} `json:"metadata"`
	Spec struct {
		Groups []struct {
			Name  string `json:"name"`
			Rules []rule `json:"rules"`
		} `json:"groups"`
	} `json:"spec"`
}

// family is what the code registers under one metric name: its label names
// and every label value it creates up front.
type family struct {
	labels map[string]bool
	values map[string]map[string]bool
}

// codeMetrics registers the metrics the rules may name, with the same
// constructors and prefix the components use, and reads back what exists.
func codeMetrics(t *testing.T) map[string]family {
	t.Helper()
	reg := prometheus.NewRegistry()
	certminter.NewMetrics(reg, certminter.IngressMetricsPrefix)
	egress.NewIngressLimitMetrics(reg)
	egress.NewCredentialMetrics(reg)
	egress.NewConnLogMetrics(reg)
	nodeagent.NewMetrics(reg)
	policystatus.NewMetrics(reg)
	ingressstatus.NewMetrics(reg)
	ingress.NewDeliveryLogLag(reg)
	for _, gw := range []string{"boxe-egress", "boxe-ingress"} {
		if _, err := gatewayfresh.StaleGauge(reg, gw); err != nil {
			t.Fatal(err)
		}
	}
	decisionlog.NewMetrics(reg, "boxe-egress")
	if _, err := identity.NewTokenHealth(nil, nil, reg, nil); err != nil {
		t.Fatal(err)
	}
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]family{}
	for _, mf := range mfs {
		f := family{labels: map[string]bool{}, values: map[string]map[string]bool{}}
		for _, m := range mf.GetMetric() {
			for _, lp := range m.GetLabel() {
				f.labels[lp.GetName()] = true
				if f.values[lp.GetName()] == nil {
					f.values[lp.GetName()] = map[string]bool{}
				}
				f.values[lp.GetName()][lp.GetValue()] = true
			}
		}
		out[mf.GetName()] = f
	}
	return out
}

var (
	selectorRe = regexp.MustCompile(`\b(boxe_[a-z0-9_]+)\s*(\{[^}]*\})?`)
	matcherRe  = regexp.MustCompile(`([a-zA-Z_][a-zA-Z0-9_]*)\s*(=~|!~|!=|=)\s*"([^"]*)"`)
	byRe       = regexp.MustCompile(`\b(?:by|without)\s*\(([^)]*)\)`)
	// Labels the scrape adds (target labels), not the code.
	targetLabels = map[string]bool{"namespace": true, "pod": true, "instance": true, "job": true, "container": true}
)

// TestRulesNameOnlyMetricsAndLabelsInTheCode: every boxe_ metric an alert
// expression names is registered by the code under that name, every label it
// matches or groups by is one of the metric's labels (or a scrape target
// label), and every value it matches is a value the code creates.
func TestRulesNameOnlyMetricsAndLabelsInTheCode(t *testing.T) {
	var pr prometheusRule
	if err := yaml.UnmarshalStrict(PrometheusRules, &pr); err != nil {
		t.Fatal(err)
	}
	if pr.APIVersion != "monitoring.coreos.com/v1" || pr.Kind != "PrometheusRule" {
		t.Fatalf("%s %s, want a monitoring.coreos.com/v1 PrometheusRule", pr.APIVersion, pr.Kind)
	}
	code := codeMetrics(t)
	guide, err := os.ReadFile("../../docs/guides/operations.md")
	if err != nil {
		t.Fatal(err)
	}
	anchors := headingAnchors(string(guide))
	var alerts []string
	for _, g := range pr.Spec.Groups {
		for _, r := range g.Rules {
			alerts = append(alerts, r.Alert)
			t.Run(r.Alert, func(t *testing.T) {
				for _, p := range ruleProblems(r, code, anchors) {
					t.Error(p)
				}
			})
		}
	}
	// Each condition the operations guide promises an alert for has one.
	for _, want := range []string{"BoxeIngressNewNamesRateLimited", "BoxeIngressLeafCapReached", "BoxeIngressLiveLeavesNearCap", "BoxeNodeAPIStale", "BoxeGatewayAPIStale",
		"BoxeEgressPolicySchemaGuardDenying", "BoxeIngressPolicySentinelInvalid", "BoxePoliciesRejected", "BoxeIdentityTokenNotReady",
		"BoxeCredentialProviderFailing", "BoxeDecisionLogLagging", "BoxeDecisionEventWriteErrors"} {
		if !slices.Contains(alerts, want) {
			t.Errorf("no alert %s", want)
		}
	}
}

// ruleProblems lists what is wrong with r.
func ruleProblems(r rule, code map[string]family, anchors map[string]bool) []string {
	var out []string
	errorf := func(format string, args ...any) { out = append(out, fmt.Sprintf(format, args...)) }
	if r.Alert == "" || r.Expr == "" {
		errorf("rule without alert or expr: %+v", r)
		return out
	}
	if s := r.Labels["severity"]; s != "warning" && s != "critical" {
		errorf("severity %q", s)
	}
	if r.Annotations["summary"] == "" || r.Annotations["description"] == "" {
		errorf("summary or description missing")
	}
	runbook := r.Annotations["runbook_url"]
	if file, anchor, ok := strings.Cut(runbook, "#"); !ok || file != "docs/guides/operations.md" || !anchors[anchor] {
		errorf("runbook_url %q is not a heading of docs/guides/operations.md", runbook)
	}
	sels := selectorRe.FindAllStringSubmatch(r.Expr, -1)
	if len(sels) == 0 {
		errorf("expr %q names no boxe metric", r.Expr)
		return out
	}
	used := map[string]bool{}
	for _, s := range sels {
		name := s[1]
		f, ok := code[name]
		if !ok {
			errorf("metric %s is not registered by the code", name)
			continue
		}
		used[name] = true
		for _, m := range matcherRe.FindAllStringSubmatch(s[2], -1) {
			label, op, value := m[1], m[2], m[3]
			if !f.labels[label] {
				errorf("%s has no label %q", name, label)
				continue
			}
			if op != "=" && op != "=~" {
				continue
			}
			for _, v := range strings.Split(value, "|") {
				if !f.values[label][v] {
					errorf("%s{%s} has no value %q in the code", name, label, v)
				}
			}
		}
	}
	for _, b := range byRe.FindAllStringSubmatch(r.Expr, -1) {
		for _, l := range strings.Split(b[1], ",") {
			l = strings.TrimSpace(l)
			if l == "" || targetLabels[l] {
				continue
			}
			found := false
			for name := range used {
				found = found || code[name].labels[l]
			}
			if !found {
				errorf("grouping label %q is neither a target label nor a label of %v", l, used)
			}
		}
	}
	return out
}

// headingAnchors returns GitHub's anchors for the Markdown headings of doc.
func headingAnchors(doc string) map[string]bool {
	out := map[string]bool{}
	strip := regexp.MustCompile(`[^a-z0-9 _-]`)
	for _, l := range strings.Split(doc, "\n") {
		if !strings.HasPrefix(l, "#") {
			continue
		}
		h := strings.ToLower(strings.TrimSpace(strings.TrimLeft(l, "#")))
		out[strings.ReplaceAll(strip.ReplaceAllString(h, ""), " ", "-")] = true
	}
	return out
}

// TestRuleChecksCatchMistakes: the checks above fail on a wrong metric, a
// wrong label and a wrong value, so a passing run means something.
func TestRuleChecksCatchMistakes(t *testing.T) {
	code := codeMetrics(t)
	anchors := map[string]bool{"runbook-ingress-minting-limits": true}
	base := rule{Alert: "X", Labels: map[string]string{"severity": "warning"},
		Annotations: map[string]string{"summary": "s", "description": "d", "runbook_url": "docs/guides/operations.md#runbook-ingress-minting-limits"}}
	for _, expr := range []string{
		`increase(boxe_ingress_certs_refusal_total{reason="rate_limited"}[5m]) > 0`,
		`increase(boxe_ingress_certs_refusals_total{cause="rate_limited"}[5m]) > 0`,
		`increase(boxe_ingress_certs_refusals_total{reason="rate_limit"}[5m]) > 0`,
		`increase(boxe_ingress_certs_refusals_total{reason=~"rate_limited|cap"}[5m]) > 0`,
		`sum by (result) (increase(boxe_ingress_certs_refusals_total[5m])) > 0`,
	} {
		r := base
		r.Expr = expr
		if len(ruleProblems(r, code, anchors)) == 0 {
			t.Errorf("no problem found in %q", expr)
		}
	}
}
