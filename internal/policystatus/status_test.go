package policystatus

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/samueltorres/boxe/api/v1alpha1"
	"github.com/samueltorres/boxe/internal/policy"
	"github.com/samueltorres/boxe/internal/policyschema"
)

func pol(ns, name string, labels map[string]string, rules ...v1alpha1.EgressRule) *v1alpha1.EgressPolicy {
	return &v1alpha1.EgressPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, Generation: 3},
		Spec:       v1alpha1.EgressPolicySpec{SandboxSelector: metav1.LabelSelector{MatchLabels: labels}, Rules: rules},
	}
}

func https(host string, routes ...v1alpha1.Route) v1alpha1.EgressRule {
	r := v1alpha1.EgressRule{HTTPS: &v1alpha1.HTTPSRule{Hosts: []v1alpha1.HostPattern{v1alpha1.HostPattern(host)}}}
	if routes != nil {
		r.HTTPS.Routes = routes
	}
	return r
}

func pass(host string) v1alpha1.EgressRule {
	return v1alpha1.EgressRule{TLSPassthrough: &v1alpha1.TLSPassthroughRule{Hosts: []v1alpha1.HostPattern{v1alpha1.HostPattern(host)}, Ports: []v1alpha1.Port{443}}}
}

func ref(ns, name string) policy.PolicyRef { return policy.PolicyRef{Namespace: ns, Name: name} }

func TestCompute(t *testing.T) {
	coding := map[string]string{"boxe.dev/profile": "coding"}
	build := map[string]string{"boxe.dev/profile": "build"}
	auditP := pol("team", "audit", coding, https("a.example.com"))
	auditP.Spec.EnforcementMode = v1alpha1.EnforcementModeAudit
	// Shadowed by team/ok's api.example.com for the coding Sandbox.
	shadowed := pol("team", "audit-shadowed", coding, https("free.example.com"), https("api.example.com"))
	shadowed.Spec.EnforcementMode = v1alpha1.EnforcementModeAudit
	badRoute := pol("team", "bad-route", coding, https("ok.example.com"),
		https("b.example.com", v1alpha1.Route{Methods: []v1alpha1.Method{"GET"}}, v1alpha1.Route{Methods: []v1alpha1.Method{"GET"}, Paths: []string{"/a/**/b"}}))
	badSel := pol("team", "bad-selector", nil, https("s.example.com"))
	badSel.Spec.SandboxSelector = metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{{Key: "k", Operator: "Bogus"}}}
	in := Input{
		Policies: []*v1alpha1.EgressPolicy{
			pol("team", "ok", coding, https("api.example.com")),
			auditP,
			shadowed,
			badRoute,
			// conflict-a and conflict-b conflict where both select a Sandbox:
			// only the coding Sandbox; build selects conflict-b alone.
			pol("team", "conflict-a", coding, https("x.example.com")),
			pol("team", "conflict-b", nil, pass("x.example.com")),
			pol("team", "unknown-field", coding, https("u.example.com")),
			badSel,
			// Another namespace's identical labels select nothing here.
			pol("other", "conflict-c", nil, https("x.example.com")),
		},
		Invalid:    map[policy.PolicyRef][]string{ref("team", "unknown-field"): {"fields this gateway does not know: spec.rules[0].https.future"}},
		Selections: []Selection{{Namespace: "team", Labels: coding}, {Namespace: "team", Labels: build}},
	}
	got := Compute(in)
	check := func(name string, accepted bool, reason string, contains ...string) {
		t.Helper()
		st, ok := got[ref("team", name)]
		if !ok {
			t.Fatalf("%s: no status", name)
		}
		if st.Accepted != accepted || st.Reason != reason {
			t.Errorf("%s: accepted=%v reason=%s, want %v %s (%s)", name, st.Accepted, st.Reason, accepted, reason, st.Message)
		}
		for _, c := range contains {
			if !strings.Contains(st.Message, c) {
				t.Errorf("%s: message %q lacks %q", name, st.Message, c)
			}
		}
	}
	check("ok", true, "Accepted", "valid")
	check("audit", true, "Accepted", "Audit", "No Enforce or rejected rule decides any of its hosts")
	// D41 as amended: a shadowed Audit rule is named, never silently inert.
	check("audit-shadowed", true, "Accepted", "For 1 Sandbox running now",
		"rules[1].https api.example.com:443 is decided by Enforce rule team/ok rules[0].https api.example.com:443",
		"Switching this policy to Enforce")
	if m := got[ref("team", "audit-shadowed")].Message; strings.Contains(m, "free.example.com") {
		t.Errorf("an unshadowed rule is reported: %s", m)
	}
	if got[ref("team", "audit")].Mode != v1alpha1.EnforcementModeAudit || got[ref("team", "ok")].Mode != v1alpha1.EnforcementModeEnforce {
		t.Errorf("modes %+v", got)
	}
	// D22: the message names the rule and routes[i] with the compile error.
	check("bad-route", false, "Invalid", "spec.rules[1].https.routes[1]", `"/a/**/b"`, "keeps denying the hosts it names")
	check("conflict-a", false, "Conflict", "rejected for 1 Sandbox it selects", "x.example.com:443 is named by https (team/conflict-a rules[0]), tlsPassthrough (team/conflict-b rules[0])")
	check("conflict-b", false, "Conflict", "rejected for 1 Sandbox")
	check("unknown-field", false, "Invalid", "fields this gateway does not know")
	check("bad-selector", false, "Invalid", "spec.sandboxSelector", "selects no Sandbox")
	if st := got[ref("other", "conflict-c")]; !st.Accepted {
		t.Errorf("a policy of another namespace was rejected: %+v", st)
	}

	in.SchemaErr = errors.New("CRD egresspolicies.boxe.samueltorres.github.io has schema revision 1, older than this gateway's 2")
	for r, st := range Compute(in) {
		if st.Accepted || st.Reason != v1alpha1.ReasonSchemaOutdated || !strings.Contains(st.Message, "revision 1") {
			t.Errorf("%s under schema skew: %+v", r, st)
		}
	}
}

type patchLog struct {
	patches map[policy.PolicyRef][]byte
	fail    bool
}

func (l *patchLog) patch(_ context.Context, r policy.PolicyRef, b []byte) error {
	if l.fail {
		return errors.New("forbidden")
	}
	l.patches[r] = b
	return nil
}

func TestControllerSync(t *testing.T) {
	coding := map[string]string{"boxe.dev/profile": "coding"}
	ok := pol("team", "ok", coding, https("api.example.com"))
	a := pol("team", "a", coding, https("x.example.com"))
	b := pol("team", "b", coding, pass("x.example.com"))
	in := Input{Policies: []*v1alpha1.EgressPolicy{ok, a, b}, Selections: []Selection{{Namespace: "team", Labels: coding}}}
	reg := prometheus.NewRegistry()
	m := NewMetrics(reg)
	log := &patchLog{patches: map[policy.PolicyRef][]byte{}}
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	c := &Controller{Source: func() (Input, error) { return in, nil }, Patch: log.patch, Metrics: m,
		Log: slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)), Now: func() time.Time { return now }}
	c.Sync(context.Background())
	if c.Ready() != nil || len(log.patches) != 3 {
		t.Fatalf("ready %v, %d patches", c.Ready(), len(log.patches))
	}
	var body struct {
		Status v1alpha1.EgressPolicyStatus `json:"status"`
	}
	if err := json.Unmarshal(log.patches[ref("team", "a")], &body); err != nil {
		t.Fatal(err)
	}
	cond := body.Status.Conditions
	if body.Status.ObservedGeneration != 3 || len(cond) != 1 || cond[0].Type != "Accepted" || cond[0].Status != metav1.ConditionFalse ||
		cond[0].Reason != "Conflict" || cond[0].ObservedGeneration != 3 || !cond[0].LastTransitionTime.Time.Equal(now) {
		t.Fatalf("status patch %+v", body.Status)
	}
	if v := testutil.ToFloat64(m.Policies.WithLabelValues("rejected", "Conflict", "Enforce")); v != 2 {
		t.Errorf("rejected Conflict gauge %v, want 2", v)
	}
	if v := testutil.ToFloat64(m.Policies.WithLabelValues("accepted", "Accepted", "Enforce")); v != 1 {
		t.Errorf("accepted gauge %v, want 1", v)
	}
	if v := testutil.ToFloat64(m.Policies.WithLabelValues("rejected", "Invalid", "Audit")); v != 0 {
		t.Errorf("zero series %v", v)
	}

	// Written status, read back: nothing changes, nothing is written.
	for _, p := range in.Policies {
		var s struct {
			Status v1alpha1.EgressPolicyStatus `json:"status"`
		}
		_ = json.Unmarshal(log.patches[ref(p.Namespace, p.Name)], &s)
		p.Status = s.Status
	}
	log.patches = map[policy.PolicyRef][]byte{}
	now = now.Add(time.Hour)
	c.Sync(context.Background())
	if len(log.patches) != 0 {
		t.Fatalf("unchanged status rewritten: %v", log.patches)
	}

	// b is fixed: a and b become Accepted with a new transition time; ok
	// is left alone.
	b.Spec.Rules = []v1alpha1.EgressRule{pass("y.example.com")}
	b.Generation = 4
	c.Sync(context.Background())
	if len(log.patches) != 2 {
		t.Fatalf("%d patches after the fix, want 2", len(log.patches))
	}
	_ = json.Unmarshal(log.patches[ref("team", "a")], &body)
	if body.Status.Conditions[0].Status != metav1.ConditionTrue || !body.Status.Conditions[0].LastTransitionTime.Time.Equal(now) {
		t.Fatalf("after the fix %+v", body.Status)
	}
	_ = json.Unmarshal(log.patches[ref("team", "b")], &body)
	if body.Status.ObservedGeneration != 4 {
		t.Fatalf("observedGeneration %d", body.Status.ObservedGeneration)
	}
	if v := testutil.ToFloat64(m.Policies.WithLabelValues("rejected", "Conflict", "Enforce")); v != 0 {
		t.Errorf("rejected gauge %v after the fix", v)
	}

	// Schema skew: the gauge, and every policy rejected.
	in.SchemaErr = errors.New("CRD has no annotation")
	c.Sync(context.Background())
	if testutil.ToFloat64(m.SchemaOutdated) != 1 || testutil.ToFloat64(m.Policies.WithLabelValues("rejected", "SchemaOutdated", "Enforce")) != 3 {
		t.Errorf("schema skew metrics")
	}

	// The schema sentinel missing or pruned (D80): the gauge, and every
	// policy rejected; the sentinel itself gets no status.
	in.SchemaErr = nil
	in.SentinelErr = errors.New("EgressPolicy schema sentinel missing or pruned: spec.rules[0].http.routes absent")
	sentinel := v1alpha1.SchemaSentinel()
	in.Policies = append(in.Policies, sentinel)
	c.Sync(context.Background())
	if testutil.ToFloat64(m.SentinelInvalid) != 1 || testutil.ToFloat64(m.SchemaOutdated) != 0 ||
		testutil.ToFloat64(m.Policies.WithLabelValues("rejected", v1alpha1.ReasonSchemaSentinelInvalid, "Enforce")) != 3 {
		t.Errorf("sentinel metrics")
	}
	if _, ok := log.patches[ref(sentinel.Namespace, sentinel.Name)]; ok {
		t.Errorf("a status was written to the sentinel")
	}
	for _, p := range in.Policies {
		r := ref(p.Namespace, p.Name)
		if st := Compute(in)[r]; !policyschema.IsSentinel(r.Namespace, r.Name) && (st.Accepted || st.Reason != v1alpha1.ReasonSchemaSentinelInvalid || !strings.Contains(st.Message, "routes absent")) {
			t.Errorf("%v: %+v", r, st)
		}
	}
	in.SentinelErr = nil
	in.Policies = in.Policies[:len(in.Policies)-1]
	c.Sync(context.Background())
	if testutil.ToFloat64(m.SentinelInvalid) != 0 {
		t.Errorf("sentinel gauge not cleared")
	}

	// A failed write leaves the controller unready; an unreadable source too.
	log.fail = true
	in.SchemaErr = nil
	c.Sync(context.Background())
	if c.Ready() == nil || testutil.ToFloat64(m.Writes.WithLabelValues("error")) == 0 {
		t.Errorf("failed writes not reported")
	}
	c.Source = func() (Input, error) { return Input{}, errors.New("not synced") }
	c.Sync(context.Background())
	if c.Ready() == nil || testutil.ToFloat64(m.Syncs.WithLabelValues("unready")) != 1 {
		t.Errorf("unready source not reported")
	}
}
