package egress

import (
	"strconv"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/yaml"

	"github.com/samueltorres/boxe/api/v1alpha1"
)

func TestCheckSchemaRevision(t *testing.T) {
	meta := func(a map[string]string) *metav1.ObjectMeta { return &metav1.ObjectMeta{Annotations: a} }
	key := v1alpha1.SchemaRevisionAnnotation
	for _, tc := range []struct {
		name string
		crd  *metav1.ObjectMeta
		ok   bool
	}{
		{"current", meta(map[string]string{key: strconv.Itoa(v1alpha1.SchemaRevision)}), true},
		{"newer", meta(map[string]string{key: strconv.Itoa(v1alpha1.SchemaRevision + 1)}), true},
		{"previous", meta(map[string]string{key: strconv.Itoa(v1alpha1.SchemaRevision - 1)}), false},
		{"older", meta(map[string]string{key: "1"}), false},
		{"missing", meta(nil), false},
		{"empty", meta(map[string]string{key: ""}), false},
		{"unreadable", meta(map[string]string{key: "two"}), false},
		{"no CRD", nil, false},
	} {
		if err := checkSchemaRevision(tc.crd); (err == nil) != tc.ok {
			t.Errorf("%s: err = %v, want ok %v", tc.name, err, tc.ok)
		}
	}
}

func TestDecodePolicy(t *testing.T) {
	decode := func(manifest string) (*v1alpha1.EgressPolicy, []string) {
		u := &unstructured.Unstructured{}
		if err := yaml.Unmarshal([]byte(manifest), &u.Object); err != nil {
			t.Fatal(err)
		}
		return decodePolicy(u)
	}
	p, problems := decode(`
apiVersion: boxe.samueltorres.github.io/v1alpha1
kind: EgressPolicy
metadata: {name: a, namespace: team, annotations: {note: hello}}
spec:
  sandboxSelector: {matchLabels: {a: b}}
  enforcementMode: Enforce
  rules:
  - https: {hosts: [api.example.com], routes: [{methods: [GET], paths: [/a], caseInsensitive: true}]}
  - http: {hosts: [a.example.com], routes: []}
status:
  conditions: [{type: Accepted, status: "True", reason: Accepted, message: ok, lastTransitionTime: "2026-11-29T00:00:00Z"}]
`)
	if len(problems) != 0 || p.Name != "a" || p.Spec.Rules[1].HTTP.Routes == nil || len(p.Spec.Rules[1].HTTP.Routes) != 0 {
		t.Fatalf("known fields: %v %+v", problems, p.Spec)
	}
	for _, tc := range []struct{ name, rule, field string }{
		{"unknown rule field", `- https: {hosts: [api.example.com], futureField: true}`, "futureField"},
		{"unknown route field", `- https: {hosts: [api.example.com], routes: [{methods: [GET], headers: [x]}]}`, "headers"},
		{"unknown rule kind", `- grpc: {hosts: [api.example.com]}`, "grpc"},
	} {
		p, problems := decode(`
apiVersion: boxe.samueltorres.github.io/v1alpha1
kind: EgressPolicy
metadata: {name: b, namespace: team}
spec:
  sandboxSelector: {}
  rules:
  ` + tc.rule + `
`)
		if len(problems) == 0 || !strings.Contains(strings.Join(problems, " "), tc.field) {
			t.Errorf("%s: problems %v, want one naming %s", tc.name, problems, tc.field)
		}
		if p.Name != "b" || p.Namespace != "team" {
			t.Errorf("%s: lost the name: %+v", tc.name, p.ObjectMeta)
		}
	}
	// A type mismatch still keeps the name, so the policy is rejected.
	p, problems = decode(`
apiVersion: boxe.samueltorres.github.io/v1alpha1
kind: EgressPolicy
metadata: {name: c, namespace: team}
spec: {sandboxSelector: {}, rules: 7}
`)
	if len(problems) == 0 || p.Name != "c" {
		t.Errorf("type mismatch: %v %+v", problems, p.ObjectMeta)
	}
}
