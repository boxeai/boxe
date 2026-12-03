package sandboxreconcile

import (
	"bytes"
	"os"
	"slices"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	utilyaml "k8s.io/apimachinery/pkg/util/yaml"
)

// TestBoxeControllerCannotImpersonate holds D105: boxe-controller's
// ClusterRole has no impersonate rule, no wildcard verb, resource or group,
// and on claims no update or patch (it never adopts). The manifest binds
// it to that ClusterRole only.
func TestBoxeControllerCannotImpersonate(t *testing.T) {
	b, err := os.ReadFile("../../bin/chart/boxe/templates/boxe-controller.yaml")
	if err != nil {
		t.Fatal(err)
	}
	dec := utilyaml.NewYAMLOrJSONDecoder(bytes.NewReader(b), 4096)
	var roles, bindings int
	for {
		var u unstructured.Unstructured
		if err := dec.Decode(&u.Object); err != nil {
			break
		}
		switch u.GetKind() {
		case "ClusterRole", "Role":
			roles++
			var r rbacv1.ClusterRole
			if err := runtime.DefaultUnstructuredConverter.FromUnstructured(u.Object, &r); err != nil {
				t.Fatal(err)
			}
			if r.AggregationRule != nil {
				t.Error("an aggregated role can gain any rule")
			}
			for _, rule := range r.Rules {
				for _, v := range rule.Verbs {
					if v == "impersonate" || v == "*" || v == "escalate" || v == "bind" {
						t.Errorf("rule %+v grants %s", rule, v)
					}
				}
				if slices.Contains(rule.Resources, "*") || slices.Contains(rule.APIGroups, "*") {
					t.Errorf("rule %+v has a wildcard", rule)
				}
				for _, res := range rule.Resources {
					if res == "users" || res == "groups" || res == "serviceaccounts" || res == "userextras" || res == "uids" {
						t.Errorf("rule %+v names %s", rule, res)
					}
				}
				if slices.Contains(rule.Resources, "sandboxclaims") && (slices.Contains(rule.Verbs, "update") || slices.Contains(rule.Verbs, "patch")) {
					t.Errorf("rule %+v may change a claim", rule)
				}
			}
		case "ClusterRoleBinding", "RoleBinding":
			bindings++
			ref, _, _ := unstructured.NestedString(u.Object, "roleRef", "name")
			if ref != "boxe-controller" {
				t.Errorf("binding to %s", ref)
			}
		}
	}
	if roles != 1 || bindings != 1 {
		t.Fatalf("%d roles and %d bindings, want one each", roles, bindings)
	}
}
