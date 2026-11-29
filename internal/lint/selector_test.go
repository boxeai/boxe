package lint

import (
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/yaml"
)

func TestOverlap(t *testing.T) {
	cases := []struct {
		a, b    string
		overlap bool
	}{
		{`{}`, `{}`, true},
		{`{}`, `{matchLabels: {app: a}}`, true},
		{`{matchLabels: {app: a}}`, `{matchLabels: {app: b}}`, false},
		{`{matchLabels: {app: a}}`, `{matchLabels: {app: a, tier: x}}`, true},
		{`{matchLabels: {app: a}}`, `{matchLabels: {tier: x}}`, true},
		{`{matchLabels: {app: a}}`, `{matchExpressions: [{key: app, operator: NotIn, values: [a]}]}`, false},
		{`{matchLabels: {app: a}}`, `{matchExpressions: [{key: app, operator: NotIn, values: [b]}]}`, true},
		{`{matchLabels: {app: a}}`, `{matchExpressions: [{key: app, operator: DoesNotExist}]}`, false},
		{`{matchExpressions: [{key: app, operator: Exists}]}`, `{matchExpressions: [{key: app, operator: DoesNotExist}]}`, false},
		{`{matchExpressions: [{key: app, operator: Exists}]}`, `{matchExpressions: [{key: app, operator: NotIn, values: [x, x1]}]}`, true},
		{`{matchExpressions: [{key: app, operator: In, values: [a, b]}]}`, `{matchExpressions: [{key: app, operator: In, values: [b, c]}]}`, true},
		{`{matchExpressions: [{key: app, operator: In, values: [a, b]}]}`, `{matchExpressions: [{key: app, operator: In, values: [c]}]}`, false},
		{`{matchExpressions: [{key: app, operator: In, values: [a, b]}]}`, `{matchExpressions: [{key: app, operator: NotIn, values: [a, b]}]}`, false},
		// NotIn and DoesNotExist both admit a Sandbox without the key.
		{`{matchExpressions: [{key: app, operator: NotIn, values: [a]}]}`, `{matchExpressions: [{key: app, operator: DoesNotExist}]}`, true},
	}
	for _, c := range cases {
		var a, b metav1.LabelSelector
		if err := yaml.UnmarshalStrict([]byte(c.a), &a); err != nil {
			t.Fatal(err)
		}
		if err := yaml.UnmarshalStrict([]byte(c.b), &b); err != nil {
			t.Fatal(err)
		}
		for _, order := range [][2]*metav1.LabelSelector{{&a, &b}, {&b, &a}} {
			w, got, err := Overlap(order[0], order[1])
			if err != nil {
				t.Fatalf("%s / %s: %v", c.a, c.b, err)
			}
			if got != c.overlap {
				t.Errorf("Overlap(%s, %s) = %v (witness %v), want %v", c.a, c.b, got, w, c.overlap)
			}
		}
	}
	if _, _, err := Overlap(&metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{{Key: "a", Operator: "Near"}}}, &metav1.LabelSelector{}); err == nil {
		t.Error("an unparseable selector must be an error")
	}
}
