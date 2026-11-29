package policyschema

import (
	"errors"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"

	"github.com/samueltorres/boxe/api/v1alpha1"
	"github.com/samueltorres/boxe/internal/policy"
)

// TestSentinelSelectsNothing: its selector matches no label set, its own
// labels included (it requires its key both to exist and not to exist).
func TestSentinelSelectsNothing(t *testing.T) {
	s := v1alpha1.SchemaSentinel()
	for _, labels := range []map[string]string{
		nil,
		{},
		{v1alpha1.SchemaSentinelLabel: "never"},
		{v1alpha1.SchemaSentinelLabel: ""},
		{v1alpha1.SchemaSentinelLabel: "never", "boxe.dev/profile": "coding"},
		{"boxe.dev/profile": "coding"},
	} {
		selected, errs := policy.Select([]*v1alpha1.EgressPolicy{s}, v1alpha1.SchemaSentinelNamespace, labels)
		if len(errs) != 0 {
			t.Fatalf("selector does not parse: %v", errs)
		}
		if len(selected) != 0 {
			t.Errorf("labels %v: the sentinel is selected", labels)
		}
	}
}

func TestCheckSentinel(t *testing.T) {
	if err := CheckSentinel(Sentinel()); err != nil {
		t.Fatalf("intact: %v", err)
	}
	if err := CheckSentinel(nil); !errors.Is(err, ErrSentinel) {
		t.Errorf("missing: %v", err)
	}

	// A newer sentinel adds a rule and a field: an older gateway still
	// trusts it (only what this build knows is checked).
	newer := Sentinel()
	rules := newer.Object["spec"].(map[string]any)["rules"].([]any)
	rules[1].(map[string]any)["https"].(map[string]any)["routes"].([]any)[0].(map[string]any)["headers"] = []any{"x"}
	newer.Object["spec"].(map[string]any)["rules"] = append(rules, map[string]any{"https": map[string]any{"hosts": []any{"sentinel.invalid"}, "futureEffect": map[string]any{"a": "b"}}})
	if err := CheckSentinel(newer); err != nil {
		t.Errorf("newer sentinel: %v", err)
	}

	for name, mutate := range map[string]func(o map[string]any){
		"route path altered": func(o map[string]any) {
			o["spec"].(map[string]any)["rules"].([]any)[0].(map[string]any)["http"].(map[string]any)["routes"].([]any)[0].(map[string]any)["paths"] = []any{"/other"}
		},
		"route method pruned": func(o map[string]any) {
			delete(o["spec"].(map[string]any)["rules"].([]any)[1].(map[string]any)["https"].(map[string]any)["routes"].([]any)[0].(map[string]any), "methods")
		},
		"replaceHeaders pruned": func(o map[string]any) {
			delete(o["spec"].(map[string]any)["rules"].([]any)[1].(map[string]any)["https"].(map[string]any)["effects"].(map[string]any), "replaceHeaders")
		},
		"sandboxJwt pruned": func(o map[string]any) {
			hs := o["spec"].(map[string]any)["rules"].([]any)[1].(map[string]any)["https"].(map[string]any)["effects"].(map[string]any)["replaceHeaders"].([]any)
			delete(hs[1].(map[string]any), "sandboxJwt")
		},
		"credentialUri altered": func(o map[string]any) {
			hs := o["spec"].(map[string]any)["rules"].([]any)[0].(map[string]any)["http"].(map[string]any)["effects"].(map[string]any)["replaceHeaders"].([]any)
			hs[0].(map[string]any)["credentialUri"] = "boxe-secret://other/a/b"
		},
		"rules reordered": func(o map[string]any) {
			r := o["spec"].(map[string]any)["rules"].([]any)
			r[0], r[1] = r[1], r[0]
		},
		"a route added": func(o map[string]any) {
			h := o["spec"].(map[string]any)["rules"].([]any)[0].(map[string]any)["http"].(map[string]any)
			h["routes"] = append(h["routes"].([]any), map[string]any{"methods": []any{"PUT"}})
		},
		"selector emptied": func(o map[string]any) {
			o["spec"].(map[string]any)["sandboxSelector"] = map[string]any{}
		},
	} {
		s := Sentinel()
		mutate(s.Object)
		if err := CheckSentinel(s); !errors.Is(err, ErrSentinel) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestCheckList(t *testing.T) {
	other := &unstructured.Unstructured{Object: map[string]any{"metadata": map[string]any{"namespace": "team", "name": "a"}}}
	list := func(items ...*unstructured.Unstructured) *unstructured.UnstructuredList {
		l := &unstructured.UnstructuredList{}
		for _, i := range items {
			l.Items = append(l.Items, *i)
		}
		return l
	}
	if err := CheckList(list(other, Sentinel())); err != nil {
		t.Errorf("intact: %v", err)
	}
	if err := CheckList(list(other)); !errors.Is(err, ErrSentinel) {
		t.Errorf("no sentinel: %v", err)
	}
	// A sentinel in another namespace is just a policy.
	elsewhere := Sentinel()
	elsewhere.SetNamespace("team")
	if err := CheckList(list(elsewhere)); !errors.Is(err, ErrSentinel) {
		t.Errorf("sentinel elsewhere: %v", err)
	}
	paged := list(Sentinel())
	paged.SetContinue("x")
	if err := CheckList(paged); !errors.Is(err, ErrSentinel) {
		t.Errorf("paged: %v", err)
	}
	var notAList runtime.Object = Sentinel()
	if err := CheckList(notAList); !errors.Is(err, ErrSentinel) {
		t.Errorf("not a list: %v", err)
	}
}

// TestErrUntrusted: both sentinel errors, wrapped or not, are ErrUntrusted
// and stay distinct from each other; a plain error is not.
func TestErrUntrusted(t *testing.T) {
	for _, err := range []error{ErrSentinel, ErrIngressSentinel, CheckSentinel(nil), Ingress.CheckSentinel(nil)} {
		if !errors.Is(err, ErrUntrusted) {
			t.Errorf("%v is not ErrUntrusted", err)
		}
	}
	if errors.Is(ErrSentinel, ErrIngressSentinel) || errors.Is(Ingress.CheckSentinel(nil), ErrSentinel) {
		t.Error("the two sentinel errors are not distinct")
	}
	if errors.Is(errors.New("IngressPolicy cache not synced"), ErrUntrusted) {
		t.Error("a plain error is ErrUntrusted")
	}
}
