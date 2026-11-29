package policyfile

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func write(t *testing.T, name, data string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

const head = "apiVersion: boxe.samueltorres.github.io/v1alpha1\nkind: EgressPolicy\n"

// An unquoted y is a YAML bool; the API server refuses it as a namespace,
// so it is an error and never replaced by the default.
func TestNonStringNamespace(t *testing.T) {
	p := write(t, "p.yaml", head+"metadata: {name: a, namespace: y}\nspec: {sandboxSelector: {}, rules: [{https: {hosts: [a.b]}}]}\n")
	set, err := Load([]string{p}, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	d := set.Documents[0]
	if d.DefaultNamespace || len(d.Invalid) == 0 || d.Invalid[0].Field != "metadata.namespace" {
		t.Errorf("got namespace %q default %v invalid %v", d.Policy.Namespace, d.DefaultNamespace, d.Invalid)
	}
}

func TestLoad(t *testing.T) {
	p := write(t, "p.yaml", head+`metadata: {name: a}
spec:
  sandboxSelector: {}
  rules:
  - https:
      hosts: [a.example.com]
      routes: null
  - https:
      hosts: [b.example.com]
      routes: [{methods: [GET], paths: null}, {methods: [GET]}]
---
`+head+`metadata: {name: b, namespace: other}
spec:
  sandboxSelector: {}
  enforcement: Audit
  rules:
  - https: {hosts: [A.example.com], ports: [0]}
  - https:
      hosts: [b.example.com]
      routes: [{methods: [get], paths: ["/a/../b"]}]
`)
	set, err := Load([]string{p}, nil, "team")
	if err != nil {
		t.Fatal(err)
	}
	if len(set.Documents) != 2 {
		t.Fatalf("got %d documents", len(set.Documents))
	}
	a, b := set.Documents[0], set.Documents[1]
	if a.Policy.Namespace != "team" || !a.DefaultNamespace || b.Policy.Namespace != "other" || b.DefaultNamespace {
		t.Errorf("namespaces: %s %v, %s %v", a.Policy.Namespace, a.DefaultNamespace, b.Policy.Namespace, b.DefaultNamespace)
	}
	if len(a.Invalid) != 0 {
		t.Errorf("a: unexpected errors %v", a.Invalid)
	}
	if want := []string{"spec.rules[0].https.routes", "spec.rules[1].https.routes[0].paths"}; !slices.Equal(a.Nulls, want) {
		t.Errorf("nulls = %v, want %v", a.Nulls, want)
	}
	// The null is dropped, as the API server drops it: routes read as
	// omitted.
	if a.Policy.Spec.Rules[0].HTTPS.Routes != nil {
		t.Error("routes: null must decode as omitted")
	}
	var fields []string
	for _, e := range b.Invalid {
		fields = append(fields, e.Field)
	}
	for _, f := range []string{"spec.enforcement", "spec.rules[0].https.hosts[0]", "spec.rules[0].https.ports[0]", "spec.rules[1].https.routes[0].methods[0]", "spec.rules[1].https.routes[0].paths[0]"} {
		if !slices.Contains(fields, f) {
			t.Errorf("b: no error on %s; got %v", f, b.Invalid)
		}
	}
}

func TestLoadErrors(t *testing.T) {
	dup := write(t, "dup.yaml", head+"metadata: {name: a}\nspec: {sandboxSelector: {}, rules: [{https: {hosts: [a.b]}}]}\n---\n"+head+"metadata: {name: a}\nspec: {sandboxSelector: {}, rules: [{https: {hosts: [a.b]}}]}\n")
	other := write(t, "cm.yaml", "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a}\n")
	kind := write(t, "kind.yaml", "apiVersion: boxe.samueltorres.github.io/v1alpha1\nkind: EgressPolicyy\nmetadata: {name: a}\n")
	twice := write(t, "twice.yaml", head+"metadata: {name: a}\nmetadata: {name: b}\n")
	for name, p := range map[string]string{"duplicate": dup, "other kind": other, "mistyped kind": kind, "repeated key": twice} {
		if _, err := Load([]string{p}, nil, ""); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	// Under a directory, other kinds are skipped, but a mistyped kind in
	// the group is still an error.
	dir := filepath.Dir(other)
	if err := os.WriteFile(filepath.Join(dir, "p.yaml"), []byte(head+"metadata: {name: a}\nspec: {sandboxSelector: {}, rules: [{https: {hosts: [a.b]}}]}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	set, err := Load([]string{dir}, nil, "")
	if err != nil || len(set.Documents) != 1 || set.Skipped != 1 {
		t.Errorf("directory: %v, %+v", err, set)
	}
	if _, err := Load([]string{filepath.Dir(kind)}, nil, ""); err == nil || !strings.Contains(err.Error(), "EgressPolicyy") {
		t.Errorf("directory with a mistyped kind: %v", err)
	}
}
