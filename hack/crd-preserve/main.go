// Command crd-preserve makes the policy CRDs' spec schemas non-pruning
// (decision D82, schema revision 7): it marks every object node under
// spec, spec itself included, x-kubernetes-preserve-unknown-fields: true.
// An API server holding an older CRD then keeps the fields it does not know
// instead of pruning them, so a write under that CRD can no longer strip a
// field that narrows a policy. `make generate` runs it over the EgressPolicy
// and IngressPolicy CRDs after controller-gen; TestCRDNonPruning and
// TestIngressCRDNonPruning hold the files to it.
//
// An object node is a schema of type object that is not a map
// (additionalProperties): a map keeps every key already.
package main

import (
	"fmt"
	"os"
	"strings"

	"go.yaml.in/yaml/v3"
)

const preserve = "x-kubernetes-preserve-unknown-fields"

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: crd-preserve <crd.yaml>...")
		os.Exit(2)
	}
	for _, f := range os.Args[1:] {
		if err := rewrite(f); err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", f, err)
			os.Exit(1)
		}
	}
}

func rewrite(file string) error {
	b, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(b, &doc); err != nil {
		return err
	}
	versions := get(get(doc.Content[0], "spec"), "versions")
	if versions == nil || len(versions.Content) == 0 {
		return fmt.Errorf("no spec.versions")
	}
	// at maps the line of each object node's type key that still lacks
	// the marker to its column.
	at := map[int]int{}
	for _, v := range versions.Content {
		spec := get(get(get(get(get(v, "schema"), "openAPIV3Schema"), "properties"), "spec"), "")
		if spec == nil {
			return fmt.Errorf("version has no spec schema")
		}
		mark(spec, at)
	}
	// The marker goes in as a line after each object node's type line, at
	// its indentation (in key order: before x-kubernetes-validations), so
	// the rest of controller-gen's output is kept byte for byte.
	lines := strings.SplitAfter(string(b), "\n")
	var out strings.Builder
	for i, l := range lines {
		out.WriteString(l)
		if col, ok := at[i+1]; ok {
			out.WriteString(strings.Repeat(" ", col-1) + preserve + ": true\n")
		}
	}
	return os.WriteFile(file, []byte(out.String()), 0o644)
}

// get is the value of key in mapping n (n itself for key ""), nil if n is
// not a mapping or has no such key.
func get(n *yaml.Node, key string) *yaml.Node {
	if n == nil || key == "" {
		return n
	}
	if n.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return n.Content[i+1]
		}
	}
	return nil
}

// mark sets the marker on n if it is an object node, and on every object
// node below it.
func mark(n *yaml.Node, at map[int]int) {
	if t := get(n, "type"); t != nil && t.Value == "object" && get(n, "additionalProperties") == nil && get(n, preserve) == nil {
		k := key(n, "type")
		at[k.Line] = k.Column
	}
	if props := get(n, "properties"); props != nil && props.Kind == yaml.MappingNode {
		for i := 1; i < len(props.Content); i += 2 {
			mark(props.Content[i], at)
		}
	}
	if items := get(n, "items"); items != nil {
		mark(items, at)
	}
	if ap := get(n, "additionalProperties"); ap != nil && ap.Kind == yaml.MappingNode {
		mark(ap, at)
	}
}

// key is the key node of key in mapping n.
func key(n *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return n.Content[i]
		}
	}
	return nil
}
