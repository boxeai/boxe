// Copyright (c) 2026 Samuel Torres
// SPDX-License-Identifier: MIT
//
// Derived from ate-gress (https://github.com/ate-tooling/ate-gress),
// internal/policyfile/policyfile.go at v0.1.1, adapted to boxe's
// EgressPolicy: policies are namespaced, the schema is checked with the API
// server's own validators (schema.go), and explicit nulls on routes and paths
// are recorded before they are dropped.

// Package policyfile reads EgressPolicy and IngressPolicy manifests from
// files and checks them against the generated CustomResourceDefinitions, as
// the API server does at admission. boxectl decides only against policies
// read here.
package policyfile

import (
	"bufio"
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	utiljson "k8s.io/apimachinery/pkg/util/json"
	utilyaml "k8s.io/apimachinery/pkg/util/yaml"
	"sigs.k8s.io/yaml"

	"github.com/boxeai/boxe/api/v1alpha1"
	"github.com/boxeai/boxe/internal/policy"
)

const (
	// Kind and IngressKind are the kinds this package reads.
	Kind            = "EgressPolicy"
	listKind        = "EgressPolicyList"
	IngressKind     = "IngressPolicy"
	ingressListKind = "IngressPolicyList"
)

// Document is one EgressPolicy read from a file.
type Document struct {
	// File is the file the policy came from, and Index the position of its
	// YAML document in that file, from 1.
	File  string
	Index int
	// Policy is the decoded policy. Fields the schema refused may be zero.
	Policy *v1alpha1.EgressPolicy
	// DefaultNamespace is set when the manifest named no namespace and the
	// loader's default was used, as kubectl would.
	DefaultNamespace bool
	// Invalid lists what the API server would refuse the manifest for. A
	// policy with any is not one a cluster can hold.
	Invalid []FieldError
	// Nulls are the fields under spec written as an explicit null. The API
	// server drops them, so each reads as omitted: for routes and paths any
	// request or path, for a selector's matchLabels or
	// matchExpressions no constraint.
	Nulls []string
}

// Ref returns the policy's namespace and name.
func (d *Document) Ref() policy.PolicyRef {
	return policy.PolicyRef{Namespace: d.Policy.Namespace, Name: d.Policy.Name}
}

// Source returns "file" or "file#index", for messages.
func (d *Document) Source() string { return source(d.File, d.Index) }

func source(file string, index int) string {
	if index <= 1 {
		return file
	}
	return fmt.Sprintf("%s#%d", file, index)
}

// IngressDocument is one IngressPolicy read from a file. Its fields mean
// what Document's do.
type IngressDocument struct {
	File             string
	Index            int
	Policy           *v1alpha1.IngressPolicy
	DefaultNamespace bool
	Invalid          []FieldError
	Nulls            []string
}

// Ref returns the policy's namespace and name.
func (d *IngressDocument) Ref() policy.PolicyRef {
	return policy.PolicyRef{Namespace: d.Policy.Namespace, Name: d.Policy.Name}
}

// Set is the policies read from a list of paths, in the order read.
type Set struct {
	// Documents are the EgressPolicies, Ingress the IngressPolicies.
	Documents []*Document
	Ingress   []*IngressDocument
	// Skipped counts documents under a directory that were not
	// policies.
	Skipped int
	// namespace is the default for manifests that name none.
	namespace string
}

// Policies returns the decoded policies, in the order read.
func (s *Set) Policies() []*v1alpha1.EgressPolicy {
	out := make([]*v1alpha1.EgressPolicy, len(s.Documents))
	for i, d := range s.Documents {
		out[i] = d.Policy
	}
	return out
}

// IngressPolicies returns the decoded IngressPolicies, in the order read.
func (s *Set) IngressPolicies() []*v1alpha1.IngressPolicy {
	out := make([]*v1alpha1.IngressPolicy, len(s.Ingress))
	for i, d := range s.Ingress {
		out[i] = d.Policy
	}
	return out
}

// Document returns the document of the policy ref names, or nil.
func (s *Set) Document(ref policy.PolicyRef) *Document {
	for _, d := range s.Documents {
		if d.Ref() == ref {
			return d
		}
	}
	return nil
}

// Invalid returns the documents the API server would refuse.
func (s *Set) Invalid() []*Document {
	var out []*Document
	for _, d := range s.Documents {
		if len(d.Invalid) > 0 {
			out = append(out, d)
		}
	}
	return out
}

// Load reads the policies in paths. A path is a file of one or more YAML or
// JSON documents, "-" for stdin, or a directory, searched recursively for
// .yaml, .yml and .json files. namespace is used for a manifest that names
// none.
//
// A named file must hold only EgressPolicy and IngressPolicy objects, or
// lists of them. Under a directory other things are skipped, such as test
// files and other manifests. An object in boxe's API group that this
// package cannot read is an error either way, so a mistyped kind or version
// is never skipped silently.
//
// Load returns an error for what makes the input unusable: an unreadable
// file, malformed YAML, no policy at all, or two policies of one kind with
// one namespace and name. What the API server would refuse a single policy for is
// reported in its Document.
func Load(paths []string, stdin io.Reader, namespace string) (*Set, error) {
	if len(paths) == 0 {
		return nil, errors.New("no policy files given")
	}
	if namespace == "" {
		namespace = "default"
	}
	set := &Set{namespace: namespace}
	for _, p := range paths {
		if err := set.loadPath(p, stdin); err != nil {
			return nil, err
		}
	}
	if len(set.Documents)+len(set.Ingress) == 0 {
		return nil, fmt.Errorf("no %s or %s found in %s", Kind, IngressKind, strings.Join(paths, ", "))
	}
	seen := map[policy.PolicyRef]string{}
	for _, d := range set.Documents {
		if d.Policy.Name == "" {
			continue // reported in d.Invalid
		}
		if prior, dup := seen[d.Ref()]; dup {
			return nil, fmt.Errorf("policy %s is defined in both %s and %s", d.Ref(), prior, d.Source())
		}
		seen[d.Ref()] = d.Source()
	}
	seen = map[policy.PolicyRef]string{}
	for _, d := range set.Ingress {
		if d.Policy.Name == "" {
			continue
		}
		src := source(d.File, d.Index)
		if prior, dup := seen[d.Ref()]; dup {
			return nil, fmt.Errorf("%s %s is defined in both %s and %s", IngressKind, d.Ref(), prior, src)
		}
		seen[d.Ref()] = src
	}
	return set, nil
}

func (s *Set) loadPath(p string, stdin io.Reader) error {
	if p == "-" {
		data, err := io.ReadAll(stdin)
		if err != nil {
			return fmt.Errorf("reading stdin: %w", err)
		}
		return s.loadFile("<stdin>", data, false)
	}
	info, err := os.Stat(p)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return s.loadFile(p, data, false)
	}
	return filepath.WalkDir(p, func(file string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if file != p && strings.HasPrefix(d.Name(), ".") {
				return filepath.SkipDir
			}
			return nil
		}
		switch filepath.Ext(file) {
		case ".yaml", ".yml", ".json":
		default:
			return nil
		}
		data, err := os.ReadFile(file)
		if err != nil {
			return err
		}
		return s.loadFile(file, data, true)
	})
}

// loadFile reads the documents of one file. lenient is set for a file found
// under a directory, where documents of other kinds are skipped.
func (s *Set) loadFile(file string, data []byte, lenient bool) error {
	before := len(s.Documents) + len(s.Ingress)
	docs := utilyaml.NewYAMLReader(bufio.NewReader(bytes.NewReader(data)))
	for index := 1; ; index++ {
		doc, err := docs.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("%s: %w", file, err)
		}
		// YAMLToJSONStrict refuses a key written twice, which the API server
		// refuses too.
		raw, err := yaml.YAMLToJSONStrict(doc)
		if err != nil {
			if lenient {
				s.Skipped++
				continue
			}
			return fmt.Errorf("%s: document %d: %w", file, index, err)
		}
		var obj any
		// Numbers as int64 or float64, as the API server reads them.
		if err := utiljson.Unmarshal(raw, &obj); err != nil {
			return fmt.Errorf("%s: document %d: %w", file, index, err)
		}
		if obj == nil {
			continue // empty or comment-only
		}
		if err := s.loadObject(file, index, obj, lenient); err != nil {
			return fmt.Errorf("%s: document %d: %w", file, index, err)
		}
	}
	if !lenient && len(s.Documents)+len(s.Ingress) == before {
		return fmt.Errorf("%s: no %s or %s found", file, Kind, IngressKind)
	}
	return nil
}

func (s *Set) loadObject(file string, index int, obj any, lenient bool) error {
	m, ok := obj.(map[string]any)
	if !ok {
		if lenient {
			s.Skipped++
			return nil
		}
		return errors.New("not an object")
	}
	apiVersion, _ := m["apiVersion"].(string)
	kind, _ := m["kind"].(string)
	gv, err := schema.ParseGroupVersion(apiVersion)
	if err != nil {
		gv = schema.GroupVersion{}
	}
	switch {
	case gv.Group == v1alpha1.GroupVersion.Group && (kind == listKind || kind == ingressListKind), apiVersion == "v1" && kind == "List":
		items, _ := m["items"].([]any)
		for _, item := range items {
			if err := s.loadObject(file, index, item, lenient); err != nil {
				return err
			}
		}
		return nil
	case gv.Group != v1alpha1.GroupVersion.Group:
		if lenient {
			s.Skipped++
			return nil
		}
		return fmt.Errorf("apiVersion %q, kind %q is not an %s or %s in %s", apiVersion, kind, Kind, IngressKind, v1alpha1.GroupVersion.Group)
	case kind != Kind && kind != IngressKind:
		// A directory of manifests holds boxe's other kinds too: the
		// Sandbox, the SandboxClass and the SandboxPool.
		if lenient && (kind == "Sandbox" || kind == "SandboxClass" || kind == "SandboxPool") {
			s.Skipped++
			return nil
		}
		return fmt.Errorf("kind %q in %s is not %s or %s", kind, v1alpha1.GroupVersion.Group, Kind, IngressKind)
	case gv.Version != v1alpha1.GroupVersion.Version:
		return fmt.Errorf("apiVersion %q is not a version boxectl knows (%s)", apiVersion, v1alpha1.GroupVersion)
	}

	meta, _ := m["metadata"].(map[string]any)
	if meta == nil {
		meta = map[string]any{}
		m["metadata"] = meta
	}
	var invalid []FieldError
	for _, k := range []string{"name", "namespace"} {
		if v, ok := meta[k]; ok && v != nil {
			if _, isString := v.(string); !isString {
				// YAML reads an unquoted y, no or 123 as a bool or number;
				// the API server refuses it. Never default over it.
				invalid = append(invalid, FieldError{Field: "metadata." + k, Message: fmt.Sprintf("must be a string, not %v (quote it)", v)})
				meta[k] = fmt.Sprint(v)
			}
		}
	}
	defaultNS := false
	if ns, ok := meta["namespace"].(string); !ok || ns == "" {
		meta["namespace"] = s.namespace
		defaultNS = true
	}
	// Explicit nulls first: the API server drops them before it validates,
	// so after this they read as omitted.
	nulls := specNulls(m)
	dropNulls(m)
	schemaErrs, err := validate(kind, m)
	if err != nil {
		return err
	}
	invalid = append(invalid, schemaErrs...)

	// Unknown fields were pruned by validate (and reported). Decode what is
	// left strictly: a field the CRD knows and the Go type does not would be
	// a build fault, reported rather than dropped.
	sortInvalid := func(decodeErr error) []FieldError {
		if decodeErr != nil && len(invalid) == 0 {
			invalid = append(invalid, FieldError{Message: decodeErr.Error()})
		}
		slices.SortStableFunc(invalid, func(a, b FieldError) int {
			return cmp.Or(cmp.Compare(a.Field, b.Field), cmp.Compare(a.Message, b.Message))
		})
		return slices.Compact(invalid)
	}
	if kind == IngressKind {
		p, err := decodePolicy[v1alpha1.IngressPolicy](m, meta)
		s.Ingress = append(s.Ingress, &IngressDocument{File: file, Index: index, Policy: p, DefaultNamespace: defaultNS, Invalid: sortInvalid(err), Nulls: nulls})
		return nil
	}
	p, err := decodePolicy[v1alpha1.EgressPolicy](m, meta)
	s.Documents = append(s.Documents, &Document{File: file, Index: index, Policy: p, DefaultNamespace: defaultNS, Invalid: sortInvalid(err), Nulls: nulls})
	return nil
}

// decodePolicy decodes m strictly. When that fails it returns the error and
// what a lenient decode gives, or a policy with only the name and namespace.
func decodePolicy[T any, PT interface {
	*T
	SetName(string)
	SetNamespace(string)
}](m, meta map[string]any) (PT, error) {
	p := PT(new(T))
	err := runtime.DefaultUnstructuredConverter.FromUnstructuredWithValidation(m, p, true)
	if err == nil {
		return p, nil
	}
	p = PT(new(T))
	if err2 := runtime.DefaultUnstructuredConverter.FromUnstructured(m, p); err2 != nil {
		name, _ := meta["name"].(string)
		ns, _ := meta["namespace"].(string)
		p.SetName(name)
		p.SetNamespace(ns)
	}
	return p, err
}

// specNulls lists, sorted, every field under spec written as an explicit
// null, as a field path (spec.rules[0].https.routes).
func specNulls(m map[string]any) []string {
	var out []string
	var walk func(v any, path string)
	walk = func(v any, path string) {
		switch v := v.(type) {
		case map[string]any:
			for k, e := range v {
				p := path + "." + k
				if e == nil {
					out = append(out, p)
					continue
				}
				walk(e, p)
			}
		case []any:
			for i, e := range v {
				walk(e, fmt.Sprintf("%s[%d]", path, i))
			}
		}
	}
	if spec, ok := m["spec"]; ok && spec != nil {
		walk(spec, "spec")
	}
	slices.Sort(out)
	return out
}

func dropNulls(v any) {
	switch v := v.(type) {
	case map[string]any:
		for k, e := range v {
			if e == nil {
				delete(v, k)
				continue
			}
			dropNulls(e)
		}
	case []any:
		for _, e := range v {
			dropNulls(e)
		}
	}
}
