// Copyright (c) 2026 Samuel Torres
// SPDX-License-Identifier: MIT
//
// Derived from ate-gress (https://github.com/ate-tooling/ate-gress),
// internal/policy/schema_test.go at v0.1.1, adapted to boxe's CRD, which
// holds the path pattern once for http and once for https rules.

package policy

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/samueltorres/boxe/internal/pathmatch"
)

// crdPathPattern returns the pattern the generated CRD validates route paths
// with; every occurrence must be the same.
func crdPathPattern(t testing.TB) *regexp.Regexp {
	t.Helper()
	crd, err := os.ReadFile(crdFile)
	if err != nil {
		t.Fatal(err)
	}
	var found []string
	for line := range strings.SplitSeq(string(crd), "\n") {
		if p, ok := strings.CutPrefix(strings.TrimSpace(line), "pattern: ^(/"); ok {
			found = append(found, p)
		}
	}
	if len(found) != 2 || found[0] != found[1] {
		t.Fatalf("want the path pattern once for http and once for https, got %d distinct of %d", len(slices.Compact(slices.Clone(found))), len(found))
	}
	return regexp.MustCompile("^(/" + found[0])
}

// FuzzSchemaAgreesWithCompiler checks that the CRD admits exactly the path
// templates pathmatch.Compile accepts (from ate-gress's schema_test.go). If
// the schema admitted more, a policy would be stored that every gateway
// rejects; if less, a valid one could not be written.
func FuzzSchemaAgreesWithCompiler(f *testing.F) {
	for _, s := range []string{
		"/", "/repos/acme/*/**", "/a/*/b", "/**", "/...", "/a.b", "/.a", "/a.",
		"//", "/a/", "/./a", "/../a", "/a/**/b", "/a*", "/*a", "/***", "/a%2F", "/a b", `/a\b`, "/a?b", "",
		"/a;x", "/..;x", "/;x", "/café",
	} {
		f.Add(s)
	}
	re := crdPathPattern(f)
	f.Fuzz(func(t *testing.T, pattern string) {
		if len(pattern) > 1024 {
			return
		}
		_, err := pathmatch.Compile(pattern, false)
		if schemaOK, compileOK := re.MatchString(pattern), err == nil; schemaOK != compileOK {
			t.Fatalf("pattern %q: schema admits = %v, compiler accepts = %v (%v)", pattern, schemaOK, compileOK, err)
		}
	})
}
