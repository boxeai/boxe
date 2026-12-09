// Copyright 2026 Samuel Torres
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeRepo(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		if err := writeFile(filepath.Join(dir, filepath.FromSlash(name)), body); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestGenerate(t *testing.T) {
	repo := writeRepo(t, map[string]string{
		"GLOSSARY.md":                  "# boxe\n\nThe vocabulary.\n",
		"docs/README.md":               "---\ndocsite: false\n---\n# Docs\n",
		"docs/overview.md":             "---\nweight: 1\n---\n\n# Overview\n\nboxe runs agents.\n",
		"docs/reference/boxectl.md":    "# boxectl\n\n`boxectl` checks [policy](x.md) offline.\n",
		"docs/security.md":             "---\ntitle: Security\nweight: 4\n---\n# Security\n\nThe threat model.\n",
		"docs/dev/README.md":           "---\ntitle: Develop boxe\nweight: 1\n---\n# Develop boxe\n\nThe environment.\n",
		"docs/dev/architecture.md":     "# Architecture\n\nThe internals.\n",
		"docs/dev/contracts/README.md": "---\ntitle: Contracts\nweight: 1\n---\n# Contracts\n\nThe wire contracts.\n",
		"docs/dev/contracts/tunnel.md": "# Tunnel to gateway\n\nThe CONNECT.\n",
		"docs/assets/logo.md":          "# not a page\n",
	})
	out := filepath.Join(t.TempDir(), "content")
	if err := generate(repo, out); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string][]string{
		"docs/get-started/overview.md":     {"title: Overview", "weight: 1", "repo_source: docs/overview.md", "{{% include-file %}}"},
		"docs/reference/boxectl.md":        {"description: '`boxectl` checks policy offline.'"},
		"docs/reference/security.md":       {"title: Security", "weight: 90"},
		"docs/reference/glossary.md":       {"title: Glossary", "linkTitle: Glossary", "repo_source: GLOSSARY.md"},
		"docs/develop/_index.md":           {"title: Develop boxe", "weight: 4", "repo_source: docs/dev/README.md"},
		"docs/develop/architecture.md":     {"title: Architecture", "repo_source: docs/dev/architecture.md"},
		"docs/develop/contracts/_index.md": {"title: Contracts", "repo_source: docs/dev/contracts/README.md", "weight: 10"},
		"docs/develop/contracts/tunnel.md": {"title: Tunnel to gateway"},
		"_index.md":                        {"{{< home >}}"},
	} {
		got := read(t, filepath.Join(out, filepath.FromSlash(path)))
		for _, w := range want {
			if !strings.Contains(got, w) {
				t.Errorf("%s: missing %q in:\n%s", path, w, got)
			}
		}
	}
	for _, path := range []string{"docs/README.md", "docs/assets"} {
		if _, err := os.Stat(filepath.Join(out, path)); err == nil {
			t.Errorf("%s: generated, want it left off the site", path)
		}
	}
}

func TestGenerateRefusesUnpublishedDoc(t *testing.T) {
	repo := writeRepo(t, map[string]string{"docs/orphan.md": "# Orphan\n"})
	err := generate(repo, filepath.Join(t.TempDir(), "content"))
	if err == nil || !strings.Contains(err.Error(), "docs/orphan.md: not on the site") {
		t.Fatalf("got %v, want an error naming docs/orphan.md", err)
	}
}
