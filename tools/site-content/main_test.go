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
		"docs/architecture.md":         "# Architecture\n\nStatus: proposal.\n",
		"docs/boxectl.md":              "# boxectl\n\n`boxectl` checks [policy](x.md) offline.\n",
		"docs/get-started/overview.md": "---\nweight: 1\n---\n\n# Overview\n\nboxe runs agents.\n",
		"docs/contracts/README.md":     "# Contracts\n\nThe wire contracts.\n",
		"docs/contracts/tunnel.md":     "# Tunnel to gateway\n\nThe CONNECT.\n",
		"docs/adr/0001-node.md":        "---\nstatus: accepted\n---\n\n# Enforce on the node\n\nBecause.\n",
		"docs/plan/README.md":          "# Plan\n",
		"docs/findings/P0.1.md":        "# Finding\n",
		"docs/scratch.md":              "---\ndocsite: false\n---\n# Scratch\n",
	})
	out := filepath.Join(t.TempDir(), "content")
	if err := generate(repo, out); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string][]string{
		"docs/get-started/overview.md":       {"title: Overview", "weight: 1", "repo_source: docs/get-started/overview.md", "{{% include-file %}}"},
		"docs/concepts/architecture.md":      {"title: Architecture", "repo_source: docs/architecture.md", "description: 'The source of truth"},
		"docs/reference/boxectl.md":          {"description: '`boxectl` checks policy offline.'"},
		"docs/reference/glossary.md":         {"repo_source: GLOSSARY.md"},
		"docs/reference/contracts/_index.md": {"title: Contracts", "repo_source: docs/contracts/README.md", "weight: 10"},
		"docs/reference/contracts/tunnel.md": {"title: Tunnel to gateway"},
		"docs/decisions/0001-node.md":        {"title: Enforce on the node", "status: accepted", "description: Because."},
		"docs/decisions/_index.md":           {"title: Decisions"},
		"_index.md":                          {"{{< home >}}"},
	} {
		got := read(t, filepath.Join(out, filepath.FromSlash(path)))
		for _, w := range want {
			if !strings.Contains(got, w) {
				t.Errorf("%s: missing %q in:\n%s", path, w, got)
			}
		}
	}
	for _, path := range []string{"docs/plan", "docs/findings", "docs/scratch.md"} {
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
