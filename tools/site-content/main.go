// Copyright 2026 The Agent Substrate Authors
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
//
// Derived from tools/site-content/main.go in Agent Substrate
// (https://github.com/agent-substrate/substrate). Changed for boxe: pages are
// chosen by an explicit source table rather than by section directory, so
// the design documents keep their paths.

// Command site-content generates the Hugo content stubs in site/content/ from
// the repository's Markdown, so site/content/ is never checked in. Each stub
// names its source in repo_source and renders it with the include-file
// shortcode.
package main

import (
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"sigs.k8s.io/yaml"
)

type section struct {
	Slug        string
	Title       string
	Weight      int
	Description string
}

var sections = []section{
	{"get-started", "Get started", 1, "What boxe is, a Sandbox on a local kind cluster, and installing boxe."},
	{"guides", "Guides", 2, "Task-oriented guides: Sandboxes, egress, credentials, ingress and operations."},
	{"reference", "Reference", 3, "The API, `boxectl`, install settings, decision events, security and the glossary."},
	{"develop", "Develop", 4, "For contributors: the environment, the internals, design decisions and the roadmap."},
	{"develop/contracts", "Contracts", 10, ""},
}

// source maps repository Markdown onto the site. Glob is relative to the
// repository root. Slug, Weight and Description apply to a single file; for
// a glob, files are weighted in name order after Weight. A README.md becomes
// the section's own page.
type source struct {
	Glob        string
	Section     string
	Slug        string
	Title       string
	Weight      int
	Description string
}

var sources = []source{
	{Glob: "docs/overview.md", Section: "get-started", Slug: "overview", Weight: 1},
	{Glob: "docs/quickstart.md", Section: "get-started", Slug: "quickstart", Weight: 2},
	{Glob: "docs/install.md", Section: "get-started", Slug: "install", Weight: 3},
	{Glob: "docs/guides/*.md", Section: "guides"},
	{Glob: "docs/reference/*.md", Section: "reference"},
	{Glob: "docs/security.md", Section: "reference", Slug: "security", Weight: 90},
	{
		Glob: "GLOSSARY.md", Section: "reference", Slug: "glossary", Title: "Glossary", Weight: 99,
		Description: "The project's vocabulary. Terms in capitals across these docs are defined here.",
	},
	{Glob: "docs/dev/*.md", Section: "develop"},
	{Glob: "docs/dev/contracts/*.md", Section: "develop/contracts"},
}

// notOnSite lists docs/ paths that are not pages: the logo files. Any other
// Markdown under docs/ must be published by a source or set "docsite: false",
// so a new doc is never silently left off the site.
var notOnSite = []string{"docs/assets"}

var (
	frontMatterRE = regexp.MustCompile(`\A---\n((?s:.*?)\n)?---\n+`)
	h1RE          = regexp.MustCompile(`(?m)^# +([^\n]+)$`)
	mdLinkRE      = regexp.MustCompile(`\[([^\]]*)\]\([^)]*\)`)
)

func main() {
	repo := flag.String("repo", ".", "Path to the repository root.")
	out := flag.String("out", "", "Path to the Hugo content directory to generate (e.g. site/content).")
	flag.Parse()
	if *out == "" {
		fmt.Fprintln(os.Stderr, "site-content: --out is required")
		os.Exit(2)
	}
	if err := generate(*repo, *out); err != nil {
		fmt.Fprintf(os.Stderr, "site-content: %v\n", err)
		os.Exit(1)
	}
}

func generate(repoDir, outDir string) error {
	if err := os.RemoveAll(outDir); err != nil {
		return fmt.Errorf("cleaning %s: %w", outDir, err)
	}
	if err := writeIndexFiles(outDir); err != nil {
		return err
	}
	known := make(map[string]bool, len(sections))
	for _, s := range sections {
		known[s.Slug] = true
	}

	published := map[string]bool{}
	for _, src := range sources {
		if !known[src.Section] {
			return fmt.Errorf("source %s: unknown section %q", src.Glob, src.Section)
		}
		matches, err := filepath.Glob(filepath.Join(repoDir, src.Glob))
		if err != nil {
			return err
		}
		slices.Sort(matches)
		for i, path := range matches {
			rel, err := filepath.Rel(repoDir, path)
			if err != nil {
				return err
			}
			repoRel := filepath.ToSlash(rel)
			if published[repoRel] {
				return fmt.Errorf("%s: published by more than one source", repoRel)
			}
			fm, body, err := readSourceDoc(path)
			if err != nil {
				return fmt.Errorf("%s: %w", repoRel, err)
			}
			published[repoRel] = true
			if excluded(fm) {
				continue
			}
			base := strings.TrimSuffix(filepath.Base(path), ".md")
			slug := src.Slug
			if slug == "" {
				slug = base
			}
			defaults := map[string]any{"weight": src.Weight + i + 1}
			overrides := map[string]any{}
			if src.Title != "" {
				defaults["title"] = src.Title
				defaults["linkTitle"] = src.Title
			}
			if src.Description != "" {
				defaults["description"] = src.Description
			}
			if src.Slug != "" && src.Weight > 0 {
				overrides["weight"] = src.Weight
			}
			dst := filepath.Join(outDir, "docs", filepath.FromSlash(src.Section), slug+".md")
			if strings.EqualFold(base, "README") {
				dst = filepath.Join(outDir, "docs", filepath.FromSlash(src.Section), "_index.md")
				overrides["weight"] = sectionWeight(src.Section)
			}
			if err := writeStub(dst, repoRel, slug, defaults, overrides, fm, body); err != nil {
				return err
			}
		}
	}
	return checkUnpublished(repoDir, published)
}

func sectionWeight(slug string) int {
	for _, s := range sections {
		if s.Slug == slug {
			return s.Weight
		}
	}
	return 0
}

// checkUnpublished fails on Markdown under docs/ that no source publishes and
// that does not opt out.
func checkUnpublished(repoDir string, published map[string]bool) error {
	docsDir := filepath.Join(repoDir, "docs")
	return filepath.WalkDir(docsDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(repoDir, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if slices.Contains(notOnSite, rel) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(rel, ".md") || published[rel] {
			return nil
		}
		fm, _, err := readSourceDoc(path)
		if err != nil {
			return fmt.Errorf("%s: %w", rel, err)
		}
		if excluded(fm) {
			return nil
		}
		return fmt.Errorf("%s: not on the site; add it to sources in tools/site-content or set 'docsite: false' in its front matter", rel)
	})
}

func writeIndexFiles(outDir string) error {
	homeIndex := `---
title: "boxe"
linkTitle: "boxe"
description: >
  Run untrusted agent workloads in microVMs on Kubernetes. The Guest gets real
  root; everything it sends out is authenticated, policed and credentialed
  from outside the VM.
---

{{< home >}}
`
	if err := writeFile(filepath.Join(outDir, "_index.md"), homeIndex); err != nil {
		return err
	}
	docsIndex := `---
title: "Documentation"
linkTitle: "Documentation"
weight: 10
---

boxe runs each agent in its own Kata microVM on Kubernetes. The Guest has real
root and can run Docker; it never holds a credential, and nothing it sends
leaves the node except through a Tunnel to a gateway that knows which Sandbox
it is. Start with the [overview](get-started/overview/), or try it on a local
cluster with the [quickstart](get-started/quickstart/).
`
	if err := writeFile(filepath.Join(outDir, "docs", "_index.md"), docsIndex); err != nil {
		return err
	}
	for _, s := range sections {
		fm := map[string]any{"title": s.Title, "linkTitle": s.Title, "weight": s.Weight}
		if s.Description != "" {
			fm["description"] = s.Description
		}
		b, err := yaml.Marshal(fm)
		if err != nil {
			return err
		}
		// A README.md source replaces this later in generate.
		dst := filepath.Join(outDir, "docs", filepath.FromSlash(s.Slug), "_index.md")
		if err := writeFile(dst, fmt.Sprintf("---\n%s---\n", b)); err != nil {
			return err
		}
	}
	return nil
}

func readSourceDoc(path string) (map[string]any, string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, "", err
	}
	text := string(raw)
	fm := map[string]any{}
	body := text
	if m := frontMatterRE.FindStringSubmatch(text); m != nil {
		if strings.TrimSpace(m[1]) != "" {
			if err := yaml.Unmarshal([]byte(m[1]), &fm); err != nil {
				return nil, "", fmt.Errorf("parsing YAML front matter: %w", err)
			}
		}
		body = text[len(m[0]):]
	}
	return fm, body, nil
}

func excluded(fm map[string]any) bool {
	b, ok := fm["docsite"].(bool)
	return ok && !b
}

// writeStub writes a page whose body is the source file. The source's own
// front matter wins over defaults; site-structure overrides (such as section
// weights) win over source front matter. Title and description are inferred
// from the body when neither sets them.
func writeStub(dstPath, repoSource, fallbackSlug string, defaults, overrides, fm map[string]any, body string) error {
	outFM := map[string]any{}
	for k, v := range defaults {
		outFM[k] = v
	}
	for k, v := range fm {
		if k != "docsite" {
			outFM[k] = v
		}
	}
	for k, v := range overrides {
		outFM[k] = v
	}
	title, _ := outFM["title"].(string)
	if strings.TrimSpace(title) == "" {
		title = inferTitle(body, fallbackSlug)
		outFM["title"] = title
	}
	if lt, _ := outFM["linkTitle"].(string); strings.TrimSpace(lt) == "" {
		outFM["linkTitle"] = title
	}
	if desc, _ := outFM["description"].(string); strings.TrimSpace(desc) == "" {
		if inferred := inferDescription(body); inferred != "" {
			outFM["description"] = inferred
		}
	}
	outFM["repo_source"] = repoSource
	b, err := yaml.Marshal(outFM)
	if err != nil {
		return err
	}
	return writeFile(dstPath, fmt.Sprintf("---\n%s---\n\n{{%% include-file %%}}\n", b))
}

func inferTitle(body, fallback string) string {
	if m := h1RE.FindStringSubmatch(body); m != nil {
		if t := strings.TrimSpace(strings.ReplaceAll(m[1], "`", "")); t != "" {
			return t
		}
	}
	return fallback
}

// inferDescription returns the first prose paragraph, with Markdown links
// reduced to their text, since the description is shown outside the page.
func inferDescription(body string) string {
	var para []string
	inCode, inComment := false, false
	for _, line := range strings.Split(body, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "```") {
			inCode = !inCode
			continue
		}
		if inCode {
			continue
		}
		if strings.HasPrefix(trimmed, "<!--") {
			inComment = !strings.Contains(trimmed, "-->")
			continue
		}
		if inComment {
			inComment = !strings.Contains(trimmed, "-->")
			continue
		}
		if trimmed == "" {
			if len(para) > 0 {
				break
			}
			continue
		}
		if strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "|") || strings.HasPrefix(trimmed, ">") ||
			strings.HasPrefix(trimmed, "<") || strings.HasPrefix(trimmed, "* ") || strings.HasPrefix(trimmed, "- ") {
			if len(para) > 0 {
				break
			}
			continue
		}
		para = append(para, trimmed)
	}
	return mdLinkRE.ReplaceAllString(strings.Join(para, " "), "$1")
}

func writeFile(path, content string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(content), 0o644)
}
